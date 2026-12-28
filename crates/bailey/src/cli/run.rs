//! `bailey run`.

use std::ffi::OsString;
use std::time::Duration;

use crate::backend::enforce::{Exit, Summary};
use crate::backend::isolation;
use crate::backend::probe::{self, HelperCheck, HelperStatus};
use crate::cli::explain::{Explanation, Invocation, Observation, ungranted};
use crate::cli::flags::{PolicyArgs, WorkspaceArgs, parse_name, parse_timeout};
use crate::cli::live::register;
use crate::launch::report::{Destination, reported};
use crate::launch::root::refuse_root;
use crate::launch::start::{Ended, Observed, Options, start};
use crate::launch::target::split_command;
use crate::launch::{Launch, warn_if_home_granted};

#[derive(Debug, clap::Args)]
pub(crate) struct RunArgs {
    /// Name the run, for `bailey ps` and `bailey kill`. Refused when a live
    /// run holds the name. Defaults to one derived from the target.
    #[arg(long, value_parser = parse_name)]
    name: Option<String>,
    #[command(flatten)]
    pub(crate) policy: PolicyArgs,
    /// Explicitly ask for namespace isolation. It is the default; the flag is
    /// accepted so existing invocations keep working.
    #[arg(long, conflicts_with = "no_isolate")]
    isolate: bool,
    /// Run without namespace isolation, leaving only Landlock and seccomp.
    ///
    /// Several things stop being enforceable: a nested `deny`, a `read_only`
    /// island, the private `/tmp`, and the private home at the real home's path.
    #[arg(long)]
    pub(crate) no_isolate: bool,
    /// Give the program your terminal itself, in place of one of its own. It can
    /// then read what you type once it has ended.
    #[arg(long)]
    no_terminal: bool,
    /// Do not print what the run enforced.
    #[arg(long, conflicts_with = "json")]
    quiet: bool,
    /// Also print how each layer is set up: what chose the network mode, what
    /// egress it admits, and what refuses nested namespaces.
    #[arg(short, long, conflicts_with_all = ["quiet", "json"])]
    verbose: bool,
    /// Print what the run enforced as JSON.
    #[arg(long)]
    json: bool,
    /// Write what the run enforced and how it ended as JSON to this file, or
    /// with `fd:N` to an open descriptor. It is written for a run that is
    /// refused too, and says whether its status is the target's or bailey's.
    #[arg(long, value_name = "FILE|fd:N", value_parser = Destination::parse)]
    report: Option<Destination>,
    /// Record what the target accesses, and say after a failure what the policy
    /// did not grant and which flags would. Each file it opens and each program
    /// it starts takes a little longer.
    #[arg(long, conflicts_with = "json")]
    explain: bool,
    /// End the run once this long has passed since the target was executed,
    /// and exit with 124. A number of seconds, or a number followed by `s`,
    /// `m` or `h`.
    #[arg(long, value_name = "DURATION", value_parser = parse_timeout)]
    timeout: Option<Duration>,
    #[command(flatten)]
    workspace: WorkspaceArgs,
    /// The target executable, followed by its own arguments.
    #[arg(required = true, num_args = 1.., trailing_var_arg = true, allow_hyphen_values = true)]
    command: Vec<OsString>,
}

pub(crate) fn cmd_run(args: RunArgs) -> anyhow::Result<i32> {
    Ok(reported(args.report.as_ref(), || run(&args))?.code())
}

fn run(args: &RunArgs) -> anyhow::Result<Ended> {
    refuse_root()?;
    let target = split_command(args.command.clone())?;
    let mut launch = Launch::of(target, &args.policy, None)?;
    args.workspace.apply(&mut launch.policy.workspace)?;
    launch.report_rejected();
    launch.warn_if_denied();
    if launch.profiles.iter().any(|name| name == "project") {
        warn_if_home_granted(&std::env::current_dir()?);
    }
    if args.explain {
        require_observer()?;
    }
    let claim = register(args.name.as_deref(), &launch.target.program, &args.command)?;
    let summary = match (args.json, args.quiet) {
        (true, _) => Summary::Json,
        (_, true) => Summary::Quiet,
        _ => Summary::Text,
    };
    let options = Options {
        no_isolate: args.no_isolate,
        summary,
        verbose: args.verbose,
        timeout: args.timeout,
        claim,
        no_terminal: args.no_terminal,
        is_observed: args.explain,
        ..Options::default()
    };
    let is_isolated = !args.no_isolate && isolation::available();
    let ended = start(&mut launch, options)?;
    let Ended::Here {
        outcome, observed, ..
    } = &ended
    else {
        return Ok(ended);
    };
    if ended.code() == 0 {
        return Ok(ended);
    }
    let mut flags = args.workspace.words();
    if args.no_isolate {
        flags.push("--no-isolate".to_owned());
    }
    if args.no_terminal {
        flags.push("--no-terminal".to_owned());
    }
    let invocation = Invocation::new(&args.policy, flags, &args.command);
    if let Some(observed) = observed {
        let observation = Observation::Run { is_isolated };
        explain(&launch, observed, outcome.exit, &invocation, observation);
    } else if outcome.exit.signal.is_none()
        && outcome.exit.timed_out.is_none()
        && summary == Summary::Text
        && std::io::IsTerminal::is_terminal(&std::io::stderr())
        && let Some(command) = invocation.again(" --explain")
    {
        eprintln!(
            "bailey: the program exited {}; this runs it again and shows what the policy did not \
             grant it: {command}",
            ended.code()
        );
    }
    Ok(ended)
}

/// Refuse a run that nothing can observe, before anything is started for it.
fn require_observer() -> anyhow::Result<()> {
    let Some(reason) = probe::fallback_status().reason() else {
        return Ok(());
    };
    let trusted = probe::helper_candidates()
        .into_iter()
        .filter(|candidate| candidate.check == HelperCheck::Trusted);
    for candidate in trusted {
        if let HelperStatus::Ready(_) = probe::helper_status_at(&candidate.path) {
            return Ok(());
        }
    }
    anyhow::bail!(
        "--explain has to observe the run, and nothing can do that here: there is no working \
         audit helper, and {reason}. `bailey doctor` says more"
    )
}

/// Say what the policy did not grant a run that failed.
fn explain(
    launch: &Launch,
    observed: &Observed,
    exit: Exit,
    invocation: &Invocation,
    observation: Observation,
) {
    let Observed { trace, pins } = observed;
    let program = &launch.target.program;
    let ungranted = ungranted(trace, &launch.policy, program, pins, observation);
    let explanation = Explanation::of(ungranted);
    eprint!("{}", explanation.told("bailey", exit, invocation, None));
    if let Some(reason) = &trace.loss {
        eprintln!("bailey: note: {reason}");
    } else if trace.is_truncated() {
        eprintln!(
            "bailey: warning: {} access(es) could not be recorded, so this may be incomplete",
            trace.dropped
        );
    }
}
