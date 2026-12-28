//! `bailey run`.

use std::ffi::OsString;
use std::time::Duration;

use crate::backend::enforce::Summary;
use crate::cli::flags::{PolicyArgs, WorkspaceArgs, parse_name, parse_timeout};
use crate::cli::live::register;
use crate::launch::report::{Destination, reported};
use crate::launch::root::refuse_root;
use crate::launch::start::{Ended, Options, start};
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
        ..Options::default()
    };
    let ended = start(&mut launch, options)?;
    let code = ended.code();
    if let Ended::Here { outcome, .. } = &ended
        && outcome.exit.signal.is_none()
        && outcome.exit.timed_out.is_none()
        && code != 0
        && summary == Summary::Text
        && launch.policy.workspace.overlay.is_none()
        && std::io::IsTerminal::is_terminal(&std::io::stderr())
    {
        suggest_audit(args, code);
    }
    Ok(ended)
}

/// Name the command that says what a failed program was refused, where it can be
/// written as text.
fn suggest_audit(args: &RunArgs, code: i32) {
    let Some(target) = args
        .command
        .iter()
        .map(|word| word.to_str().map(str::to_owned))
        .collect::<Option<Vec<_>>>()
    else {
        return;
    };
    let command: Vec<_> = ["bailey", "audit"]
        .map(str::to_owned)
        .into_iter()
        .chain(args.policy.words())
        .chain(target)
        .map(|word| crate::strings::shell_quoted(&word))
        .collect();
    eprintln!(
        "bailey: the program exited {code}; this shows what the policy did not grant it: {}",
        command.join(" ")
    );
}
