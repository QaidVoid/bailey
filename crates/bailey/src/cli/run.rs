//! `bailey run`.

use std::path::PathBuf;
use std::time::Duration;

use crate::backend::Target;
use crate::backend::enforce::{EnforceBackend, Summary};
use crate::cli::flags::{
    NetworkArgs, QuickGrants, WorkspaceArgs, apply_network_flags, parse_name, parse_timeout,
};
use crate::cli::live::register;
use crate::cli::trust::report_untrusted;
use crate::hooks::Lifecycle;
use crate::launch::broker::ca_bundle_for;
use crate::launch::namespace::Wrapped;
use crate::launch::network::{prepare_network, proxy_guard_limit};
use crate::launch::root::refuse_root;
use crate::launch::target::{resolve, select_profile, split_command, warn_if_target_denied};

#[derive(Debug, clap::Args)]
pub(crate) struct RunArgs {
    /// Name the run, for `bailey ps` and `bailey kill`. Refused when a live
    /// run holds the name. Defaults to one derived from the target.
    #[arg(long, value_parser = parse_name)]
    name: Option<String>,
    /// Explicit config file, taking highest precedence.
    #[arg(short, long)]
    config: Option<PathBuf>,
    /// One-off grants, taking precedence over every config file.
    #[command(flatten)]
    quick_grants: QuickGrants,
    /// Profile to use as the base. Defaults to a profile that claims this
    /// target, or to the untrusted floor.
    #[arg(short, long)]
    profile: Option<String>,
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
    /// End the run once this long has passed since the target was executed,
    /// and exit with 124. A number of seconds, or a number followed by `s`,
    /// `m` or `h`.
    #[arg(long, value_name = "DURATION", value_parser = parse_timeout)]
    timeout: Option<Duration>,
    #[command(flatten)]
    pub(crate) network: NetworkArgs,
    #[command(flatten)]
    workspace: WorkspaceArgs,
    /// The target executable, followed by its own arguments.
    #[arg(required = true, num_args = 1.., trailing_var_arg = true, allow_hyphen_values = true)]
    command: Vec<String>,
}

pub(crate) fn cmd_run(args: RunArgs) -> anyhow::Result<i32> {
    refuse_root()?;
    let (program, program_args) = split_command(args.command.clone())?;
    let profile = select_profile(args.profile.as_deref(), &program)?;
    let mut resolved = resolve(
        &profile,
        &program,
        args.config.as_deref(),
        &args.quick_grants,
    )?;
    args.workspace.apply(&mut resolved.policy.workspace)?;
    report_untrusted(&program, args.config.as_deref());
    warn_if_target_denied(&resolved.policy, &program);
    let claim = register(args.name.as_deref(), &program, &args.command)?;

    // The bundle directory is made before the fork, so the creator inherits
    // its path; the broker's CA is written into it after the broker answers.
    apply_network_flags(&mut resolved.policy, &args.network)?;
    let ca_bundle = ca_bundle_for(&resolved.policy)?;
    let ca_bundle_file = ca_bundle.as_ref().map(|dir| dir.0.join("ca-bundle.pem"));

    let hooks = Lifecycle::of(&resolved.hooks)?;
    let (wrapped, guard_in_place, decision, pins) = prepare_network(
        &mut resolved.policy,
        &args.network,
        proxy_guard_limit(args.no_isolate),
        !args.quiet && !args.json,
        ca_bundle_file.as_deref(),
        &hooks,
    )?;
    if let Wrapped::Parent(code) = wrapped {
        return Ok(code);
    }

    let target = Target {
        program,
        args: program_args,
        cwd: None,
    };

    let backend = EnforceBackend {
        // Isolation is the default: without it a nested `deny`, a `read_only`
        // island and the private `/tmp` all silently stop being enforceable.
        isolate: !args.no_isolate,
        stop_before_exec: false,
        summary: if args.json {
            Summary::Json
        } else if args.quiet {
            Summary::Quiet
        } else {
            Summary::Text
        },
        verbose: args.verbose,
        always_cgroup: false,
        implicit_write: Vec::new(),
        network: decision,
        guard_in_place,
        audit_listener: None,
        pins,
        ca_bundle: ca_bundle.as_ref().map(|dir| dir.0.clone()),
        timeout: args.timeout,
        keep_in_init: Vec::new(),
        claim,
    };
    let outcome = backend.spawn(&resolved.policy, &target)?.wait()?;
    hooks.exited(outcome.exit.code);
    let code = outcome.code();
    let ended_itself = outcome.exit.signal.is_none() && outcome.exit.timed_out.is_none();
    if code != 0
        && ended_itself
        && !args.quiet
        && !args.json
        && std::io::IsTerminal::is_terminal(&std::io::stderr())
    {
        suggest_audit(&args, code);
    }
    Ok(code)
}

/// Name the command that says what a failed program was refused.
fn suggest_audit(args: &RunArgs, code: i32) {
    let config = args.config.as_ref().map(|path| path.display().to_string());
    let mut words = vec!["bailey", "audit"];
    if let Some(config) = &config {
        words.extend(["-c", config]);
    }
    if let Some(profile) = &args.profile {
        words.extend(["-p", profile]);
    }
    let grants = &args.quick_grants;
    let paths = [
        ("--allow-read", &grants.allow_read),
        ("--allow-write", &grants.allow_write),
        ("--allow-exec", &grants.allow_exec),
        ("--read-only", &grants.read_only),
        ("--deny", &grants.deny),
        ("--allow-connect", &grants.allow_connect),
    ];
    for (flag, values) in paths {
        words.extend(values.iter().flat_map(|value| [flag, value.as_str()]));
    }
    let ports: Vec<_> = grants.allow_net.iter().map(u16::to_string).collect();
    words.extend(ports.iter().flat_map(|port| ["--allow-net", port.as_str()]));
    words.extend(args.command.iter().map(String::as_str));
    let command: Vec<_> = words
        .into_iter()
        .map(crate::strings::shell_quoted)
        .collect();
    eprintln!(
        "bailey: the program exited {code}; this shows what the policy did not grant it: {}",
        command.join(" ")
    );
}
