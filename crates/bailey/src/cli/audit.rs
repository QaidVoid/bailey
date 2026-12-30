//! `bailey audit`, and what it says of its findings.

use std::ffi::OsString;
use std::io;
use std::path::{Path, PathBuf};
use std::time::Duration;

use crate::backend::audit::{AuditBackend, ObserverChoice};
use crate::backend::probe;
use crate::cli::explain::{Explanation, Invocation, Observation, ungranted};
use crate::cli::flags::{PolicyArgs, WorkspaceArgs, parse_name, parse_timeout};
use crate::cli::live::{register, unregistered};
use crate::event::Observer;
use crate::hooks::Lifecycle;
use crate::launch::Launch;
use crate::launch::firewall::pin_destinations;
use crate::launch::network::collect_publish_ports;
use crate::launch::root::refuse_root;
use crate::launch::target::split_command;
use crate::policy::Egress;

#[derive(Debug, clap::Args)]
pub(crate) struct AuditArgs {
    /// Name the run, for `bailey ps` and `bailey kill`. Refused when a live
    /// run holds the name. Defaults to one derived from the target.
    #[arg(long, value_parser = parse_name, conflicts_with = "unconfined")]
    name: Option<String>,
    #[command(flatten)]
    policy: PolicyArgs,
    #[command(flatten)]
    workspace: WorkspaceArgs,
    /// Write the recorded access trace to this file as JSON.
    #[arg(long)]
    save_trace: Option<PathBuf>,
    /// Namespace isolation, which an audit does not use and rejects.
    #[arg(long)]
    isolate: bool,
    /// Run the target with no confinement at all. It will have your full
    /// authority for the duration of the audit.
    #[arg(long)]
    unconfined: bool,
    /// Which observer records the trace. `auto` prefers the eBPF helper and
    /// falls back to seccomp notification when it cannot run; `seccomp` is
    /// the fallback alone, which needs Linux 5.5 or newer and records less.
    #[arg(long, value_enum, default_value_t = ObserverChoice::default())]
    observer: ObserverChoice,
    /// End the run once this long has passed since the target was executed,
    /// and exit with 124. A number of seconds, or a number followed by `s`,
    /// `m` or `h`.
    #[arg(long, value_name = "DURATION", value_parser = parse_timeout, conflicts_with = "unconfined")]
    timeout: Option<Duration>,
    /// The target executable, followed by its own arguments.
    #[arg(required = true, num_args = 1.., trailing_var_arg = true, allow_hyphen_values = true)]
    command: Vec<OsString>,
}

pub(crate) fn cmd_audit(args: AuditArgs) -> anyhow::Result<i32> {
    refuse_root()?;
    if args.isolate {
        anyhow::bail!(
            "an audit does not use namespace isolation, so that its trace names the \
             paths of the host. `bailey run --explain` records a run with isolation."
        );
    }
    let target = split_command(args.command.clone())?;
    let mut launch = Launch::of(target, &args.policy, None)?;
    launch.work_in(&args.workspace)?;
    if let Some(project) = &launch.policy.workspace.overlay {
        anyhow::bail!(
            "the policy names a workspace overlay on `{}`, which needs isolation; an audit \
             runs without it, so the target would write the real directory. Audit without \
             the overlay, or enforce with `bailey run`.",
            project.display()
        );
    }
    launch.report_rejected();
    if !launch.policy.caches.is_empty() {
        launch.policy.caches.clear();
        eprintln!("bailey: the shared caches are left out, since an audit has no isolation");
    }

    // The target listens on the host itself here, so what a run would publish
    // is a port it means to bind.
    let published = collect_publish_ports(&launch.policy, false)?;
    let network = &mut launch.policy.network;
    network.publish_ports.clear();
    if !network.bind_ports.is_empty() || network.egress != Egress::AllowAll {
        network.bind_ports.extend(&published);
    }
    let Launch { target, policy, .. } = &launch;

    // Resolved on the host before the target starts, so an unresolvable name
    // refuses the run rather than auditing against a rule that cannot match.
    let pins = pin_destinations(policy)?;

    let claim = if args.unconfined {
        unregistered("an unconfined audit has no sandbox to end");
        None
    } else {
        register(args.name.as_deref(), &target.program, &args.command)?
    };
    // Audit runs in the host namespace by design, so a policy whose mode asks
    // for more than Landlock's TCP rules reports the gap rather than quietly
    // skipping it. The findings stay about what was recorded.
    if !args.unconfined {
        if let Some((addr, port)) = policy
            .network
            .broker
            .and_then(crate::policy::Broker::external)
        {
            eprintln!(
                "bailey: note: audit runs in the host namespace, so the broker \
                 at {addr}:{port} ({}) is not applied; the trace records what \
                 Landlock's TCP rules allow alone",
                policy.network.broker_source.as_deref().unwrap_or("unknown")
            );
        } else if policy.network.mode == crate::policy::NetworkMode::Private {
            eprintln!(
                "bailey: note: audit runs in the host namespace, so the private \
                 network set by {} is not applied; the trace records what \
                 Landlock's TCP rules allow alone",
                policy.network.mode_source
            );
        }
    }
    if args.observer != ObserverChoice::Seccomp {
        for candidate in probe::helper_candidates() {
            if let probe::HelperCheck::Refused(reason) = &candidate.check {
                eprintln!(
                    "bailey: warning: refused audit helper {}: {reason}",
                    candidate.path.display()
                );
            }
        }
    }
    let backend = AuditBackend {
        unconfined: args.unconfined,
        observer: args.observer,
        timeout: args.timeout,
        claim,
    };
    let unwritable = |path: &Path, error: &dyn std::fmt::Display| {
        anyhow::anyhow!("the trace `{}` cannot be written: {error}", path.display())
    };
    if let Some(path) = &args.save_trace {
        let parent = path
            .parent()
            .filter(|parent| !parent.as_os_str().is_empty());
        let writable = if path.exists() {
            std::fs::OpenOptions::new()
                .append(true)
                .open(path)
                .map(drop)
        } else {
            nix::unistd::access(
                &parent.unwrap_or(Path::new(".")).join("."),
                nix::unistd::AccessFlags::W_OK,
            )
            .map_err(Into::into)
        };
        writable.map_err(|error: io::Error| unwritable(path, &error))?;
    }
    let hooks = Lifecycle::of(&launch.hooks)?;
    hooks.begin()?;
    let (exit, trace) = backend.run_and_record(policy, target)?;
    hooks.exited(exit.code);
    drop(hooks);

    if trace.is_truncated() {
        eprintln!(
            "bailey: warning: {} access(es) could not be recorded; this trace is incomplete",
            trace.dropped
        );
    }
    if let Some(reason) = &trace.loss {
        eprintln!("bailey: note: {reason}");
    }

    let mut unsaved = None;
    if let Some(path) = &args.save_trace {
        let text = serde_json::to_string_pretty(&trace)?;
        match std::fs::write(path, text) {
            Ok(()) => eprintln!("bailey: wrote trace to {}", path.display()),
            Err(error) => unsaved = Some(unwritable(path, &error)),
        }
    }

    let mut policy = policy.clone();
    policy.network.bind_ports.extend(&published);
    let program = &target.program;
    let ungranted = ungranted(&trace, &policy, program, &pins, Observation::Audit);
    let explanation = Explanation::of(ungranted);
    let invocation = Invocation::new(&args.policy, Vec::new(), &args.command);
    let saved = args.save_trace.as_deref().filter(|_| unsaved.is_none());
    print!("{}", explanation.told("audit", exit, &invocation, saved));
    if trace.observer == Observer::Seccomp {
        eprintln!(
            "bailey: note: recorded with the seccomp fallback observer, which is less \
             complete than eBPF: it does not see the opens the kernel makes on the \
             target's behalf (the ELF and script interpreters), a racing writer can \
             skew what was recorded, and every observed open, exec and connect waits \
             for bailey"
        );
    }
    unsaved.map_or(Ok(exit.code), Err)
}
