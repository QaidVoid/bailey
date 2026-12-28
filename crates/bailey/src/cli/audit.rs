//! `bailey audit`, and what it says of its findings.

use std::io;
use std::path::{Path, PathBuf};
use std::time::Duration;

use crate::backend::audit::{AuditBackend, ObserverChoice};
use crate::backend::enforce::{Exit, describe_duration};
use crate::backend::{Target, probe, world};
use crate::cli::flags::{QuickGrants, parse_name, parse_timeout};
use crate::cli::live::{register, unregistered};
use crate::cli::profile::policy_with_own_storage;
use crate::cli::trust::report_untrusted;
use crate::event::Observer;
use crate::hooks::Lifecycle;
use crate::launch::firewall::pin_destinations;
use crate::launch::root::refuse_root;
use crate::launch::target::{resolve, select_profile, split_command, target_dir};
use crate::reconcile::{self, Finding, Risk};

#[derive(Debug, clap::Args)]
pub(crate) struct AuditArgs {
    /// Name the run, for `bailey ps` and `bailey kill`. Refused when a live
    /// run holds the name. Defaults to one derived from the target.
    #[arg(long, value_parser = parse_name, conflicts_with = "unconfined")]
    name: Option<String>,
    /// Explicit config file, taking highest precedence.
    #[arg(short, long)]
    config: Option<PathBuf>,
    /// Profile to use as the base. Defaults to a profile that claims this
    /// target, or to the untrusted floor.
    #[arg(short, long)]
    profile: Option<String>,
    #[command(flatten)]
    quick_grants: QuickGrants,
    /// Write the recorded access trace to this file as JSON.
    #[arg(long)]
    save_trace: Option<PathBuf>,
    /// Namespace isolation, which audit cannot use yet and rejects.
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
    command: Vec<String>,
}

pub(crate) fn cmd_audit(args: AuditArgs) -> anyhow::Result<i32> {
    refuse_root()?;
    if args.isolate {
        anyhow::bail!(
            "`audit` cannot use namespace isolation yet: the recorder needs the \
             target stopped at exec, and that stop is not inherited across the \
             fork that puts it in a PID namespace. Audit without `--isolate`, or \
             enforce with `bailey run`."
        );
    }
    let (program, program_args) = split_command(args.command.clone())?;
    let profile = select_profile(args.profile.as_deref(), &program)?;
    let resolved = resolve(
        &profile,
        &program,
        args.config.as_deref(),
        &args.quick_grants,
    )?;
    if let Some(project) = &resolved.policy.workspace.overlay {
        anyhow::bail!(
            "the policy names a workspace overlay on `{}`, which needs isolation; an audit \
             runs without it, so the target would write the real directory. Audit with a \
             config that names no overlay, or enforce with `bailey run`.",
            project.display()
        );
    }
    report_untrusted(&program, args.config.as_deref());
    let target_dir = target_dir(&program);
    let target = Target {
        program,
        args: program_args,
        cwd: None,
    };

    // Resolved on the host before the target starts, so an unresolvable name
    // refuses the run rather than auditing against a rule that cannot match.
    let pins = pin_destinations(&resolved.policy)?;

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
        if let Some((addr, port)) = resolved
            .policy
            .network
            .broker
            .and_then(crate::policy::Broker::external)
        {
            eprintln!(
                "bailey: note: audit runs in the host namespace, so the broker \
                 at {addr}:{port} ({}) is not applied; the trace records what \
                 Landlock's TCP rules allow alone",
                resolved
                    .policy
                    .network
                    .broker_source
                    .as_deref()
                    .unwrap_or("unknown")
            );
        } else if resolved.policy.network.mode == crate::policy::NetworkMode::Private {
            eprintln!(
                "bailey: note: audit runs in the host namespace, so the private \
                 network set by {} is not applied; the trace records what \
                 Landlock's TCP rules allow alone",
                resolved.policy.network.mode_source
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
        // Not defaulted on, unlike `run`: see the check above.
        isolate: false,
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
    let hooks = Lifecycle::of(&resolved.hooks)?;
    hooks.begin()?;
    let (exit, trace) = backend.run_and_record(&resolved.policy, &target)?;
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
    if let Some(path) = args.save_trace.as_ref().filter(|_| unsaved.is_none()) {
        // Carrying this run's flags across matters more than it looks: generating
        // against a different policy reconciles the same trace against different
        // grants, and reports a wildly different set of findings without saying
        // that is what happened.
        let mut flags = String::new();
        if let Some(config) = &args.config {
            flags.push_str(&format!(" -c {}", config.display()));
        }
        if let Some(profile) = &args.profile {
            flags.push_str(&format!(" -p {profile}"));
        }
        eprintln!("bailey: turn it into a policy with the same policy this run used:");
        eprintln!(
            "bailey:   bailey profile generate{flags} --trace {} --target {}",
            path.display(),
            target.program.display()
        );
    }

    let effective = policy_with_own_storage(&resolved.policy, &target.program);
    let findings = reconcile::reconcile(&trace.events, &effective, &pins, &target_dir);
    print_findings(&findings, exit);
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

/// Report what the run touched that the policy does not grant.
///
/// The exit status is part of the report. A trace is only evidence about the
/// work the target actually did, so "nothing ungranted" from a run that failed
/// says nothing about whether the policy is sufficient: the target may have
/// stopped long before reaching what it needs.
fn print_findings(findings: &[Finding], exit: Exit) {
    if findings.is_empty() {
        println!("{}", nothing_observed(exit));
        return;
    }
    let exit_code = exit.code;
    if let Some(timeout) = exit.timed_out {
        println!(
            "audit: the run was ended by its timeout of {}, so this trace may stop \
             short of what it needs",
            describe_duration(timeout)
        );
    } else if exit_code != 0 {
        println!(
            "audit: the target exited {exit_code}, so this trace may stop short of what \
             it needs"
        );
        if let Some(hint) = command_not_found_hint(exit_code) {
            println!("{hint}");
        }
    }

    let (denied, open): (Vec<_>, Vec<_>) = findings.iter().partition(|f| f.denied);
    let (unresolved, known): (Vec<_>, Vec<_>) = open.into_iter().partition(|f| f.unresolved);
    let (high, low): (Vec<_>, Vec<_>) = known.into_iter().partition(|f| f.risk.is_high());

    println!("audit: {} ungranted access(es) observed", findings.len());
    if !high.is_empty() {
        println!("\nHIGH RISK (review before granting):");
        for finding in high {
            let reason = match &finding.risk {
                Risk::High(reason) => reason.as_str(),
                Risk::Low => "",
            };
            println!("  [{:?}] {} ({reason})", finding.kind, describe(finding));
        }
    }
    if !low.is_empty() {
        println!("\nroutine (safe to grant):");
        for finding in low {
            println!("  [{:?}] {}", finding.kind, describe(finding));
        }
    }
    if !denied.is_empty() {
        println!("\nrefused by a denial or a read-only path in the policy, whatever it grants:");
        for finding in denied {
            println!("  [{:?}] {}", finding.kind, describe(finding));
        }
    }
    if !unresolved.is_empty() {
        println!("\nunresolved (relative paths whose directory could not be read):");
        for finding in unresolved {
            println!("  [{:?}] {}", finding.kind, describe(finding));
        }
    }
}

/// What to say when a trace holds nothing the policy does not already grant.
///
/// From a run that worked, that is the answer everyone wants. From one that
/// failed it is close to meaningless, and reads like a clean bill of health,
/// which is the worst way for this to be wrong.
fn nothing_observed(exit: Exit) -> String {
    if let Some(timeout) = exit.timed_out {
        return format!(
            "audit: no ungranted access observed before the run was ended by its timeout \
             of {}. Nothing here says the policy is sufficient.",
            describe_duration(timeout)
        );
    }
    let exit_code = exit.code;
    if exit_code == 0 {
        return "audit: no ungranted access observed".into();
    }
    let mut message = format!(
        "audit: no ungranted access observed, but the target exited {exit_code}, so this \
         trace is of a run that did not do its work. Nothing here says the policy is \
         sufficient."
    );
    if let Some(hint) = command_not_found_hint(exit_code) {
        message.push('\n');
        message.push_str(&hint);
    }
    message
}

/// Explain the status a shell returns for a program it could not find.
///
/// The way to get it here is an interpreter: a `#!/usr/bin/env foo` script whose
/// `foo` lives under the home, which the built `PATH` does not name. Nothing is
/// recorded for it either, because a program that never looks somewhere never
/// opens anything there, and the trace can only hold what was opened.
fn command_not_found_hint(exit_code: i32) -> Option<String> {
    (exit_code == 127).then(|| {
        format!(
            "audit: 127 is what a shell returns for a program it could not find, and \
             nothing is recorded for a path that was never looked at. The sandbox PATH \
             is `{}`, so an interpreter installed under your home is not on it. Grant \
             its directory and pass PATH through, or name it by absolute path.",
            world::SANDBOX_PATH
        )
    })
}

fn describe(finding: &Finding) -> String {
    use crate::event::Resource;
    match &finding.resource {
        Resource::Path(path) => path.display().to_string(),
        Resource::Net { host, port } => match host {
            Some(host) => format!("{host}:{port}"),
            None => format!("port {port}"),
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn exited(code: i32) -> Exit {
        Exit {
            code,
            signal: None,
            timed_out: None,
        }
    }

    #[test]
    fn a_timed_out_audit_does_not_read_as_the_targets_failure() {
        let ended = Exit {
            code: 124,
            signal: None,
            timed_out: Some(Duration::from_secs(5)),
        };
        let said = nothing_observed(ended);
        assert!(said.contains("timeout of 5s"), "{said}");
        assert!(!said.contains("exited 124"), "{said}");
    }

    #[test]
    fn a_clean_trace_from_a_failed_run_is_not_a_clean_bill_of_health() {
        let worked = nothing_observed(exited(0));
        assert_eq!(worked, "audit: no ungranted access observed");

        let failed = nothing_observed(exited(1));
        assert!(failed.contains("did not do its work"), "{failed}");
        assert!(
            !failed.contains("127 is what a shell returns"),
            "the interpreter hint belongs to 127 alone: {failed}"
        );

        // The case that prompted this: a `#!/usr/bin/env node` script whose node
        // is installed under the home, so nothing is ever opened to record.
        let missing = nothing_observed(exited(127));
        assert!(missing.contains("did not do its work"), "{missing}");
        assert!(missing.contains(world::SANDBOX_PATH), "{missing}");
    }
}
