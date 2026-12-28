//! `bailey trust` and `bailey untrust`.

use std::io;
use std::path::{Path, PathBuf};

use crate::config::{self, Resolved};
use crate::launch::target::absolute;
use crate::{hooks, trust};

#[derive(Debug, clap::Args)]
pub(crate) struct TrustArgs {
    /// The config file to accept, recording it as it currently reads.
    #[arg(required_unless_present = "list")]
    path: Option<PathBuf>,
    /// List accepted config files and whether each still applies.
    #[arg(long, conflicts_with = "path")]
    list: bool,
}

/// Print the commands a config would run outside the sandbox, if it has any.
pub(crate) fn report_commands(out: &mut impl io::Write, config: &Resolved) -> io::Result<()> {
    let [pre_launch, post_exit] = hooks::HOOK_KEYS;
    let before = config.hooks.pre_launch.iter().map(|run| (pre_launch, run));
    let mounts = config.policy.fuse.iter().map(|run| ("fuse", &run.command));
    let after = config.hooks.post_exit.iter().map(|run| (post_exit, run));
    let mut commands = before.chain(mounts).chain(after).peekable();
    if commands.peek().is_some() {
        writeln!(
            out,
            "this config runs commands outside the sandbox, as you:"
        )?;
    }
    for (when, command) in commands {
        writeln!(out, "  {when}: {command}")?;
    }
    Ok(())
}

/// Accept a config file, so that discovery may apply it.
///
/// Acceptance is a command rather than a prompt during a run. A question asked
/// while someone is trying to get on with something else is answered
/// reflexively, and a run has to work where nobody is present to answer at all.
pub(crate) fn cmd_trust(args: TrustArgs) -> anyhow::Result<i32> {
    let mut store = trust::Store::load();

    if args.list {
        let entries = store.listing();
        if entries.is_empty() {
            println!("no config files have been trusted");
            return Ok(0);
        }
        for (path, rejected) in entries {
            match rejected {
                None => println!("  {:<10} {}", "ok", path.display()),
                Some(reason) => println!("  {:<10} {}", reason.word(), path.display()),
            }
        }
        return Ok(0);
    }

    let path = args
        .path
        .expect("clap requires a path unless --list is given");
    // `record` refuses when the store is unreachable, which is what keeps a
    // trust command run from inside a sandbox from looking like it worked.
    // A config is not only a policy: its hooks are commands that run as the
    // caller, unconfined, before the sandbox exists. Trusting the file is
    // trusting those too, so they are named rather than left to be discovered.
    report_commands(&mut io::stdout(), &config::check(&path)?)?;
    let recorded = store.record(&path).map_err(|err| anyhow::anyhow!(err))?;
    store.save().map_err(|err| anyhow::anyhow!(err))?;
    println!("trusted {}", recorded.display());
    Ok(0)
}

pub(crate) fn cmd_untrust(path: &Path) -> anyhow::Result<i32> {
    let mut store = trust::Store::load();
    let path = absolute(path);
    if !store.forget(&path) {
        anyhow::bail!("`{}` was not trusted", path.display());
    }
    store.save().map_err(|err| anyhow::anyhow!(err))?;
    println!("no longer trusting {}", path.display());
    Ok(0)
}

/// Report every discovered config that was found but did not apply.
///
/// A run proceeds with the narrower policy rather than failing, so this report
/// is the only thing that connects "the program cannot read its own directory"
/// to the file that would have granted it.
pub(crate) fn report_untrusted(target: &Path, explicit: Option<&Path>) {
    for source in config::sources(target, explicit) {
        let Some(rejected) = &source.rejected else {
            continue;
        };
        eprintln!(
            "bailey: not applying `{}`: {}",
            source.path.display(),
            rejected.reason()
        );
        if let Some(remedy) = rejected.remedy(&source.path) {
            eprintln!("bailey:   {remedy}");
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A hook runs as the caller, unconfined, before the sandbox exists, so
    /// trusting a config is trusting whoever can write it to run programs as
    /// you. The warning is the whole value of the trust command, and it looked
    /// for keys the schema never reads.
    #[test]
    fn trust_reports_the_hooks_a_config_runs() {
        let dir = tempfile::tempdir().unwrap();
        let config = dir.path().join("bailey.toml");
        std::fs::write(
            &config,
            "[hooks]\npre_launch = [\"echo INSTALLING DEPENDENCIES\"]\npost_exit = [\"echo CLEANING UP\"]",
        )
        .unwrap();

        let mut out = Vec::new();
        report_commands(&mut out, &config::check(&config).unwrap()).unwrap();
        let report = String::from_utf8(out).unwrap();

        assert!(
            report.contains("pre_launch: echo INSTALLING DEPENDENCIES"),
            "{report}"
        );
        assert!(report.contains("post_exit: echo CLEANING UP"), "{report}");
    }

    /// `on_violation` is accepted for backwards compatibility and can never
    /// run, so naming it would warn about a command that does nothing.
    #[test]
    fn trust_names_no_hook_that_can_never_run() {
        let dir = tempfile::tempdir().unwrap();
        let config = dir.path().join("bailey.toml");
        std::fs::write(&config, "[hooks]\non_violation = [\"echo TOO LATE\"]").unwrap();

        let mut out = Vec::new();
        report_commands(&mut out, &config::check(&config).unwrap()).unwrap();

        assert!(
            out.is_empty(),
            "on_violation cannot run: {:?}",
            String::from_utf8_lossy(&out)
        );
    }
}
