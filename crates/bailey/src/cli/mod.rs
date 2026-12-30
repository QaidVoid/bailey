//! Command-line interface.
//!
//! Ties config resolution, bundled profiles, hook execution, backend selection,
//! and reconciliation together behind the `run`, `audit`, `ps`, `kill`,
//! `show`, `profile`, and `trust` subcommands.

pub(crate) mod audit;
pub(crate) mod cache;
pub(crate) mod changes;
pub(crate) mod doctor;
pub(crate) mod env;
pub(crate) mod explain;
pub(crate) mod flags;
pub(crate) mod hook;
pub(crate) mod live;
pub(crate) mod profile;
pub(crate) mod run;
pub(crate) mod shell;
pub(crate) mod show;
pub(crate) mod trust;

pub use crate::launch::helpers::resolve_helper;
pub use crate::launch::namespace::pasta_supports;

use std::path::PathBuf;
use std::process::ExitCode;

use clap::{Parser, Subcommand};
use nix::sys::signal::Signal;

use crate::cli::audit::{AuditArgs, cmd_audit};
use crate::cli::cache::{CacheArgs, cmd_cache};
use crate::cli::changes::{ChangesArgs, cmd_changes};
use crate::cli::doctor::cmd_doctor;
use crate::cli::env::{EnvArgs, cmd_env};
use crate::cli::flags::parse_signal;
use crate::cli::hook::{HookArgs, cmd_hook};
use crate::cli::live::{cmd_kill, cmd_ps};
use crate::cli::profile::{ProfileArgs, cmd_profile};
use crate::cli::run::{RunArgs, cmd_run};
use crate::cli::shell::{ShellArgs, cmd_shell};
use crate::cli::show::{ShowArgs, cmd_show};
use crate::cli::trust::{TrustArgs, cmd_trust, cmd_untrust};
use crate::environment;
use crate::launch::status;

/// Layered, deny-by-default sandbox for running untrusted programs on Linux.
#[derive(Debug, Parser)]
#[command(name = "bailey", version, about)]
pub(crate) struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Debug, Subcommand)]
pub(crate) enum Command {
    /// Run a target under enforcement.
    Run(RunArgs),
    /// Run a shell confined to this directory, covering everything it starts.
    Shell(ShellArgs),
    /// Run a target under audit, recording its access and reconciling it.
    Audit(AuditArgs),
    /// List the runs and environments that are live, by name.
    Ps {
        /// Print the runs as a JSON array.
        #[arg(long)]
        json: bool,
    },
    /// End a live run or environment by name, with every process in it.
    Kill {
        /// The name `bailey ps` lists the run under.
        name: String,
        /// Deliver this signal to the run's target alone instead of ending the
        /// run. A name such as `TERM` or `SIGTERM`, or a number.
        #[arg(long, value_name = "SIG", value_parser = parse_signal)]
        signal: Option<Signal>,
    },
    /// Review, commit or drop the workspace changes that runs kept.
    Changes(ChangesArgs),
    /// Give coding agents environments that persist, in which they can run
    /// sandboxes of their own.
    Env(EnvArgs),
    /// List or clear the download caches that sandboxes share.
    Cache(CacheArgs),
    /// Resolve and print the effective policy for a target.
    Show(ShowArgs),
    /// Inspect bundled profiles and generate profiles from audit traces.
    Profile(ProfileArgs),
    /// Accept a discovered config file, or list what has been accepted.
    Trust(TrustArgs),
    /// Withdraw a config file's acceptance.
    Untrust {
        /// The config file to stop applying.
        path: PathBuf,
    },
    /// Emit shell integration, so a directory's policy announces itself.
    Hook(HookArgs),
    /// Report what this host can enforce, and what each gap costs.
    Doctor,
    /// Emit a shell completion script, generated from these commands.
    Completions {
        /// The shell to generate for.
        shell: clap_complete::Shell,
    },
    /// Emit a man page, generated from these commands.
    Man,
}

/// End this process when whatever reads its output leaves, as a pager does.
pub(crate) fn end_with_the_reader() {
    unsafe { libc::signal(libc::SIGPIPE, libc::SIG_DFL) };
}

/// Parse arguments and dispatch the selected command.
pub fn run() -> ExitCode {
    environment::holder::run_if_asked();
    environment::mapping::run_if_named();
    keep_exited_children();
    let starts_a_target = starts_a_target();
    let cli = Cli::try_parse().unwrap_or_else(|error| {
        if starts_a_target && error.use_stderr() {
            let _ = error.print();
            std::process::exit(status::FAILED);
        }
        error.exit()
    });
    match dispatch(cli.command) {
        Ok(code) => ExitCode::from(code as u8),
        Err(err) => {
            eprintln!("bailey: {}", explained(&err));
            if starts_a_target {
                ExitCode::from(status::of(&err) as u8)
            } else {
                ExitCode::FAILURE
            }
        }
    }
}

/// Whether the command line names a command that exits as a target does, so that
/// the failures of bailey need a status of their own. A command line that does
/// not parse is one of them.
fn starts_a_target() -> bool {
    let mut words = std::env::args_os().skip(1);
    let mut next_is = |names: &[&str]| {
        words
            .next()
            .and_then(|word| word.into_string().ok())
            .filter(|word| names.contains(&word.as_str()))
    };
    match next_is(&["run", "shell", "audit", "env"]).as_deref() {
        Some("env") => next_is(&["enter", "exec"]).is_some(),
        command => command.is_some(),
    }
}

/// An error with its causes, leaving out any the text before it already says.
pub(crate) fn explained(error: &anyhow::Error) -> String {
    let mut text = String::new();
    for cause in error.chain().map(ToString::to_string) {
        if !text.contains(cause.trim_end()) {
            let separator = if text.is_empty() { "" } else { ": " };
            text.push_str(separator);
            text.push_str(cause.trim_end());
        }
    }
    text
}

/// Undo a caller's choice to ignore `SIGCHLD`, which is inherited and has the
/// kernel reap children before their status is read.
fn keep_exited_children() {
    unsafe { libc::signal(libc::SIGCHLD, libc::SIG_DFL) };
}

fn dispatch(command: Command) -> anyhow::Result<i32> {
    if matches!(
        command,
        Command::Ps { .. }
            | Command::Show(_)
            | Command::Profile(_)
            | Command::Doctor
            | Command::Completions { .. }
            | Command::Man
    ) {
        end_with_the_reader();
    }
    match command {
        Command::Run(args) => cmd_run(args),
        Command::Shell(args) => cmd_shell(args),
        Command::Audit(args) => cmd_audit(args),
        Command::Ps { json } => cmd_ps(json),
        Command::Kill { name, signal } => cmd_kill(&name, signal),
        Command::Changes(args) => cmd_changes(args),
        Command::Cache(args) => cmd_cache(args),
        Command::Env(args) => cmd_env(args),
        Command::Show(args) => cmd_show(args),
        Command::Profile(args) => cmd_profile(args),
        Command::Trust(args) => cmd_trust(args),
        Command::Untrust { path } => cmd_untrust(&path),
        Command::Hook(args) => cmd_hook(args),
        Command::Doctor => cmd_doctor(),
        Command::Completions { shell } => {
            // Generated rather than maintained, so it cannot drift from the
            // commands that actually exist.
            let mut command = <Cli as clap::CommandFactory>::command();
            clap_complete::generate(shell, &mut command, "bailey", &mut std::io::stdout());
            Ok(0)
        }
        Command::Man => {
            let command = <Cli as clap::CommandFactory>::command();
            clap_mangen::Man::new(command).render(&mut std::io::stdout())?;
            Ok(0)
        }
    }
}

pub(crate) fn yes_no(value: bool) -> &'static str {
    if value { "yes" } else { "no" }
}
