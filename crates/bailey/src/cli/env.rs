//! `bailey env`.

use clap::Subcommand;
use std::ffi::OsString;

use crate::cli::changes::{PartArgs, TheirsArg};
use crate::cli::end_with_the_reader;
use crate::cli::flags::PolicyArgs;
use crate::environment;
use crate::launch::helpers::resolve_helper;

#[derive(Debug, clap::Args)]
pub(crate) struct EnvArgs {
    #[command(subcommand)]
    command: EnvCommand,
}

#[derive(Debug, Subcommand)]
enum EnvCommand {
    /// Create an environment for the current directory. Its base is the
    /// untrusted floor, unless a profile is named.
    Create {
        /// What to call it. Defaults to the name of the directory.
        name: Option<String>,
        #[command(flatten)]
        choices: PolicyArgs,
        #[command(flatten)]
        kind: KindArgs,
    },
    /// Change what an environment is started with. The config file, grants and
    /// flags given here replace all it had. The profile stays unless named.
    Update {
        /// The environment to change, which must be stopped. Defaults to
        /// the one of the current directory.
        name: Option<String>,
        #[command(flatten)]
        choices: PolicyArgs,
        #[command(flatten)]
        kind: KindArgs,
    },
    /// Run a command in an environment, or a shell, starting it if needed.
    #[command(visible_alias = "exec")]
    Enter {
        /// The environment to enter. Defaults to
        /// the one of the current directory.
        name: Option<OsString>,
        /// Do not say what holds in the environment.
        #[arg(long)]
        quiet: bool,
        /// Give the command your terminal itself, in place of one of its own.
        /// What it leaves running can then read what you type.
        #[arg(long)]
        no_terminal: bool,
        /// The command and its arguments, after `--`. Defaults to your shell.
        #[arg(trailing_var_arg = true)]
        command: Vec<OsString>,
    },
    /// List the environments, with what they use and whether they run.
    #[command(visible_alias = "ls")]
    List,
    /// Show how the project's files would change.
    Diff {
        /// The environment to look at, which may be running. Defaults to
        /// the one of the current directory.
        name: Option<String>,
        #[command(flatten)]
        ignored: IgnoredArg,
    },
    /// Write the project changes to the real directory, unless it changed too.
    Apply {
        /// The environment to apply, which must be stopped. Defaults to
        /// the one of the current directory.
        name: Option<String>,
        #[command(flatten)]
        parts: PartArgs,
        #[command(flatten)]
        theirs: TheirsArg,
        #[command(flatten)]
        ignored: IgnoredArg,
    },
    /// Drop the project changes and keep the home.
    Reset {
        /// The environment to reset, which must be stopped. Defaults to
        /// the one of the current directory.
        name: Option<String>,
        #[command(flatten)]
        parts: PartArgs,
    },
    /// End every process of an environment.
    Stop {
        /// The environment to stop. Defaults to
        /// the one of the current directory.
        name: Option<String>,
    },
    /// Delete an environment with its project changes and its home.
    #[command(visible_alias = "rm")]
    Remove {
        /// The environment to delete, which must be stopped.
        name: String,
        /// Delete it even if it holds project changes that were not applied.
        #[arg(short, long)]
        force: bool,
    },
}

#[derive(Debug, clap::Args)]
struct IgnoredArg {
    /// Take along what the project's `.gitignore` files ignore. Without this, it
    /// stays in the environment unless its path is named.
    #[arg(long)]
    ignored: bool,
}

#[derive(Debug, clap::Args)]
struct KindArgs {
    /// Give programs in it the ids that the host assigns to you, which a
    /// container engine such as Podman needs.
    #[arg(long)]
    containers: bool,
    /// Work on the project itself, so that what a program writes in it is in the
    /// real directory at once and nothing is left to apply.
    #[arg(long)]
    live: bool,
}

pub(crate) fn cmd_env(args: EnvArgs) -> anyhow::Result<i32> {
    environment::refuse_caller()?;
    if matches!(args.command, EnvCommand::List | EnvCommand::Diff { .. }) {
        end_with_the_reader();
    }
    match args.command {
        EnvCommand::Create {
            name,
            mut choices,
            kind,
        } => {
            let profiles = std::mem::take(&mut choices.profile);
            let name = name.map_or_else(environment::name_here, Ok)?;
            let flags = environment::Flags::of(choices, kind.containers, kind.live)?;
            environment::create(&name, profiles, flags)?;
        }
        EnvCommand::Update {
            name,
            mut choices,
            kind,
        } => {
            let profiles = std::mem::take(&mut choices.profile);
            let flags = environment::Flags::of(choices, kind.containers, kind.live)?;
            environment::update(&named(name)?, profiles, flags)?;
        }
        EnvCommand::Enter {
            name,
            quiet,
            no_terminal,
            command,
        } => {
            let (name, command) = split_session(name, command, std::env::args_os());
            let name = match name {
                Some(name) => name.to_string_lossy().into_owned(),
                None => environment::here()?,
            };
            return environment::enter(&name, &command, quiet, !no_terminal);
        }
        EnvCommand::List => environment::list()?,
        EnvCommand::Diff { name, ignored } => {
            environment::diff(&named(name)?, &resolve_helper("diff")?, ignored.ignored)?;
        }
        EnvCommand::Apply {
            name,
            parts,
            theirs,
            ignored,
        } => {
            let name = named(name)?;
            let parts = parts.within(&environment::project(&name)?, theirs.theirs)?;
            environment::apply(&name, parts, ignored.ignored)?;
        }
        EnvCommand::Reset { name, parts } => {
            let name = named(name)?;
            let parts = parts.within(&environment::project(&name)?, Vec::new())?;
            environment::reset(&name, &parts)?;
        }
        EnvCommand::Stop { name } => {
            let name = named(name)?;
            if !environment::stop(&name)? {
                eprintln!("bailey: `{name}` is not running");
            }
        }
        EnvCommand::Remove { name, force } => environment::remove(&name, force)?,
    }
    Ok(0)
}

/// The environment that was named, or the one of the current directory.
fn named(name: Option<String>) -> anyhow::Result<String> {
    name.map_or_else(environment::here, Ok)
}

/// Tell the name of an environment from the command to run in it.
///
/// What follows `--` is the command. Where no name came before it, the parser
/// took the first word of the command for one.
fn split_session(
    name: Option<OsString>,
    mut command: Vec<OsString>,
    line: impl Iterator<Item = OsString>,
) -> (Option<OsString>, Vec<OsString>) {
    let before: Vec<OsString> = line.skip(3).collect();
    let end = before.iter().position(|word| word == "--");
    let unnamed = end.is_some_and(|end| {
        before[..end]
            .iter()
            .all(|word| word.as_encoded_bytes().starts_with(b"-"))
    });
    if !unnamed {
        return (name, command);
    }
    command.splice(..0, name);
    (None, command)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_command_is_told_from_a_name() {
        #[derive(clap::Parser)]
        struct Line {
            #[command(subcommand)]
            env: Env,
        }
        #[derive(clap::Subcommand)]
        enum Env {
            Env(EnvArgs),
        }
        let split = |words: &[&str]| {
            let line = [&["bailey", "env", "enter"], words].concat();
            let Env::Env(args) = <Line as clap::Parser>::parse_from(&line).env;
            let EnvCommand::Enter { name, command, .. } = args.command else {
                panic!("{line:?}");
            };
            let (name, command) =
                split_session(name, command, line.iter().map(|word| OsString::from(*word)));
            let words = |words: Vec<OsString>| {
                let words = words.into_iter().map(|word| word.into_string().unwrap());
                words.collect::<Vec<_>>().join(" ")
            };
            (name.map(|name| words(vec![name])), words(command))
        };
        let work = Some("work".to_owned());
        assert_eq!(split(&[]), (None, String::new()));
        assert_eq!(split(&["work"]), (work.clone(), String::new()));
        assert_eq!(split(&["--", "ls", "-l"]), (None, "ls -l".into()));
        assert_eq!(split(&["--quiet", "--", "ls"]), (None, "ls".into()));
        assert_eq!(
            split(&["work", "--", "ls", "-l"]),
            (work.clone(), "ls -l".into())
        );
        assert_eq!(
            split(&["work", "--quiet", "--", "ls"]),
            (work.clone(), "ls".into())
        );
        assert_eq!(split(&["work", "ls", "-l"]), (work, "ls -l".into()));
    }
}
