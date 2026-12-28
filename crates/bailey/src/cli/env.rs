//! `bailey env`.

use clap::Subcommand;
use std::ffi::OsString;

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
        /// What to call it.
        name: String,
        #[command(flatten)]
        choices: PolicyArgs,
    },
    /// Change what an environment is started with. The config file, grants and
    /// network flags given here replace all it had. The profile stays unless
    /// named.
    Update {
        /// The environment to change, which must be stopped.
        name: String,
        #[command(flatten)]
        choices: PolicyArgs,
    },
    /// Run a command in an environment, or a shell, starting it if needed.
    #[command(visible_alias = "exec")]
    Enter {
        /// The environment to enter.
        name: String,
        /// Do not say what holds in the environment.
        #[arg(long)]
        quiet: bool,
        /// The command and its arguments. Defaults to your shell.
        #[arg(trailing_var_arg = true)]
        command: Vec<OsString>,
    },
    /// List the environments, with what they use and whether they run.
    #[command(visible_alias = "ls")]
    List,
    /// Show how the project's files would change.
    Diff {
        /// The environment to look at, which may be running.
        name: String,
    },
    /// Write the project changes to the real directory, unless it changed too.
    Apply {
        /// The environment to apply, which must be stopped.
        name: String,
    },
    /// Drop the project changes and keep the home.
    Reset {
        /// The environment to reset, which must be stopped.
        name: String,
    },
    /// End every process of an environment.
    Stop {
        /// The environment to stop.
        name: String,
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

pub(crate) fn cmd_env(args: EnvArgs) -> anyhow::Result<i32> {
    environment::refuse_caller()?;
    if matches!(args.command, EnvCommand::List | EnvCommand::Diff { .. }) {
        end_with_the_reader();
    }
    match args.command {
        EnvCommand::Create { name, mut choices } => {
            let profiles = std::mem::take(&mut choices.profile);
            environment::create(&name, profiles, environment::Flags::of(choices)?)?;
        }
        EnvCommand::Update { name, mut choices } => {
            let profiles = std::mem::take(&mut choices.profile);
            environment::update(&name, profiles, environment::Flags::of(choices)?)?;
        }
        EnvCommand::Enter {
            name,
            quiet,
            command,
        } => return environment::enter(&name, &command, quiet),
        EnvCommand::List => environment::list()?,
        EnvCommand::Diff { name } => environment::diff(&name, &resolve_helper("diff")?)?,
        EnvCommand::Apply { name } => environment::apply(&name)?,
        EnvCommand::Reset { name } => environment::reset(&name)?,
        EnvCommand::Stop { name } => {
            if !environment::stop(&name)? {
                eprintln!("bailey: `{name}` is not running");
            }
        }
        EnvCommand::Remove { name, force } => environment::remove(&name, force)?,
    }
    Ok(0)
}
