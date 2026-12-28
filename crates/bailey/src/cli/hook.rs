//! `bailey hook`.

use std::ffi::OsString;

use clap::Subcommand;

use crate::hook::{self, Arrival, Shell};
use crate::profiles;

#[derive(Debug, clap::Args)]
pub(crate) struct HookArgs {
    #[command(subcommand)]
    command: HookCommand,
}

#[derive(Debug, Subcommand)]
enum HookCommand {
    /// Emit integration for fish: `bailey hook fish | source`.
    Fish(HookOptions),
    /// Emit integration for bash: `eval "$(bailey hook bash)"`.
    Bash(HookOptions),
    /// Emit integration for zsh: `eval "$(bailey hook zsh)"`.
    Zsh(HookOptions),
    /// Print what the hook should say about the current directory.
    Status {
        /// Print a state, the project, the command that enters it and the
        /// message, tab separated, for the snippets.
        #[arg(long)]
        porcelain: bool,
    },
    /// List the programs `--wrap` defines functions for.
    ListWrapped,
    #[command(external_subcommand)]
    Unsupported(Vec<OsString>),
}

#[derive(Debug, clap::Args)]
struct HookOptions {
    /// Offer to enter a confined shell rather than only mentioning one.
    ///
    /// Never offers to trust a config: accepting one stays a deliberate act,
    /// away from whatever you were in the middle of.
    #[arg(long)]
    ask: bool,
    /// Enter a confined shell on arriving in a project that has one environment
    /// or a config you have trusted. `exit` leads back, and it is not entered
    /// again until you have been elsewhere.
    #[arg(long, conflicts_with = "ask")]
    enter: bool,
    /// Define a function for each program your own profiles claim, so running
    /// it by name runs it under bailey.
    #[arg(long)]
    wrap: bool,
}

impl HookOptions {
    fn snippet(&self, shell: Shell) -> String {
        let arrival = match (self.ask, self.enter) {
            (_, true) => Arrival::Enter,
            (true, _) => Arrival::Ask,
            _ => Arrival::Tell,
        };
        hook::snippet(shell, arrival, self.wrap)
    }
}

/// Emit shell integration, or answer the question it asks.
pub(crate) fn cmd_hook(args: HookArgs) -> anyhow::Result<i32> {
    match args.command {
        HookCommand::Fish(options) => print!("{}", options.snippet(Shell::Fish)),
        HookCommand::Bash(options) => print!("{}", options.snippet(Shell::Bash)),
        HookCommand::Zsh(options) => print!("{}", options.snippet(Shell::Zsh)),
        HookCommand::Status { porcelain } => match hook::notice() {
            Some(notice) if porcelain => println!("{}", notice.porcelain()),
            Some(notice) => println!("{}", notice.message),
            None => {}
        },
        HookCommand::Unsupported(words) => anyhow::bail!(
            "there is no integration for `{}`; it exists for fish, bash and zsh",
            words[0].display()
        ),
        HookCommand::ListWrapped => {
            let names = profiles::claimed_names();
            if names.is_empty() {
                println!("no programs are claimed by your profiles; add `applies_to` to one");
            }
            for name in names {
                println!("{name}");
            }
        }
    }
    Ok(0)
}
