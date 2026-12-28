//! `bailey shell`.

use std::ffi::OsString;
use std::path::Path;

use crate::backend::enforce::Summary;
use crate::backend::world;
use crate::cli::flags::{PolicyArgs, WorkspaceArgs, parse_name};
use crate::cli::live::register;
use crate::launch::root::refuse_root;
use crate::launch::start::{Options, start};
use crate::launch::target::resolve_shell;
use crate::launch::{Launch, bare};

#[derive(Debug, clap::Args)]
pub(crate) struct ShellArgs {
    /// Name the run, for `bailey ps` and `bailey kill`. Refused when a live
    /// run holds the name. Defaults to one derived from the target.
    #[arg(long, value_parser = parse_name)]
    name: Option<String>,
    #[command(flatten)]
    pub(crate) policy: PolicyArgs,
    /// The shell to run. Defaults to `$SHELL`, then `/bin/sh`.
    #[arg(long)]
    shell: Option<OsString>,
    /// Run without namespace isolation, leaving only Landlock and seccomp.
    #[arg(long)]
    no_isolate: bool,
    /// Also print how each layer is set up.
    #[arg(short, long)]
    verbose: bool,
    #[command(flatten)]
    workspace: WorkspaceArgs,
}

/// Run a shell under the policy for the directory it was launched from.
///
/// A Landlock ruleset survives `fork` and `exec` and cannot be relaxed by the
/// process it restricts, and the namespaces are inherited the same way, so
/// everything started from the shell is confined by the same policy. That is the
/// difference between a policy that applies to the commands someone remembered
/// to prefix and one that applies to a directory.
pub(crate) fn cmd_shell(args: ShellArgs) -> anyhow::Result<i32> {
    refuse_root()?;
    let shell = resolve_shell(args.shell.as_deref())?;
    let dir = std::env::current_dir()?;

    let mut launch = Launch::of(bare(shell), &args.policy, Some(&dir))?;
    args.workspace.apply(&mut launch.policy.workspace)?;
    launch.report_rejected();
    launch.warn_if_denied();
    report_nesting();
    warn_if_home_granted(&dir);

    // Named here rather than derived from the shell, which is called `bash` in
    // every project and would give them all one home to share.
    if launch.policy.home.is_none() {
        launch.policy.home = Some(world::directory_home(&dir));
    }
    // `BAILEY_SANDBOX` comes with any confined run. This names the directory the
    // policy was resolved for, which is the part a prompt wants to show, and it
    // is a marker rather than a modified prompt because every shell spells its
    // own and the prompt belongs to the user.
    launch
        .policy
        .env
        .set
        .insert("BAILEY_SANDBOX_DIR".into(), dir.display().to_string());

    let program = &launch.target.program;
    let command = [program.as_os_str().to_owned()];
    let options = Options {
        no_isolate: args.no_isolate,
        // Before the shell takes the terminal, rather than as the user leaves.
        summary: Summary::Established,
        verbose: args.verbose,
        claim: register(args.name.as_deref(), program, &command)?,
        // The launch directory is granted for writing on the user's behalf, so
        // a narrower grant their config makes beneath it is kept narrow.
        implicit_write: vec![dir],
        ..Options::default()
    };
    Ok(start(&mut launch, options)?.code())
}

/// Report that the implicit grant covers the whole home directory.
///
/// Inherent to granting "wherever I am": launched from the home, it grants the
/// home. Refusing would mean overruling a directory the user chose, so this
/// says what happened and leaves the choice alone.
fn warn_if_home_granted(dir: &Path) {
    let Some(home) = std::env::var_os("HOME") else {
        return;
    };
    if Path::new(&home).starts_with(dir) {
        eprintln!(
            "bailey: warning: this shell was launched from `{}`, so the implicit \
             grant covers your whole home directory. Launch it from the directory \
             you meant to confine it to, or retract the grant in config.",
            dir.display()
        );
    }
}

/// Report a shell started inside a shell.
fn report_nesting() {
    let Some(outer) = std::env::var_os("BAILEY_SANDBOX_DIR") else {
        return;
    };
    eprintln!(
        "bailey: note: already inside a sandbox for `{}`. Its policy still \
         applies and this one can only narrow it further; the isolation layer \
         cannot be entered a second time.",
        Path::new(&outer).display()
    );
}
