//! `bailey shell`.

use std::path::{Path, PathBuf};

use crate::backend::enforce::{EnforceBackend, Summary};
use crate::backend::{Target, world};
use crate::cli::flags::{NetworkArgs, QuickGrants, WorkspaceArgs, apply_network_flags, parse_name};
use crate::cli::live::register;
use crate::cli::trust::report_untrusted;
use crate::hooks::Lifecycle;
use crate::launch::broker::ca_bundle_for;
use crate::launch::namespace::Wrapped;
use crate::launch::network::{prepare_network, proxy_guard_limit};
use crate::launch::root::refuse_root;
use crate::launch::target::{resolve_for_shell, resolve_shell, select_profile};

#[derive(Debug, clap::Args)]
pub(crate) struct ShellArgs {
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
    /// Profile to use as the base. Defaults to a profile that claims the shell,
    /// or to the untrusted floor.
    #[arg(short, long)]
    profile: Option<String>,
    /// The shell to run. Defaults to `$SHELL`, then `/bin/sh`.
    #[arg(long)]
    shell: Option<String>,
    /// Run without namespace isolation, leaving only Landlock and seccomp.
    #[arg(long)]
    no_isolate: bool,
    /// Also print how each layer is set up.
    #[arg(short, long)]
    verbose: bool,
    #[command(flatten)]
    pub(crate) network: NetworkArgs,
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

    let profile = select_profile(args.profile.as_deref(), &shell)?;
    let mut resolved = resolve_for_shell(
        &profile,
        &shell,
        &dir,
        args.config.as_deref(),
        args.quick_grants.layer()?.as_deref(),
    )?;
    args.workspace.apply(&mut resolved.policy.workspace)?;
    report_untrusted(&shell, args.config.as_deref());
    report_nesting();
    warn_if_home_granted(&dir);

    // Named here rather than derived from the shell, which is called `bash` in
    // every project and would give them all one home to share.
    if resolved.policy.home.is_none() {
        resolved.policy.home = Some(world::directory_home(&dir));
    }
    // `BAILEY_SANDBOX` comes with any confined run. This names the directory the
    // policy was resolved for, which is the part a prompt wants to show, and it
    // is a marker rather than a modified prompt because every shell spells its
    // own and the prompt belongs to the user.
    resolved
        .policy
        .env
        .set
        .insert("BAILEY_SANDBOX_DIR".into(), dir.display().to_string());

    let command = [shell.display().to_string()];
    let claim = register(args.name.as_deref(), &shell, &command)?;
    apply_network_flags(&mut resolved.policy, &args.network)?;
    let ca_bundle = ca_bundle_for(&resolved.policy)?;
    let ca_bundle_file = ca_bundle.as_ref().map(|dir| dir.0.join("ca-bundle.pem"));
    let hooks = Lifecycle::of(&resolved.hooks)?;
    let (wrapped, guard_in_place, decision, pins) = prepare_network(
        &mut resolved.policy,
        &args.network,
        proxy_guard_limit(args.no_isolate),
        true,
        ca_bundle_file.as_deref(),
        &hooks,
    )?;
    if let Wrapped::Parent(code) = wrapped {
        return Ok(code);
    }

    let target = Target {
        program: shell,
        args: Vec::new(),
        cwd: None,
    };

    let backend = EnforceBackend {
        isolate: !args.no_isolate,
        stop_before_exec: false,
        // Before the shell takes the terminal, rather than as the user leaves.
        summary: Summary::Established,
        verbose: args.verbose,
        always_cgroup: false,
        // The launch directory is granted for writing on the user's behalf, so
        // a narrower grant their config makes beneath it is kept narrow.
        implicit_write: vec![dir.clone()],
        network: decision,
        guard_in_place,
        audit_listener: None,
        pins,
        ca_bundle: ca_bundle.as_ref().map(|dir| dir.0.clone()),
        timeout: None,
        keep_in_init: Vec::new(),
        claim,
    };
    let outcome = backend.spawn(&resolved.policy, &target)?.wait()?;
    hooks.exited(outcome.exit.code);
    Ok(outcome.code())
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
