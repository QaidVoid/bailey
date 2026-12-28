//! `bailey profile`.

use std::path::{Path, PathBuf};

use clap::Subcommand;

use crate::backend::world::World;
use crate::cli::flags::QuickGrants;
use crate::event::{Observer, Trace};
use crate::launch::firewall::pin_destinations;
use crate::launch::target::{absolute, resolve, resolve_target, select_profile, target_dir};
use crate::policy::Access;
use crate::profiles;
use crate::reconcile::{self, Finding};

#[derive(Debug, clap::Args)]
pub(crate) struct ProfileArgs {
    #[command(subcommand)]
    command: ProfileCommand,
}

#[derive(Debug, Subcommand)]
enum ProfileCommand {
    /// List the bundled profiles.
    List,
    /// Print a bundled profile, so it can be copied and edited.
    Show { name: String },
    /// Generate a deny-by-default profile from a saved audit trace.
    Generate(GenerateArgs),
}

#[derive(Debug, clap::Args)]
struct GenerateArgs {
    /// A trace file previously written with `audit --save-trace`.
    #[arg(long)]
    trace: PathBuf,
    /// The target the trace was recorded for, used to resolve the base policy.
    #[arg(long)]
    target: PathBuf,
    /// Explicit config file used when resolving the base policy.
    #[arg(short, long)]
    config: Option<PathBuf>,
    /// Profile used as the base when resolving. Defaults as `run` does.
    #[arg(short, long)]
    profile: Option<String>,
    /// Include high-risk access (egress, credentials) in the generated profile.
    #[arg(long)]
    include_high_risk: bool,
    /// Generate from a trace that is known to be missing events.
    #[arg(long)]
    accept_truncated: bool,
}

pub(crate) fn cmd_profile(args: ProfileArgs) -> anyhow::Result<i32> {
    match args.command {
        ProfileCommand::List => {
            for profile in profiles::ALL {
                let marker = if profile.name == profiles::DEFAULT {
                    " (default base)"
                } else {
                    ""
                };
                println!("{}{}", profile.name, marker);
                println!("  {}", profile.description);
            }
            let yours = profiles::user_profiles();
            if !yours.is_empty() {
                println!("\nyours:");
                for (name, path) in yours {
                    println!("{name}");
                    println!("  {}", path.display());
                }
            }
            Ok(0)
        }
        ProfileCommand::Show { name } => {
            let source = profiles::source(&name).map_err(|err| anyhow::anyhow!(err))?;
            print!("{}", source.toml());
            Ok(0)
        }
        ProfileCommand::Generate(args) => cmd_profile_generate(args),
    }
}

/// The policy as it stood at run time, including what the sandbox provides on
/// its own.
///
/// The private home and the terminal are provided by the backend rather than
/// written in anyone's config, so a plain reconciliation reports a program
/// reading its own settings, or writing to its own terminal, as ungranted
/// access. Every audited program does that, and a findings list full of what the
/// sandbox itself handed over is one nobody reads. The terminal matters twice
/// over: a generated profile would name this session's pty, which is a different
/// number tomorrow.
pub(crate) fn policy_with_own_storage(
    policy: &crate::policy::Policy,
    target: &Path,
) -> crate::policy::Policy {
    let mut effective = policy.clone();
    // Audit does not isolate, so the home the target used is the host one.
    let world = World::derive(target, policy, false);
    for path in world.home_host.into_iter().chain(world.terminal) {
        effective.filesystem.push(crate::policy::FsRule {
            path,
            access: Access::READ | Access::WRITE,
            at: None,
        });
    }
    effective
}

fn cmd_profile_generate(args: GenerateArgs) -> anyhow::Result<i32> {
    let text = std::fs::read_to_string(&args.trace)?;
    let trace: Trace = serde_json::from_str(&text).map_err(|err| {
        anyhow::anyhow!(
            "`{}` is not a trace this build understands ({err}). Record a new one with `bailey audit --save-trace`",
            args.trace.display()
        )
    })?;
    trace.check_version().map_err(|err| anyhow::anyhow!(err))?;

    if trace.is_truncated() && !args.accept_truncated {
        anyhow::bail!(
            "this trace is missing {} access(es), so a profile generated from it \
             would grant less than the target needs; pass --accept-truncated to \
             proceed anyway",
            trace.dropped
        );
    }

    let named = args.target.to_string_lossy();
    let target = resolve_target(&named).unwrap_or_else(|_| absolute(&args.target));
    let profile = select_profile(args.profile.as_deref(), &target)?;
    let resolved = resolve(
        &profile,
        &target,
        args.config.as_deref(),
        &QuickGrants::default(),
    )?;
    let target_dir = target_dir(&target);

    let effective = policy_with_own_storage(&resolved.policy, &target);
    let pins = pin_destinations(&effective)?;
    let findings = reconcile::reconcile(&trace.events, &effective, &pins, &target_dir);

    // Counted apart from the high-risk ones. A finding whose path could not be
    // resolved is dropped whatever the flags say, so folding it into the
    // high-risk count would report a number that disagrees with the list
    // `bailey audit` printed, and would offer a flag that does not bring it
    // back.
    let unresolved = findings.iter().filter(|finding| finding.unresolved).count();
    let excluded = findings
        .iter()
        .filter(|finding| !finding.unresolved && !finding.denied && finding.risk.is_high())
        .count();
    let denied = findings.iter().filter(|finding| finding.denied).count();
    let selected: Vec<Finding> = findings
        .into_iter()
        .filter(|finding| args.include_high_risk || !finding.risk.is_high())
        .collect();

    if excluded > 0 && !args.include_high_risk {
        eprintln!(
            "bailey: excluded {excluded} high-risk access(es); pass --include-high-risk to add them"
        );
    }
    if denied > 0 {
        eprintln!(
            "bailey: skipped {denied} access(es) that a denial or a read-only path in the \
             policy refuses, which no grant changes"
        );
    }
    if unresolved > 0 {
        eprintln!(
            "bailey: skipped {unresolved} access(es) whose path could not be resolved, so the \
             profile does not grant them. They are relative paths, which the recorder cannot \
             place after the fact; audit the target by its absolute path to resolve them."
        );
    }
    if trace.is_truncated() {
        println!(
            "# Generated from an incomplete trace: {} access(es) were not recorded.",
            trace.dropped
        );
    }
    if let Some(reason) = &trace.loss {
        println!("# {reason}.");
    }
    if trace.observer == Observer::Seccomp {
        println!(
            "# Recorded with the seccomp fallback observer, which is less complete than \
             eBPF: kernel-internal opens (the ELF and script interpreters) are not \
             seen, a racing writer can skew the trace, and every observed open, exec \
             and connect waits for bailey."
        );
        eprintln!(
            "bailey: note: this trace was recorded with the seccomp fallback observer, \
             which is less complete than eBPF; the generated profile carries the same \
             note"
        );
    }
    // What this grants is the difference between the trace and the policy it was
    // reconciled against, so on its own it is not a policy that runs anything.
    if args.config.is_some() || args.profile.is_some() {
        let base = match (&args.config, &args.profile) {
            (Some(config), _) => format!("-c {}", config.display()),
            (_, Some(profile)) => format!("-p {profile}"),
            _ => unreachable!("one of the two is set"),
        };
        println!("# Grants what `{base}` did not. Use it alongside that, not instead of it.");
    }
    if !resolved.policy.env.set.is_empty() {
        println!(
            "# The environment is not generated: `[env]` settings such as PATH are not \
             accesses, so nothing in a trace can imply them. Carry them over yourself."
        );
    }
    let (profile, withheld) = reconcile::generate_profile(&selected);
    if !withheld.is_empty() {
        eprintln!(
            "bailey: never generated {} access(es): {}. Write any grant you still \
             want by hand; no flag changes this.",
            withheld.len(),
            withheld.join(", ")
        );
    }
    print!("{profile}");
    match trace.usage.as_ref() {
        None => println!("# Resource peaks: recorded before peaks were measured."),
        Some(usage) => match reconcile::suggest_resources(usage, &resolved.policy.resources) {
            Some(block) => print!("{block}"),
            // Nothing to suggest: the recorded reasons say what was lost.
            None => {
                for reason in &usage.unmeasured {
                    println!("# {reason}");
                }
            }
        },
    }
    Ok(0)
}
