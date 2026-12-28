//! What a run says about the parts of its policy that hold in a different way than written.

use std::path::PathBuf;

use crate::backend::enforce::prepare::Ground;
use crate::backend::enforce::ruleset::{ABI_SOCKET_CONNECT, CONNECT_SKIP_REASON};
use crate::backend::network::{self, NetworkDecision, NetworkMode};
use crate::backend::report::RunReport;
use crate::backend::world::{self, World};
use crate::launch::firewall::Pin;
use crate::policy::{self, Policy};

/// Report each layer this run stands on, and each it goes without.
pub(super) fn report_layers(
    policy: &Policy,
    mode: NetworkMode,
    ground: Ground,
    report: &mut RunReport,
) {
    let Ground {
        userns,
        nested,
        inherited,
    } = ground;
    let keep_mount = policy.self_fuse;
    // Asked of the kernel rather than assumed, and then asked of the run:
    // on a host without Landlock the ruleset still applies without error
    // and enforces nothing, so claiming it here would report a boundary
    // that is not there. The same is true of a run that keeps the mount
    // power, because a Landlock domain and a new filesystem cannot coexist
    // and the ruleset is the half that gives way.
    match crate::backend::probe::landlock_abi() {
        Some(_) if !keep_mount => report.applied("landlock"),
        Some(_) => report.skipped(
            "landlock",
            "self_fuse keeps the mount power a Landlock domain would remove",
        ),
        None => report.skipped("landlock", "the kernel does not provide Landlock"),
    }
    // Named with a count so a run that lists three sockets reads
    // differently from one that lists none: the count is what tells a
    // broken config (zero where the display should be) from an enforcing
    // one.
    let listed_connect = policy
        .filesystem
        .iter()
        .filter(|rule| rule.access.contains(policy::Access::CONNECT))
        .count();
    let socket_connect_abi =
        crate::backend::probe::landlock_abi().is_some_and(|abi| abi >= ABI_SOCKET_CONNECT);
    if listed_connect > 0 {
        if keep_mount {
            report.skipped(
                "socket connect control",
                "it is part of landlock, which self_fuse leaves out",
            );
        } else if socket_connect_abi {
            report.applied(&format!("unix socket connect ({listed_connect} listed)"));
        } else {
            report.skipped("socket connect control", CONNECT_SKIP_REASON);
        }
    }
    report.applied("seccomp");
    if policy.self_fuse {
        report.applied("self-serve fuse mounts");
    }
    match mode {
        NetworkMode::Isolated => report.applied("network namespace"),
        NetworkMode::Private => report.applied("network namespace (private)"),
        NetworkMode::Brokered => match policy.network.broker {
            Some(crate::policy::Broker::Builtin) => report.applied("egress broker (built-in)"),
            Some(crate::policy::Broker::External(..)) => report.applied("egress broker (external)"),
            None => report.applied("egress broker"),
        },
        NetworkMode::LandlockOnly => match inherited {
            network::Inherited::IsolatedNamespace | network::Inherited::PrivateNamespace => {
                report.applied("network namespace (inherited)")
            }
            network::Inherited::Brokered => report.applied("egress broker (inherited)"),
            _ if nested => report.skipped(
                "network namespace",
                "inside a sandbox that did not create one, so only TCP is restricted",
            ),
            // A policy that allows egress cannot use an empty namespace,
            // which is a consequence of the policy rather than a gap in
            // the host.
            _ if !userns => report.skipped(
                "network namespace",
                "unprivileged user namespaces unavailable, so only TCP is restricted",
            ),
            _ => {}
        },
    }
}

/// Report what chose the network mode, and what that mode admits.
pub(super) fn report_decision(
    decision: &NetworkDecision,
    policy: &Policy,
    pins: &[Pin],
    report: &mut RunReport,
) {
    let chosen = format!(
        "network mode: {} ({}: {})",
        decision.mode.name(),
        decision.source,
        decision.reason
    );
    if decision.mode == NetworkMode::LandlockOnly {
        report.applied(&chosen);
    } else {
        report.detail(chosen);
    }
    // The destination rules are the private namespace's boundary, so
    // the run names what it admits and drops: a summary that only
    // named the mode would leave a policy naming ten hosts
    // indistinguishable from one naming none. A brokered run enforces
    // none of them, and its reason above says so.
    if decision.mode == NetworkMode::Private {
        report.detail(format!(
            "egress destinations: {}; {}",
            egress_destinations_report(policy, pins).join("; "),
            dns_destinations_report(policy)
        ));
    }
    // A Landlock-only run still carries its own TCP port verdicts,
    // and a summary that named only the mode would leave a run
    // restricting ten ports indistinguishable from one restricting
    // none. Deny, UDP and DNS verdicts cannot exist in this mode:
    // they need the namespace it could not build, and the decision
    // refuses them before the run starts.
    if decision.mode == NetworkMode::LandlockOnly {
        report.detail(format!(
            "egress destinations (Landlock): {}",
            egress_destinations_report(policy, pins).join("; ")
        ));
    }
}

/// Say that the target does not start where the caller is, or sees only a part
/// of that.
pub(super) fn note_hidden_directory(world: &World, report: &mut RunReport) {
    if world.cwd != world.home_inside {
        return report.note(
            "warning: the target sees only what the policy grants in the current directory. \
             Pass `--allow-read .` to show it all of that, and `--allow-write .` to let it \
             change files there."
                .to_owned(),
        );
    }
    let landed = world
        .home_host
        .as_deref()
        .unwrap_or(world.cwd.as_path())
        .display();
    report.note(format!(
        "warning: the target cannot see the current directory, so it \
         starts in its private home, {landed}. Pass `--allow-read .` \
         to show it the directory, and `--allow-write .` to let it \
         change files there."
    ));
}

/// Report the grants that name another place, which only a reconstructed root
/// has.
pub(super) fn report_unplaced_grants(policy: &Policy, report: &mut RunReport) {
    for rule in &policy.filesystem {
        if let Some(at) = &rule.at {
            let placed = format!("placing {} at {}", rule.path.display(), at.display());
            report.skipped(&placed, "without isolation it stays at its own path");
        }
    }
}

/// Report a run that asked for isolation and is given none of its own, which a
/// run inside another does not need: it cannot leave the one it is in.
pub(super) fn report_missing_isolation(nested: bool, report: &mut RunReport) {
    if nested && world::root_is_private() {
        report.applied("namespace isolation (inherited)");
        return;
    }
    let reason = if nested {
        "the run this one is inside has none, and one cannot be built here"
    } else {
        "unprivileged user namespaces unavailable"
    };
    report.skipped("namespace isolation", reason);
    report.note(
        "warning: unprivileged user namespaces unavailable; \
         running without namespace isolation",
    );
}

/// Describe the destination rules a private run enforces, for the summary.
///
/// Each allow rule with its protocol and port, each pinned name with the
/// addresses it resolved to, each deny rule, and whether DNS questions are
/// answered. One line, so the enforced list stays one list.
pub(super) fn egress_destinations_report(
    policy: &Policy,
    pins: &[crate::launch::firewall::Pin],
) -> Vec<String> {
    use crate::policy::{Destination, Egress};

    let mut parts: Vec<String> = Vec::new();
    if let Egress::Allow(rules) = &policy.network.egress {
        for rule in rules {
            let mut part = match rule.port {
                Some(port) => format!("{} {}:{port}", rule.protocol.name(), rule.host),
                None => format!("{} {}", rule.protocol.name(), rule.host),
            };
            if let Destination::Name(name) = &rule.host
                && let Some(pin) = pins.iter().find(|pin| &pin.name == name)
                && !pin.addresses.is_empty()
            {
                let addresses: Vec<String> = pin
                    .addresses
                    .iter()
                    .map(|address| address.to_string())
                    .collect();
                part.push_str(&format!(" pinned to {}", addresses.join(" ")));
            }
            parts.push(part);
        }
    }
    for rule in &policy.network.deny {
        match rule.port {
            Some(port) => parts.push(format!("deny {}:{port}", rule.host)),
            None => parts.push(format!("deny {}", rule.host)),
        }
    }
    parts
}

/// The DNS tail of the destinations report: only a run whose netfilter
/// table carries the DNS verdict may name one.
pub(super) fn dns_destinations_report(policy: &Policy) -> String {
    if policy.network.dns_allowed() {
        "dns answered by the forwarder".to_owned()
    } else {
        "dns dropped".to_owned()
    }
}

/// Report denials that cannot be honored without the isolation layer.
///
/// A denial beneath a granted parent is enforced by covering the path over
/// inside the mount namespace. With isolation off there is no mechanism for it,
/// so the run says so rather than leaving the policy quietly weaker than it
/// reads.
/// Say when a narrower grant is widened by an implicit write root.
///
/// Landlock rights are additive, so a `read` grant beneath a directory the run
/// grants for writing, such as the one a confined shell starts in, is writable
/// however narrowly it was written. The isolation layer takes the right back by
/// remounting the narrower path read-only; without a mount namespace there is
/// no way to subtract it, so the only honest thing is to say so.
pub(super) fn report_widened_grants(
    policy: &Policy,
    implicit_write: &[PathBuf],
    nested: bool,
    report: &mut RunReport,
) {
    let remedy = if nested {
        "this run is inside another sandbox, which cannot build a second world"
    } else {
        "drop `--no-isolate` to keep it read-only"
    };
    for rule in &policy.filesystem {
        if rule.access.contains(policy::Access::WRITE) {
            continue;
        }
        let Some(root) = implicit_write
            .iter()
            .find(|root| rule.path.starts_with(root) && rule.path != **root)
        else {
            continue;
        };
        report.note(format!(
            "warning: `{}` is granted read-only but sits inside `{}`, which this \
             run grants for writing, so it is writable. {remedy}.",
            rule.path.display(),
            root.display()
        ));
    }
}

pub(super) fn report_unenforceable_denials(policy: &Policy, nested: bool, report: &mut RunReport) {
    // Inside a sandbox there is no `--no-isolate` to drop: the mount namespace
    // cannot be rebuilt at all, so pointing at the flag would send someone after
    // a fix that does not exist. What the outer sandbox itself denied is still
    // denied; it is this run's own additions that have nowhere to go.
    let remedy = if nested {
        "this run is inside another sandbox, which cannot build a second world; \
         the outer sandbox's own denials still apply"
    } else {
        "drop `--no-isolate` to enforce it"
    };
    for path in policy.nested_read_only() {
        report.note(format!(
            "warning: `{}` is marked read-only inside a writable grant, \
             which a mount namespace enforces; this run has none, so it stays \
             writable. {remedy}.",
            path.display()
        ));
    }
    let there = |path: &&PathBuf| path.symlink_metadata().is_ok();
    for path in policy.nested_denials().filter(there) {
        report.note(format!(
            "warning: `{}` is denied but nested under a granted path, \
             and is not enforced without namespace isolation. {remedy}.",
            path.display()
        ));
    }
}

/// Warn of a link that leads to a read-only path or one of `own`, and that the
/// target can replace. A mount holds what a link leads to and not the link.
pub(super) fn note_replaceable_links(policy: &Policy, own: &[PathBuf], report: &mut RunReport) {
    for path in policy.read_only.iter().chain(own) {
        if let Some(link) = policy.replaceable_link(path) {
            report.note(format!(
                "warning: `{}` is to be read-only, but `{}` is a link in a directory the target \
                 can write, so the target can put something else there. Grant a narrower \
                 directory for writing.",
                path.display(),
                link.display()
            ));
        }
    }
}

/// The note for a policy that grants the session runtime directory without
/// listing any socket in it.
///
/// Before socket connect had its own right, a read grant on the runtime
/// directory was how a target reached the compositor and audio. On a kernel
/// with Landlock ABI 9 that grant no longer connects, so a policy written the
/// old way silently loses the display. One line says what changed and what to
/// write instead, on a kernel where it applies.
pub(super) fn note_runtime_dir_grant(policy: &Policy, report: &mut RunReport) {
    let Some(abi) = crate::backend::probe::landlock_abi() else {
        return;
    };
    if abi < ABI_SOCKET_CONNECT {
        return;
    }
    let Some(runtime) = std::env::var_os("XDG_RUNTIME_DIR") else {
        return;
    };
    let runtime = PathBuf::from(runtime);
    if !runtime.is_absolute() {
        return;
    }
    let covered = policy.filesystem.iter().any(|rule| {
        rule.access
            .intersects(policy::Access::READ | policy::Access::WRITE)
            && runtime.starts_with(&rule.path)
    });
    let listed = policy.filesystem.iter().any(|rule| {
        rule.access.contains(policy::Access::CONNECT) && rule.path.starts_with(&runtime)
    });
    if covered && !listed {
        report.note(format!(
            "note: the runtime directory {} is granted, and on this kernel \
             its service sockets need a `connect` entry to be connectable; none \
             beneath it is listed",
            runtime.display()
        ));
    }
}
