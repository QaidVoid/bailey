//! What a run says about the parts of its policy that hold in a different way than written.

use std::path::PathBuf;

use crate::backend::enforce::ruleset::ABI_SOCKET_CONNECT;
use crate::backend::report::RunReport;
use crate::policy::{self, Policy};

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
    for path in policy.nested_denials() {
        report.note(format!(
            "warning: `{}` is denied but nested under a granted path, \
             and is not enforced without namespace isolation. {remedy}.",
            path.display()
        ));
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
