//! `bailey doctor`.

use crate::backend::{cgroup, probe};
use crate::cli::yes_no;
use crate::environment;
use crate::launch::helpers::{resolve_broker_helper, resolve_helper};

/// Report each mechanism bailey relies on, and what its absence means for a run.
///
/// Presence alone is not useful: "Landlock: yes" does not say whether network
/// policy will be enforced, which needs ABI 4. The consequence is the part a
/// user can act on.
pub(crate) fn cmd_doctor() -> anyhow::Result<i32> {
    let caps = probe::probe(true);
    let mut degraded = false;

    println!("kernel:");
    match caps.landlock_abi {
        Some(abi) => {
            println!("  landlock: ABI {abi}");
            if !caps.landlock_network() {
                degraded = true;
                println!("    network policy is NOT enforced (needs ABI 4, Linux 6.7)");
            }
            if !caps.landlock_scope() {
                degraded = true;
                println!(
                    "    abstract sockets and signals are NOT scoped (needs ABI 6, Linux 6.12)"
                );
            }
            if abi < crate::backend::enforce::ABI_SOCKET_CONNECT {
                degraded = true;
                println!(
                    "    socket connect control is NOT enforced: {}",
                    crate::backend::enforce::CONNECT_SKIP_REASON
                );
            }
        }
        None => {
            degraded = true;
            println!("  landlock: unavailable");
            println!("    filesystem and network policy will NOT be enforced");
        }
    }

    println!("  user namespaces: {}", yes_no(caps.unprivileged_userns));
    if !caps.unprivileged_userns {
        degraded = true;
        println!("    `--isolate` will fall back to Landlock and seccomp");
        println!("    denied egress will cover TCP only, not UDP or DNS");
        println!("    a nested `deny` cannot be enforced");
    }
    // The same fact the run summary carries: which layer refuses a namespace
    // a target tries to create. The kernel limit rides on the user namespace
    // a run builds, so a host without one leaves only the filter.
    if caps.unprivileged_userns {
        println!("  nested namespaces: refused (kernel limit, seccomp)");
    } else {
        println!("  nested namespaces: refused (seccomp only)");
        println!(
            "    runs carry no user namespace to hold the kernel limit, so the \
             filter alone refuses namespace creation"
        );
    }

    match &caps.workspace_overlay {
        Ok(()) => println!("  workspace overlay: available"),
        Err(reason) => {
            degraded = true;
            println!("  workspace overlay: unavailable ({reason})");
            println!("    runs that name an overlay are refused");
        }
    }
    match crate::backend::probe::environments() {
        Ok(()) => println!(
            "  environments: available, with up to {} user namespaces inside",
            environment::NAMESPACES - 1
        ),
        Err(reason) => {
            degraded = true;
            println!("  environments: unavailable ({reason})");
            println!("    `bailey env enter` fails");
        }
    }
    match environment::containers() {
        Ok(range) => println!(
            "  containers in environments: available, with {} ids",
            range.uids.count
        ),
        Err(reason) => {
            println!("  containers in environments: unavailable ({reason})");
            println!("    `bailey env create --containers` is refused");
        }
    }

    let caches = crate::caches::all().unwrap_or_default();
    if !caches.is_empty() {
        let names: Vec<_> = caches.iter().map(|cache| cache.name.as_str()).collect();
        println!("  shared caches: {}", names.join(", "));
    }

    // The same decision a run makes from these facts, stated before anything
    // runs: automatic mode does one thing on this host and refuses another,
    // and a policy that names its mode outright is refused where the host
    // cannot honour it.
    let pasta = resolve_helper("pasta").is_ok();
    let nft = resolve_helper("nft").is_ok();
    if pasta && caps.unprivileged_userns {
        println!("  private network: available");
        println!("    runs that allow egress use the private network namespace by default");
        if !nft {
            degraded = true;
            println!("    a broker cannot be confined, because its lockdown rule needs nft");
        }
    } else {
        degraded = true;
        let missing = if caps.unprivileged_userns {
            "pasta, which is not in a trusted location"
        } else {
            "unprivileged user namespaces, which are unavailable"
        };
        println!("  private network: unavailable ({missing})");
        println!("    runs that allow egress share the host's network namespace");
        println!(
            "    policies with forwards, published ports, a broker, or private \
             mode are refused"
        );
    }

    // The helper the built-in broker runs from: beside bailey or in a
    // trusted directory, with the protocol it speaks, or why a run that
    // names `broker = "builtin"` would be refused.
    match resolve_broker_helper() {
        Ok(helper) => {
            let version = std::process::Command::new(&helper)
                .arg("--version")
                .output()
                .ok()
                .filter(|output| output.status.success())
                .map(|output| String::from_utf8_lossy(&output.stdout).trim().to_owned());
            match version {
                Some(version) => {
                    println!(
                        "  built-in broker: found ({}): {}",
                        helper.display(),
                        version
                    );
                }
                None => {
                    println!(
                        "  built-in broker: found ({}): its version could not be read",
                        helper.display()
                    );
                }
            }
            println!("    runs with `broker = \"builtin\"` serve their HTTP rules through it");
        }
        Err(reason) => {
            println!("  built-in broker: not found ({reason})");
            println!("    runs with `broker = \"builtin\"` are refused; the helper must sit");
            println!("    beside bailey or in a directory BAILEY_HELPER_DIRS names");
        }
    }

    let delegated = &caps.cgroup_delegated;
    let missing: Vec<&str> = ["memory", "pids", "cpu"]
        .into_iter()
        .filter(|controller| !delegated.contains(controller))
        .collect();
    let no_delegation = |degraded: &mut bool| {
        println!("  cgroup delegation: no");
        *degraded = true;
        println!("    resource limits will be skipped");
        println!("    a run needs a cgroup it may create children in, with the memory, pids");
        println!("    and cpu controllers delegated; set BAILEY_CGROUP_ROOT to name one");
    };
    if delegated.is_empty() && std::env::var_os(cgroup::ROOT_OVERRIDE).is_none() {
        // Where nothing is delegated and no override names a root, a run
        // would ask the user manager for a scope. Doctor asks the same way,
        // so its answer is the answer a run would get.
        match cgroup::request_user_scope() {
            cgroup::UserScope::Granted(_) => {
                let now = probe::cgroup_delegated();
                if now.is_empty() {
                    no_delegation(&mut degraded);
                    println!("    the scope was granted, but no controller reached a child of it");
                } else {
                    let missing_now: Vec<&str> = ["memory", "pids", "cpu"]
                        .into_iter()
                        .filter(|controller| !now.contains(controller))
                        .collect();
                    println!(
                        "  cgroup delegation: {} (systemd user scope)",
                        now.join(", ")
                    );
                    if !missing_now.is_empty() {
                        degraded = true;
                        println!(
                            "    limits using {} will be skipped",
                            missing_now.join(", ")
                        );
                    }
                }
            }
            cgroup::UserScope::Refused(reason) | cgroup::UserScope::Unavailable(reason) => {
                no_delegation(&mut degraded);
                println!("    {reason}");
            }
        }
    } else if delegated.is_empty() {
        no_delegation(&mut degraded);
    } else if missing.is_empty() {
        println!("  cgroup delegation: {}", delegated.join(", "));
    } else {
        degraded = true;
        println!(
            "  cgroup delegation: {} ({} not delegated)",
            delegated.join(", "),
            missing.join(", ")
        );
        println!("    limits using {} will be skipped", missing.join(", "));
    }

    println!("audit:");
    let fallback = probe::fallback_status();
    match fallback.reason() {
        None => println!("  fallback observer: available"),
        Some(reason) => println!("  fallback observer: unavailable ({reason})"),
    }
    println!("  kernel BTF: {}", yes_no(caps.btf));
    if !caps.btf {
        if fallback.is_available() {
            println!(
                "    the eBPF observer needs it to load the programs; audit will \
                 use the fallback observer"
            );
        } else {
            degraded = true;
            println!("    `bailey audit` needs it to load the eBPF programs");
        }
    }
    let candidates = probe::helper_candidates();
    let trusted = candidates
        .iter()
        .any(|candidate| candidate.check == probe::HelperCheck::Trusted);
    for candidate in &candidates {
        // A missing second path is noise once the first is trusted. Something
        // that is there and refused is worth naming either way.
        let shown = match candidate.check {
            probe::HelperCheck::Trusted => false,
            probe::HelperCheck::Absent => !trusted,
            probe::HelperCheck::Refused(_) => true,
        };
        if let (true, Some(reason)) = (shown, candidate.check.reason()) {
            println!("  helper: refused {}: {reason}", candidate.path.display());
        }
    }
    match probe::helper_line(&caps.helper) {
        Some(line) => {
            degraded |= !matches!(caps.helper, probe::HelperStatus::Ready(_));
            println!("{line}");
        }
        None => {
            println!("  helper install: {}", probe::HELPER_INSTALL_PATH);
            match fallback.reason() {
                None => println!(
                    "    audit will use the fallback observer; recording is less \
                     complete than eBPF"
                ),
                Some(reason) => {
                    degraded = true;
                    println!(
                        "    `bailey audit` will not run: neither observer is \
                         available ({reason}); build the helper with -p \
                         bailey-bpf-helper"
                    );
                }
            }
        }
    }

    if !degraded {
        println!("\nEverything bailey uses is available on this host.");
    }
    Ok(0)
}
