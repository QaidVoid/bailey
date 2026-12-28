//! The private network namespace, which pasta connects.

use std::io;
use std::os::fd::AsFd;
use std::path::Path;
use std::time::Instant;

use crate::backend::network;
use crate::backend::pidfd::{Bounded, PidFd, SETUP_LIMIT, wait_readable};
use crate::hooks::Lifecycle;
use crate::launch::firewall::{
    DNS_FORWARDER_V4, PROXY_ADDRESS_V4, PROXY_ADDRESS_V6, PROXY_PREFIX_V4,
};
use crate::launch::helpers::resolve_helper;
use crate::launch::network::host_has_ipv6;
use crate::launch::pipes::{Reader, Relay, Writer};
use crate::launch::signals::follow;
use crate::policy::PortForward;

/// Which side of the private namespace this process ended up on.
#[derive(Debug)]
pub(crate) enum Wrapped {
    /// The parent: the run happened in the child, and this is its status.
    Parent(i32),
    /// The child: this process created the network namespace, so it is the one
    /// that may install a rule in it.
    Creator,
}

/// What pasta is asked for: a private network for egress, and nothing else.
///
/// Only named TCP forwards reach the host. Every other forwarding direction
/// explicitly uses `none`: pasta's `auto` defaults would otherwise expose
/// listeners and inventory host services in the namespace's `/proc/net` tables.
///
/// `egress_addr` is the broker's namespace-visible address, when there is one.
/// The host's loopback is mapped to it so a connection there reaches the
/// broker; the plain `--proxy-net` path maps no host at all.
///
/// IPv6 only where the host has it: handing the namespace a v6 route the host
/// cannot follow would leave a program stalling on v6 before it fell back.
fn pasta_arguments(
    egress_addr: Option<&str>,
    host_has_ipv6: bool,
    forwards: &[PortForward],
    publishes: &[u16],
    dns_forward: bool,
) -> Vec<String> {
    let mut pasta_args: Vec<String> = ["--config-net", "--quiet", "--no-map-gw"]
        .iter()
        .map(|arg| (*arg).to_owned())
        .collect();
    if dns_forward {
        // pasta answers UDP and TCP questions at this address from the host's
        // own resolver; the netfilter table admits port 53 to it alone, and
        // the generated resolv.conf is what points the target here.
        pasta_args.push("--dns-forward".to_owned());
        pasta_args.push(DNS_FORWARDER_V4.to_owned());
    }
    for forwarding in ["-t", "-u", "-T", "-U"] {
        if forwarding == "-T" && !forwards.is_empty() {
            for forward in forwards {
                pasta_args.push(forwarding.to_owned());
                pasta_args.push(format!("{}:{}", forward.port, forward.host_port));
            }
        } else if forwarding == "-t" && !publishes.is_empty() {
            for port in publishes {
                // The host listener is loopback only: a published development
                // service must not become reachable from the local network.
                pasta_args.push(forwarding.to_owned());
                pasta_args.push(format!("127.0.0.1/{port}"));
            }
        } else {
            pasta_args.push(forwarding.to_owned());
            pasta_args.push("none".to_owned());
        }
    }
    if !publishes.is_empty() {
        // Deliver the connection to a service bound on the sandbox loopback,
        // not only to one bound on every interface.
        pasta_args.push("--host-lo-to-ns-lo".to_owned());
    }
    if let Some(addr) = egress_addr {
        pasta_args.push("--map-host-loopback".to_owned());
        pasta_args.push(addr.to_owned());
    }
    pasta_args.push("-a".to_owned());
    pasta_args.push(PROXY_ADDRESS_V4.to_owned());
    pasta_args.push("-n".to_owned());
    pasta_args.push(PROXY_PREFIX_V4.to_string());
    if host_has_ipv6 {
        pasta_args.push("-a".to_owned());
        pasta_args.push(PROXY_ADDRESS_V6.to_owned());
    } else {
        pasta_args.push("-4".to_owned());
    }
    pasta_args
}

/// Whether `pasta` knows `option`. Releases before an option existed reject
/// it as unrecognized, so its absence from `--help` is a refusal waiting to
/// happen: a broker needs `--map-host-loopback`, a published port
/// `--host-lo-to-ns-lo`.
///
/// Fails when pasta does not answer within the limit on setup helpers.
pub fn pasta_supports(pasta: &std::path::Path, option: &str) -> io::Result<bool> {
    use std::io::Read;

    let deadline = Instant::now() + SETUP_LIMIT;
    let (output, writer) = io::pipe()?;
    let mut child = std::process::Command::new(pasta)
        .arg("--help")
        .stdin(std::process::Stdio::null())
        .stdout(writer.try_clone()?)
        .stderr(writer)
        .spawn()?;
    let process = PidFd::of_child(&mut child)?;
    let mut help = Vec::new();
    let read = Bounded::new(output, &process, deadline)
        .and_then(|mut output| output.read_to_end(&mut help));
    process.reap_by(&mut child, deadline)?;
    read?;
    Ok(String::from_utf8_lossy(&help).contains(option))
}

/// Run pasta against the namespace of the process `creator` names, waiting
/// for it to finish configuring within the limit on setup helpers.
fn configure_with_pasta(
    pasta: &Path,
    args: &[String],
    creator: u32,
) -> io::Result<std::process::ExitStatus> {
    let deadline = Instant::now() + SETUP_LIMIT;
    let mut child = std::process::Command::new(pasta)
        .args(args)
        .arg(creator.to_string())
        .spawn()?;
    PidFd::of_child(&mut child)?.reap_by(&mut child, deadline)
}

/// The forked process that creates a run's private namespace, until the run
/// in it may start.
///
/// Dropped before [`Self::release`], it is killed and reaped, so a step that
/// fails while the namespace is being set up leaves no process behind.
pub(crate) struct Creator {
    pid: libc::pid_t,
    pub(crate) process: PidFd,
    release: Option<Writer>,
}

impl Creator {
    /// Take hold of the forked creator and wait for its namespace to exist.
    pub(crate) fn wait_ready(
        pid: libc::pid_t,
        ready: Reader,
        release: Writer,
    ) -> anyhow::Result<Self> {
        let process = PidFd::open(pid as u32).inspect_err(|_| {
            unsafe { libc::kill(pid, libc::SIGKILL) };
            reap(pid);
        })?;
        let creator = Self {
            pid,
            process,
            release: Some(release),
        };
        wait_readable(
            ready.0.as_fd(),
            &creator.process,
            Instant::now() + SETUP_LIMIT,
        )
        .and_then(|()| ready.wait())
        .map_err(|error| {
            anyhow::anyhow!(
                "the private namespace could not be created ({error}); the run is refused"
            )
        })?;
        Ok(creator)
    }

    /// Let the run start in the namespace, and wait for it to end.
    pub(crate) fn release(mut self) -> io::Result<i32> {
        if let Some(release) = &self.release {
            release.send()?;
        }
        self.release = None;
        let _following = follow(&self.process);
        Ok(reap(self.pid))
    }
}

impl Drop for Creator {
    fn drop(&mut self) {
        if self.release.is_some() {
            let _ = self.process.signal(libc::SIGKILL);
            reap(self.pid);
        }
    }
}

/// Re-run the target inside a pasta-provided network namespace when the
/// decision calls for one.
///
/// Returns `Wrapped::Parent` with the child's exit code when the parent should
/// stop there, `Wrapped::Creator` once this process sits in the new namespace.
/// The decision above this call refused the run where a prerequisite was
/// missing, so a missing helper or user namespace cannot downgrade to the
/// host's network here.
///
/// The inner run keeps every layer of confinement; pasta only supplies the
/// interface it runs behind, a private address and a synthetic MAC in place of
/// the host's. Egress is still gated by the policy's ports, since Landlock
/// applies inside the namespace as it does outside.
pub(crate) fn wrap_in_private_namespace(
    broker: Option<crate::policy::Broker>,
    forwards: &[PortForward],
    publishes: &[u16],
    guard_limit: u32,
    dns_forward: bool,
    hooks: &Lifecycle,
) -> anyhow::Result<(Wrapped, Option<u16>)> {
    debug_assert_ne!(broker, Some(crate::policy::Broker::Builtin));

    // The decision above this call refused the run when a prerequisite was
    // missing, so the lookups here cannot fail honestly. Resolving again in
    // an error would be a race with the decision, not a second opinion.
    let pasta = resolve_helper("pasta")?;

    // Private addresses, so the host's own are not copied in. Its global IPv6
    // encodes the interface MAC, so a private one is given in its place rather
    // than the host's; `--no-map-gw` keeps the host's gateway address out too.
    //
    // IPv6 only where the host has it: handing the namespace a v6 route the host
    // cannot follow would leave a program stalling on v6 before it fell back.
    let egress_addr = broker
        .and_then(crate::policy::Broker::external)
        .map(|(addr, _)| addr.to_string());
    for (needed, option, feature) in [
        (egress_addr.is_some(), "--map-host-loopback", "a broker"),
        (
            !publishes.is_empty(),
            "--host-lo-to-ns-lo",
            "a published port",
        ),
    ] {
        if !needed {
            continue;
        }
        let supported = pasta_supports(&pasta, option).map_err(|error| {
            anyhow::anyhow!(
                "`{} --help` could not be read: {error}; the run is refused",
                pasta.display()
            )
        })?;
        if !supported {
            anyhow::bail!(
                "{feature} needs pasta's {option}, which the pasta at {} does not \
                 have; install a newer pasta. The run is refused",
                pasta.display()
            );
        }
    }
    let pasta_args = pasta_arguments(
        egress_addr.as_deref(),
        host_has_ipv6(),
        forwards,
        publishes,
        // A brokered run keeps its own DNS posture: the lockdown admits the
        // broker and nothing else, so a forwarder would answer nothing.
        dns_forward && broker.is_none(),
    );
    // The namespace is made here rather than by pasta, and pasta is pointed at
    // it. Whoever installs the lockdown rule has to know which namespace it
    // lands in, and that cannot be established by looking: every reference a
    // caller could hand over is one a caller could choose. Creating it settles
    // the question, so the child below installs the rule and nothing has to be
    // asserted. See issue #24.
    let ready = Relay::new()?;
    let release = Relay::new()?;

    // Safety: the child runs after `fork` in a process that is single threaded
    // at this point, so the heap and every lock it inherits are consistent and
    // it may go on running ordinary code rather than only what is
    // async-signal-safe.
    match unsafe { libc::fork() } {
        -1 => Err(io::Error::last_os_error().into()),
        0 => {
            let ready = ready.into_writer();
            let release = release.into_reader();
            // A user and network namespace of this process's own, mapped to
            // root inside so that `nft` keeps its capabilities across the exec
            // that installs the rule. The namespace is also the run's guard,
            // so the limit says whether the isolation layer may nest the run's
            // own namespace inside it.
            if let Err(error) = network::enter_proxy_namespace(guard_limit) {
                eprintln!("bailey: could not create the private namespace: {error}");
                std::process::exit(1);
            }
            if let Err(error) = hooks.leave_signals().and_then(|()| ready.send()) {
                eprintln!("bailey: could not hand over the private namespace: {error}");
                std::process::exit(1);
            }
            drop(ready);
            // A closed pipe means the parent gave up, which is the failure
            // case: the namespace has no networking and no rule, so the run
            // must not continue into it.
            if release.wait().is_err() {
                eprintln!("bailey: the private namespace was never configured; the run is refused");
                std::process::exit(1);
            }
            Ok((Wrapped::Creator, None))
        }
        child => {
            let ready = ready.into_reader();
            let release = release.into_writer();
            let creator = Creator::wait_ready(child, ready, release)?;
            let status =
                configure_with_pasta(&pasta, &pasta_args, child as u32).map_err(|error| {
                    anyhow::anyhow!(
                        "pasta could not be run to configure the private namespace: {error}; \
                         the run is refused"
                    )
                })?;
            if !status.success() {
                anyhow::bail!(
                    "pasta could not configure the private namespace (exit {}); \
                     the run is refused",
                    status.code().unwrap_or(-1)
                );
            }
            hooks.begin()?;
            Ok((Wrapped::Parent(creator.release()?), None))
        }
    }
}

/// Wait for the child and report the status a shell would.
fn reap(child: libc::pid_t) -> i32 {
    let mut status = 0;
    if unsafe { libc::waitpid(child, &mut status, 0) } < 0 {
        return 1;
    }
    if libc::WIFEXITED(status) {
        libc::WEXITSTATUS(status)
    } else if libc::WIFSIGNALED(status) {
        128 + libc::WTERMSIG(status)
    } else {
        1
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// pasta forwards every bound port in both directions unless told not to,
    /// and a forwarded host port shows up in the namespace's own `/proc/net`
    /// tables. A confined program reading those gets a list of what this host
    /// runs and where, loopback-only services included, without ever opening a
    /// connection for the netfilter rule to refuse.
    #[test]
    fn a_private_network_forwards_no_port_in_either_direction() {
        let args = pasta_arguments(Some("169.254.169.1"), true, &[], &[], false);

        for forwarding in ["-t", "-u", "-T", "-U"] {
            let at = args
                .iter()
                .position(|arg| arg == forwarding)
                .unwrap_or_else(|| panic!("{forwarding} must be named, or it defaults to auto"));
            assert_eq!(args[at + 1], "none", "{forwarding} must forward nothing");
        }

        // The broker is still reachable: that is the one thing the namespace
        // is allowed to talk to, and it is a mapping rather than a forward.
        let at = args
            .iter()
            .position(|arg| arg == "--map-host-loopback")
            .expect("the broker's address is mapped");
        assert_eq!(args[at + 1], "169.254.169.1");
    }

    /// Without an egress proxy no host address is mapped at all, and a host
    /// with no IPv6 gets none rather than a route it cannot follow.
    #[test]
    fn a_plain_private_network_maps_no_host_and_no_absent_route() {
        let args = pasta_arguments(None, false, &[], &[], false);

        assert!(!args.iter().any(|arg| arg == "--map-host-loopback"));
        assert!(args.iter().any(|arg| arg == "-4"));
        assert!(!args.iter().any(|arg| arg == PROXY_ADDRESS_V6));
    }

    /// The DNS forwarder is named only when the setting allows questions,
    /// and it is always the one address the generated resolv.conf names.
    #[test]
    fn the_dns_forwarder_is_passed_only_when_dns_is_allowed() {
        let args = pasta_arguments(None, false, &[], &[], true);
        let at = args.iter().position(|arg| arg == "--dns-forward").unwrap();
        assert_eq!(args[at + 1], DNS_FORWARDER_V4);

        let args = pasta_arguments(None, false, &[], &[], false);
        assert!(!args.iter().any(|arg| arg == "--dns-forward"));
    }

    #[test]
    fn proxy_network_maps_only_explicit_tcp_forwards() {
        let forwards = [
            PortForward {
                port: 8081,
                host_port: 8080,
            },
            PortForward {
                port: 5433,
                host_port: 5432,
            },
        ];
        let args = pasta_arguments(None, false, &forwards, &[], false);
        let mappings: Vec<_> = args
            .windows(2)
            .filter(|pair| pair[0] == "-T")
            .map(|pair| pair[1].as_str())
            .collect();
        assert_eq!(mappings, ["8081:8080", "5433:5432"]);
        for direction in ["-t", "-u", "-U"] {
            let at = args.iter().position(|arg| arg == direction).unwrap();
            assert_eq!(args[at + 1], "none");
        }
        assert!(args.iter().any(|arg| arg == "--no-map-gw"));
        assert!(
            !args
                .iter()
                .any(|arg| arg == "auto" || arg == "--map-host-loopback")
        );
    }

    #[test]
    fn publication_maps_only_loopback_and_keeps_other_directions_off() {
        let args = pasta_arguments(None, false, &[], &[3800, 4000], false);
        let mappings: Vec<_> = args
            .windows(2)
            .filter(|pair| pair[0] == "-t")
            .map(|pair| pair[1].as_str())
            .collect();
        assert_eq!(mappings, ["127.0.0.1/3800", "127.0.0.1/4000"]);
        assert!(args.iter().any(|arg| arg == "--host-lo-to-ns-lo"));
        for direction in ["-u", "-T", "-U"] {
            let at = args.iter().position(|arg| arg == direction).unwrap();
            assert_eq!(args[at + 1], "none");
        }
        assert!(!args.iter().any(|arg| arg == "auto"));
    }
}
