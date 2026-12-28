//! Enforcement backend.
//!
//! Builds a deny-by-default confinement from a [`Policy`] and runs the target
//! under it. Filesystem and network access are enforced with Landlock, the
//! syscall surface is trimmed with seccomp, and resource limits are applied
//! best-effort with cgroup v2. All of this is unprivileged on a kernel with
//! Landlock and does not require a setuid binary or a daemon.
//!
//! Landlock is additive and deny-by-default: only the paths and ports granted
//! by the policy are reachable. Because the target's dynamic linker and shared
//! libraries are themselves filesystem access, a policy must grant read and
//! execute on the system paths a program needs, or it will not start. The
//! bundled profiles exist to supply those defaults.
//!
//! Every refusal the seccomp filter makes lives in one of the named tables in
//! this file, and a unit test holds the enforcement page of the documentation
//! to the union of those tables. A refusal written without a named table, one
//! in the hand-built prologue for instance, is invisible to that test and must
//! be documented by hand alongside it.

use std::collections::BTreeMap;
use std::ffi::OsString;
use std::io;
use std::os::fd::{AsFd, AsRawFd, BorrowedFd, FromRawFd, OwnedFd, RawFd};
use std::os::unix::net::UnixStream;
use std::os::unix::process::CommandExt;
use std::os::unix::process::ExitStatusExt;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime};

use enumflags2::BitFlags;
use landlock::{
    ABI, Access, AccessFs, AccessNet, CompatLevel, Compatible, NetPort, PathBeneath, Ruleset,
    RulesetAttr, RulesetCreated, RulesetCreatedAttr, RulesetStatus, Scope,
};

use crate::backend::audit_notify;
use crate::backend::cgroup;
use crate::backend::fdpass;
use crate::backend::forward;
use crate::backend::fuse;
use crate::backend::isolation::{self, BindMount, Conceal, IsolationPlan, ReadOnly};
use crate::backend::network::{self, NetworkMode};
use crate::backend::pidfd::PidFd;
use crate::backend::privileges::{Capability, hold_only, trim_bounding_set};
use crate::backend::relay;
pub use crate::backend::report::RunReport;
use crate::backend::world::{self, World};
use crate::backend::{Backend, BackendError, Target, random_suffix};

/// The environment marker a fallback audit arms for its target, so an inner
/// bailey can tell an inherited listener from plain filters and refuse to
/// stack a second one.
const AUDIT_LISTENER_MARKER: &str = "BAILEY_AUDIT_LISTENER";
use crate::embed::SyscallGroup;
use crate::environment;
use crate::event::Usage;
use crate::policy::{self, Egress, FsRule, Policy, PortForward, ResourceLimits};
use crate::registry::{self, Claim, Process, Running};
use crate::workspace;

/// Landlock ABI the backend targets. Best-effort compatibility degrades this
/// gracefully on older kernels.
///
/// ABI 6 (Linux 6.12) adds scoping, which is what keeps a target away from
/// abstract UNIX sockets and from signalling processes outside the sandbox. It
/// adds no filesystem access rights over ABI 5, so raising the target does not
/// change how a policy's grants are interpreted.
const TARGET_ABI: ABI = ABI::V6;

/// The Landlock ABI that carries the socket connect right, newer than
/// everything else the policy uses.
pub(crate) const ABI_SOCKET_CONNECT: u32 = 9;

/// Why socket connect control is skipped, on a kernel older than ABI 9.
///
/// The run summary and `bailey doctor` say the same thing, so the wording is
/// one constant: what the kernel lacks, and what that means for every policy
/// written for the connect list.
pub(crate) const CONNECT_SKIP_REASON: &str = "needs Landlock ABI 9 (Linux 7.1); any socket the target can reach by path \
     can be connected to";

/// Prefix of the host-visible directory a reconstructed root is staged in.
const STAGING_PREFIX: &str = ".bailey-root.";

/// Default size of the private `/tmp` when the policy does not set one.
const DEFAULT_TMP_BYTES: u64 = 64 * 1024 * 1024;

/// Default size of the private `/dev/shm`. Graphics and audio stacks use it for
/// buffers, so it is more generous than `/tmp`.
const DEFAULT_SHM_BYTES: u64 = 256 * 1024 * 1024;

/// How a run ended.
///
/// A code alone does not say whether the target failed or was killed, and a
/// reader who has to act on it needs the difference: a bug to look for, or a
/// kill to account for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Exit {
    /// The exit code, counting a signal death as `128 + signal` the way a
    /// shell does.
    pub code: i32,
    /// The signal the wait saw kill the target, when it saw one.
    pub signal: Option<i32>,
    /// The timeout that ended the run, when one did. The code is then 124,
    /// as `timeout(1)` reports it.
    pub timed_out: Option<Duration>,
}

impl Exit {
    /// Read how a finished process ended.
    pub fn of(status: std::process::ExitStatus) -> Self {
        let signal = status.signal();
        let code = status
            .code()
            .unwrap_or_else(|| signal.map_or(-1, |signal| 128 + signal));
        Exit {
            code,
            signal,
            timed_out: None,
        }
    }

    /// Whether the target ended on its own with status 0.
    pub(crate) fn is_success(&self) -> bool {
        self.code == 0 && self.signal.is_none() && self.timed_out.is_none()
    }

    fn after_timeout(timeout: Duration) -> Self {
        Exit {
            code: 124,
            signal: None,
            timed_out: Some(timeout),
        }
    }

    /// The line the run reports, or none when the target ended cleanly.
    ///
    /// A signal the wait saw is a fact, and is reported as one. A code above
    /// 128 is not: a shell exits with `128 + signal` for a program of its own
    /// that was killed, and any target may choose the same code. Saying which
    /// of the two it has keeps the summary from claiming more than it knows.
    pub(super) fn said(&self) -> Option<String> {
        if let Some(timeout) = self.timed_out {
            return Some(format!(
                "bailey: the run timed out after {}",
                describe_duration(timeout)
            ));
        }
        match (self.code, self.signal) {
            (0, None) => None,
            (_, Some(signal)) => Some(format!("bailey: target killed by {}", signal_name(signal))),
            (code, None) if code > 128 => Some(format!(
                "bailey: target exited with {code}, the shell code for {}",
                signal_name(code - 128)
            )),
            (code, None) => Some(format!("bailey: target exited with {code}")),
        }
    }
}

/// A duration in the form `--timeout` takes it.
pub(crate) fn describe_duration(duration: Duration) -> String {
    if duration.subsec_nanos() > 0 {
        return format!("{}s", duration.as_secs_f64());
    }
    match duration.as_secs() {
        secs if secs >= 3600 && secs % 3600 == 0 => format!("{}h", secs / 3600),
        secs if secs >= 60 && secs % 60 == 0 => format!("{}m", secs / 60),
        secs => format!("{secs}s"),
    }
}

/// A signal by the name and number a reader knows it by.
fn signal_name(signal: i32) -> String {
    match nix::sys::signal::Signal::try_from(signal) {
        Ok(named) => format!("{} ({signal})", named.as_str()),
        Err(_) => format!("signal {signal}"),
    }
}

/// Describe the destination rules a private run enforces, for the summary.
///
/// Each allow rule with its protocol and port, each pinned name with the
/// addresses it resolved to, each deny rule, and whether DNS questions are
/// answered. One line, so the enforced list stays one list.
fn egress_destinations_report(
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
fn dns_destinations_report(policy: &Policy) -> String {
    if policy.network.dns_allowed() {
        "dns answered by the forwarder".to_owned()
    } else {
        "dns dropped".to_owned()
    }
}

/// Whether a run that enters namespaces of its own creates a fresh guard user
/// namespace first.
///
/// The layout table in the change design decides: every run that builds its
/// namespaces from the host does, whatever layer follows. A proxied run is
/// already beneath the proxy namespace, which is the guard, and a second one
/// would spend the proxy namespace's only slot before the run's own namespace
/// asked for it.
fn creates_guard(guard_in_place: bool) -> bool {
    !guard_in_place
}

/// Deny-by-default enforcement backend.
#[derive(Debug, Default)]
pub struct EnforceBackend {
    /// Reconstruct the target's world with namespaces (defense in depth).
    pub isolate: bool,
    /// Stop the target just before it executes, so a caller can attach
    /// something to it before it runs. The caller is then responsible for
    /// continuing it.
    pub stop_before_exec: bool,
    /// How to report what the run enforced.
    pub summary: Summary,
    /// Whether a printed summary also says how each layer is set up.
    pub verbose: bool,
    /// Put the target in a cgroup of its own even when the policy sets no
    /// limits, so something else can scope to it. The cgroup is then asked to
    /// carry the measuring controllers too, so the run's `memory.peak` and
    /// `pids.peak` can be read from it; a host that delegates only what the
    /// limits need still gets the cgroup, without the peaks.
    pub always_cgroup: bool,
    /// Writable paths granted on the user's behalf rather than by their config.
    ///
    /// A grant beneath one of these that the user wrote without write access is
    /// kept unwritable, since they never asked for the wider grant that would
    /// otherwise swallow it. The private home and private temporary storage are
    /// found from the world; this is for the ones a command adds, such as a
    /// confined shell's launch directory.
    pub implicit_write: Vec<PathBuf>,
    /// The network decision the run made above this backend, with the mode,
    /// what chose it, and why.
    ///
    /// `None` for a caller that made no decision, which is `bailey audit`: it
    /// selects through [`network::select`] and reports what the policy's mode
    /// would have done instead of applying it.
    pub network: Option<crate::backend::network::NetworkDecision>,
    /// A guard user namespace bailey created already bounds this process, so
    /// the namespace layers run beneath it instead of creating their own.
    ///
    /// Only an egress proxy run is in this position: its private namespace is
    /// the guard, and creating a second one would spend its only slot before
    /// the run's own namespace asked for it.
    pub guard_in_place: bool,
    /// The child end of the socketpair the seccomp fallback observer hands
    /// its listener over through. `Some` only for a fallback audit; the run
    /// paths never set it, and it refuses to combine with `isolate`.
    pub audit_listener: Option<RawFd>,
    /// The hostnames the policy's egress rules name, with the addresses each
    /// resolved to on the host before the run.
    ///
    /// The generated `/etc/hosts` built from these is what pins the names a
    /// client resolves inside the sandbox to the addresses the netfilter
    /// rules admit. Empty when the policy names no hostname.
    pub(crate) pins: Vec<crate::launch::firewall::Pin>,
    /// The per-run directory holding the combined trust bundle, when the run
    /// intercepts. The isolation plan binds the bundle file inside it over
    /// the system bundle paths, and the run removes the directory at the end.
    pub ca_bundle: Option<PathBuf>,
    /// End the run once this long has passed since its target was executed.
    /// [`RunHandle::wait`] is what enforces it.
    pub timeout: Option<Duration>,
    /// Close-on-exec descriptors that PID 1 of an isolated run keeps for the
    /// run's life. Every other one is closed there, as an exec would have
    /// done, and the target inherits none of them.
    pub keep_in_init: Vec<RawFd>,
    /// The run's hold on its name in the registry, which the run's processes
    /// are recorded under.
    pub claim: Option<Arc<Claim>>,
}

/// How a run reports what it enforced.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub enum Summary {
    /// A short block on stderr after the target exits.
    #[default]
    Text,
    /// A short block on stderr once the sandbox is established, before the
    /// target is spawned.
    ///
    /// For a target that takes the terminal and holds it, such as a shell, a
    /// summary printed on exit arrives after it stopped being useful. Printing
    /// before the fork rather than after it is what keeps the target's own
    /// first output from racing ahead of the summary.
    Established,
    /// One line of JSON, for a caller that parses it.
    Json,
    /// Nothing.
    Quiet,
}

impl Backend for EnforceBackend {
    fn run(&self, policy: &Policy, target: &Target) -> Result<i32, BackendError> {
        Ok(self.spawn(policy, target)?.wait()?.code())
    }
}

impl EnforceBackend {
    /// Establish the confinement and execute the target under it, without
    /// waiting for it to end.
    ///
    /// Returns once the target has been executed, with or without isolation.
    /// This is what lets the audit backend confine and observe the same process:
    /// it needs the target's PID, and needs the target held, before letting it
    /// run.
    ///
    /// The run is waited on as a child of this process, so the process must
    /// not ignore `SIGCHLD` or reap children it did not start.
    pub fn spawn(&self, policy: &Policy, target: &Target) -> Result<RunHandle, BackendError> {
        self.start(policy, target, None)
    }

    /// Establish the world of an environment, held by a PID 1 that starts no
    /// target. `target` is the program its world is made for.
    ///
    /// Sessions join it later and confine themselves, so neither Landlock nor
    /// the limits of a process apply here.
    pub(crate) fn hold(
        &self,
        policy: &Policy,
        target: &Target,
        place: &environment::Place,
    ) -> Result<RunHandle, BackendError> {
        self.start(policy, target, Some(place))
    }

    fn start(
        &self,
        policy: &Policy,
        target: &Target,
        environment: Option<&environment::Place>,
    ) -> Result<RunHandle, BackendError> {
        if self.audit_listener.is_some() && self.isolate {
            return Err(BackendError::Command(
                "the fallback observer cannot run under namespace isolation: the \
                 recorded paths would name the reconstructed root's view of the \
                 filesystem, which reconciliation cannot place"
                    .into(),
            ));
        }
        if self.stop_before_exec && self.isolate {
            return Err(BackendError::Command(
                "a target cannot be held before its exec under namespace isolation, \
                 where it is not a child of this process"
                    .into(),
            ));
        }
        let mut report = RunReport::announcing(self.verbose);
        note_runtime_dir_grant(policy, &mut report);
        // Publication is arranged by the proxy network setup above this
        // backend. A policy that still asks for it here was never set up, and
        // running it would silently drop the promise.
        if !policy.network.publish_ports.is_empty() {
            return Err(BackendError::Command(
                "published ports need the private namespace, which this run \
                 did not establish"
                    .into(),
            ));
        }

        let seccomp = build_seccomp_filter(policy.self_fuse, &[])
            .map_err(|err| BackendError::Unsupported(format!("seccomp: {err}")))?;
        let keep_mount = policy.self_fuse;

        // User namespaces gate both the isolation layer and the network
        // namespace, so the host is probed once for both. A proxied run skips
        // the probe: this process just created the proxy namespace, which is
        // proof enough, and the probe would spend the guard's single slot for
        // the moment between the probe child's exit and the run's own
        // namespace, where the kernel's count can still read one.
        let userns = if self.guard_in_place {
            true
        } else {
            isolation::available()
        };
        // Inside a sandbox the probe fails because our own seccomp filter denies
        // `unshare`, not because the host lacks anything. The namespaces of the
        // outer sandbox are still in force: they are properties of the process,
        // inherited and impossible to drop.
        let nested = world::inside_sandbox();
        let inherited = network::Inherited::detect();
        let mode = self
            .network
            .as_ref()
            .map_or_else(|| network::select(policy, userns), |decision| decision.mode);
        network::report(mode, policy, inherited, &mut report);
        if network::bind_is_loopback_only(policy, mode) {
            report.note(
                "note: the bound ports are reachable only from inside the sandbox; \
                 this policy denies egress, which keeps it in a network namespace of its own",
            );
        }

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
                Some(crate::policy::Broker::External(..)) => {
                    report.applied("egress broker (external)")
                }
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
        // What chose the mode, and why this run got it: a mode set by a
        // project config or a flag reads differently from one the automatic
        // choice fell into, and a caller parsing the JSON sees the same line.
        if let Some(decision) = &self.network {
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
                    egress_destinations_report(policy, &self.pins).join("; "),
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
                    egress_destinations_report(policy, &self.pins).join("; ")
                ));
            }
        }

        let isolated = self.isolate && userns;
        let overlaid_policy;
        let mut overridden = None;
        let (policy, overlay) = match &policy.workspace.overlay {
            Some(project) => {
                let project = project.canonicalize().map_err(|error| {
                    BackendError::Command(format!(
                        "the workspace overlay on `{}`: {error}",
                        project.display()
                    ))
                })?;
                overridden = workspace::overridden(policy, &project);
                overlaid_policy = workspace::with_implied_grant(policy, &project);
                (&overlaid_policy, Some(project))
            }
            None => (policy, None),
        };
        let mut world = World::derive(&target.program, policy, isolated);
        world.private_tmp |= environment.is_some();
        if let Some(exposure) = workspace::exposure(policy, isolated, nested) {
            report.note(exposure);
        }
        let mut session = None;
        let mut mount = None;
        let mut implicit_write = self.implicit_write.clone();
        if let (Some(project), Some(place)) = (&overlay, environment) {
            mount = Some(isolation::Overlay {
                project: project.clone(),
                visible: workspace::visible(policy, project),
                identity: place.identity,
                layer: isolation::Layer::Disk {
                    upper: place.upper.clone(),
                    work: place.work.clone(),
                },
            });
        } else if let Some(project) = &overlay {
            let host = workspace::Host {
                isolate: self.isolate,
                nested,
                userns,
            };
            let denied: Vec<PathBuf> = policy
                .denied
                .iter()
                .chain(&policy.read_only)
                .map(|path| to_host_path(policy, path))
                .collect();
            session = Some(workspace::Session::begin(
                policy,
                project,
                &target.program,
                &denied,
                &world,
                host,
            )?);
            if let Some(note) = workspace::group_note(project) {
                report.note(note);
            }
            if let Some(granted) = overridden {
                report.note(format!(
                    "warning: {}",
                    workspace::override_note(project, &granted)
                ));
            }
            implicit_write.push(project.clone());
        }
        mount = mount.or_else(|| session.as_ref().map(|session| session.mount(policy)));
        world
            .prepare(nested, &mut report)
            .map_err(BackendError::Io)?;
        if isolated && !world.kept_invocation_dir {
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

        // Self-serve FUSE is the target holding mount power inside the run's
        // own namespace. Without a namespace to hold, the power would land on
        // the host's, so the run is refused rather than widened.
        if policy.self_fuse && !isolated {
            return Err(BackendError::Command(
                "the policy allows self-serve fuse mounts, which need \
                 namespace isolation to stay inside the run; run without \
                 --no-isolate, or clear `self_fuse`"
                    .into(),
            ));
        }

        // FUSE mounts run as the caller, before any confinement exists, and
        // ride into the sandbox as relocated grants on the extended policy.
        // Everything below sees that policy, so the mounts are bound, placed,
        // and covered by Landlock like any other grant. A policy naming a
        // mount without the isolation that places it is refused, the way a
        // nested denial is.
        let mut fuse_guard = fuse::FuseGuard::default();
        let fuse_policy;
        let policy = if !policy.fuse.is_empty() {
            if !isolated {
                return Err(BackendError::Command(
                    "the policy names fuse mounts, which need namespace \
                     isolation to be placed; run without --no-isolate, or \
                     remove the [[fuse]] entries"
                        .into(),
                ));
            }
            fuse::sweep_stale();
            fuse_guard = fuse::FuseGuard::mount(&policy.fuse, fuse::run_dir())?;
            for mount in fuse_guard.mounts() {
                report.applied(&format!("fuse mount at {}", mount.at().display()));
            }
            fuse_policy = policy_with_fuse(policy, fuse_guard.mounts());
            &fuse_policy
        } else {
            policy
        };

        // Socket relays listen as the caller, then ride in as binds. Like the
        // FUSE mounts they need isolation to be placed, and they refuse to
        // share a path with a grant: the relay exists to keep the directory
        // holding the real socket ungranted.
        let mut relay_guard: Option<relay::RelayGuard> = None;
        let relay_policy;
        let policy = if !policy.sockets.is_empty() {
            if !isolated {
                return Err(BackendError::Command(
                    "the policy relays sockets, which need namespace isolation \
                     to be placed; run without --no-isolate, or remove the \
                     [[socket]] entries"
                        .into(),
                ));
            }
            for socket in &policy.sockets {
                for rule in &policy.filesystem {
                    let visible = rule.at.as_ref().unwrap_or(&rule.path);
                    if visible.starts_with(&socket.at) || socket.at.starts_with(visible) {
                        return Err(BackendError::Command(format!(
                            "a socket relay at `{}` overlaps the grant on `{}`; \
                             the relay exists to keep that directory ungranted, \
                             so grant the directory or drop the relay",
                            socket.at.display(),
                            visible.display()
                        )));
                    }
                }
            }
            relay::sweep_stale();
            // A brokered URL needs the helper it opens with, and a run whose
            // policy names it should say so before the target starts rather
            // than answer every request with ERR.
            if policy
                .sockets
                .iter()
                .any(|socket| socket.service.as_deref() == Some("url-open"))
            {
                crate::launch::helpers::resolve_helper("xdg-open")
                    .map_err(|err| BackendError::Command(format!("the url-open relay: {err}")))?;
            }
            let dir = relay::run_dir();
            let ats: Vec<PathBuf> = policy.sockets.iter().map(|s| s.at.clone()).collect();
            let guard = relay::listen_all(&ats, &dir).map_err(BackendError::Io)?;
            for (relay, socket) in guard.relays().iter().zip(&policy.sockets) {
                let destination = if socket.service.as_deref() == Some("url-open") {
                    relay::Destination::OpenUrl
                } else {
                    relay::Destination::Socket(socket.host.clone())
                };
                relay.serve(destination);
                report.applied(&format!("socket relay at {}", socket.at.display()));
            }
            relay_policy = policy_with_relays(policy, guard.relays());
            relay_guard = Some(guard);
            &relay_policy
        } else {
            policy
        };

        // A forward hands its listener across as a file descriptor, and that
        // only makes sense when the listener is bound somewhere the host is
        // not: inside the target's own loopback. Without the namespace the
        // sandbox side would listen on the host's, and the parent would dial
        // the same stack it already sits on.
        let mut forward_announce: Option<UnixStream> = None;
        let mut forward_child_end: Option<UnixStream> = None;
        let mut forward_forwards: Option<Vec<PortForward>> = None;
        if !policy.forwards.is_empty() {
            if mode != NetworkMode::Isolated {
                // The two reasons read differently to the user: an egress
                // allowance is a choice in the policy they can revisit, while
                // missing namespaces or `--no-isolate` is about the host or
                // the invocation.
                let reason = if !matches!(policy.network.egress, Egress::DenyAll) {
                    "the policy allows egress, which keeps the target in the \
                     host's network namespace, and a forward needs the \
                     sandbox's own loopback; deny egress and reach the \
                     outside through what a forward carries, or remove the \
                     [[forward]] entries"
                } else {
                    "the policy forwards ports, which need the target in a \
                     network namespace of its own; run with isolation on, or \
                     remove the [[forward]] entries"
                };
                return Err(BackendError::Command(reason.into()));
            }
            let forwards = forward::validate(&policy.forwards, &policy.network.bind_ports)
                .map_err(BackendError::Command)?;
            let (announce, child_end) = UnixStream::pair().map_err(BackendError::Io)?;
            forward_child_end = Some(child_end);
            forward_announce = Some(announce);
            forward_forwards = Some(forwards);
        }

        // The files a private run's names and DNS setting need are written
        // before anything else reads the policy, so the Landlock plan and the
        // isolation plan both see the grants that place them. Written on the
        // host before the fork, from the addresses resolved before the
        // namespace existed. A brokered run keeps its own DNS posture, and
        // modes without pasta have no forwarder to name.
        let generated_files = if self.isolate
            && userns
            && self
                .network
                .as_ref()
                .is_some_and(|decision| decision.mode == NetworkMode::Private)
        {
            write_generated_files(&self.pins, policy.network.dns_allowed())
                .map_err(BackendError::Io)?
        } else {
            None
        };
        let mut staging = StagingGuard {
            dirs: Vec::new(),
            plain: generated_files
                .iter()
                .map(|(dir, _)| dir.clone())
                .chain(self.ca_bundle.clone())
                .collect(),
        };
        // The bundle file inside the per-run directory, what the plan binds
        // and what the CA variables name when nothing covers it.
        let ca_bundle_file = self.ca_bundle.as_ref().map(|dir| dir.join("ca-bundle.pem"));
        let generated_policy;
        let policy = if let Some((_, files)) = &generated_files {
            generated_policy = policy_with_generated(policy, files);
            &generated_policy
        } else {
            policy
        };

        // Relocation only happens where a root is reconstructed to put it in.
        let mut plan = LandlockPlan::build(
            policy,
            self.isolate && userns,
            mode != NetworkMode::LandlockOnly,
        );
        plan.add_world_grants(&world);
        if !(self.isolate && userns) {
            for rule in &policy.filesystem {
                if let Some(at) = &rule.at {
                    let placed = format!("placing {} at {}", rule.path.display(), at.display());
                    report.skipped(&placed, "without isolation it stays at its own path");
                }
            }
        }
        if !keep_mount && environment.is_none() {
            plan.report_gaps(&mut report);
        }

        let isolation = if self.isolate {
            if userns {
                report.applied("namespace isolation");
                if let Some(project) = &overlay {
                    report.applied(&format!("workspace overlay on {}", project.display()));
                }
                let mut plan = build_isolation_plan(
                    policy,
                    mode,
                    &world,
                    &implicit_write,
                    mount.take(),
                    ca_bundle_file.as_deref(),
                    &registry::reserved()
                        .into_iter()
                        .chain(workspace::store::state_dir())
                        .collect::<Vec<_>>(),
                )?;
                if let Some(place) = environment {
                    plan.read_only_binds = true;
                    plan.tmp_dir = place.tmp.clone();
                }
                staging.dirs.push(plan.staging.clone());
                // The bind source has to exist before it is bound at /tmp. It
                // is created empty, which is what /tmp starts as anyway.
                if let Some(dir) = &plan.tmp_dir {
                    std::fs::create_dir_all(dir).map_err(BackendError::Io)?;
                }
                Some(plan)
            } else if nested && world::root_is_private() {
                // A second world cannot be built, and does not need to be: this
                // process is already inside one that it cannot leave.
                report.applied("namespace isolation (inherited)");
                None
            } else {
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
                None
            }
        } else {
            None
        };

        if isolation.is_none() && environment.is_some() {
            return Err(BackendError::Command(
                "an environment needs unprivileged user namespaces, which this host does not \
                 provide"
                    .into(),
            ));
        }
        if isolation.is_none() {
            report_unenforceable_denials(policy, nested, &mut report);
            report_widened_grants(policy, &implicit_write, nested, &mut report);
        }

        // The trust bundle an intercepted run sees: under isolation the
        // covered system path, without it the per-run file itself. Either
        // way the target needs a Landlock read grant for the path it is
        // handed, and the CA variables name it.
        let ca_visible = isolation
            .as_ref()
            .and_then(|plan| plan.ca_bundle_visible.clone())
            .or_else(|| ca_bundle_file.clone().filter(|_| isolation.is_none()));
        if let Some(path) = &ca_visible
            && let Some(bits) = fs_access_bits(policy::Access::READ)
        {
            plan.filesystem.push((path.clone(), bits));
        }
        let ca_policy;
        let policy = if let Some(path) = &ca_visible {
            ca_policy = policy_with_ca_variables(policy, path);
            &ca_policy
        } else {
            policy
        };

        // Without the isolation layer, the network namespace is entered on its
        // own, so a plain `bailey run` still gets real egress denial.
        let network_only = isolation.is_none() && mode == NetworkMode::Isolated;

        // Which layer answers a namespace-creating syscall, decided by the
        // layout: a run whose namespaces bailey builds, or whose target sits
        // in the proxy namespace, carries the guard user namespace, and the
        // rest rely on the filter alone.
        if isolation.is_some() || network_only || self.guard_in_place {
            report.detail("nested namespaces: refused (kernel limit, seccomp)".to_owned());
        } else {
            report.detail("nested namespaces: refused (seccomp only)".to_owned());
        }

        // The cgroup is created before the fork so the target can join it from
        // `pre_exec`. Joining before exec is what makes the limits cover every
        // process the target goes on to create.
        let bounds_by_cgroup = self.timeout.is_some() && isolation.is_none();
        let cgroup = CgroupGuard::create(&policy.resources, self.always_cgroup || bounds_by_cgroup);
        let procs = cgroup.procs_path();
        // Where no cgroup bounds the process count, `RLIMIT_NPROC` can, but
        // only on a run that makes a user namespace of its own: the count is
        // per user within a namespace, so in the caller's it is the caller's
        // own processes and the policy's number would refuse the first fork.
        let pids_via_rlimit = policy
            .resources
            .pids_max
            .filter(|_| procs.is_none() && (isolation.is_some() || network_only));
        // The file size limit is an rlimit rather than a cgroup control, so it
        // holds with or without a delegated cgroup and is reported on its own.
        // Folding it in here would report it skipped on a host with no cgroup,
        // when it is the one limit that still applied. A process limit met by
        // the rlimit above is taken out for the same reason, as are the other
        // two rlimits: the open-file limit holds on every host, and the
        // address-space fallback is what answers a memory limit no cgroup
        // could carry.
        let mut via_cgroup = ResourceLimits {
            disk_bytes: None,
            file_bytes: None,
            open_files: None,
            address_space_bytes: None,
            ..policy.resources.clone()
        };
        if pids_via_rlimit.is_some() {
            via_cgroup.pids_max = None;
        }
        if via_cgroup == ResourceLimits::default() {
            // The policy asked for none, so there is nothing to report.
        } else if procs.is_some() {
            report.applied("resource limits");
            if cgroup.scope.is_some() {
                report.applied("systemd user scope");
            }
        } else {
            report.skipped(
                "resource limits",
                &limits_skip_reason(cgroup.failure.as_deref(), cgroup.scope_failure.as_deref()),
            );
        }
        if policy.resources.file_bytes.is_some() {
            report.applied("file size limit");
        }
        if pids_via_rlimit.is_some() {
            report.applied("process limit");
        }
        if policy.resources.open_files.is_some() {
            report.applied("open file limit");
        }
        let address_space_via_rlimit = address_space_fallback(&policy.resources, procs.is_some());
        if address_space_via_rlimit.is_some() {
            report.applied("per-process address space");
        }

        let mut command = Command::new(&target.program);
        command.args(&target.args);
        // The environment is built rather than inherited, so a caller's
        // credentials do not cross into the sandbox.
        command.env_clear();
        // What this run's target sits in is what this run established, or,
        // inside a sandbox, what this run inherited: the outer run's network
        // is not this one's to restate, and a run inside the target must read
        // the same truth a run inside this one would.
        let published_net = if nested {
            std::env::var("BAILEY_SANDBOX_NET").ok()
        } else {
            Some(network::Inherited::publish(mode).to_owned())
        };
        command.envs(world::environment(policy, &world, published_net.as_deref()));
        // Under isolation the working directory is entered after the pivot,
        // since the path only exists in the reconstructed root. Outside it, the
        // caller's directory is simply inherited.
        if let Some(cwd) = &target.cwd {
            command.current_dir(cwd);
        }
        let stop_before_exec = self.stop_before_exec;
        let create_guard = creates_guard(self.guard_in_place);
        let namespaces = if environment.is_some() {
            environment::NAMESPACES
        } else {
            1
        };
        let held = environment.map(|place| (place.lock, place.entry));
        let audit_listener = self.audit_listener;
        let file_bytes = policy.resources.file_bytes;
        let open_files = policy.resources.open_files;
        // The marker tells an inner bailey that this run armed a listener: a
        // stack holds exactly one, so a fallback audit the target starts must
        // refuse. No kernel interface asks whether the inherited stack carries
        // a listener rather than plain filters, so the built environment
        // carries the answer instead.
        if audit_listener.is_some() {
            command.env(AUDIT_LISTENER_MARKER, "1");
        }
        // The child end's descriptor number, valid in the forked child where
        // fd numbers are preserved. Sending goes from the child end; the
        // announce end below is the one the parent reads.
        let forward_fd = forward_child_end.as_ref().map(|s| s.as_raw_fd());
        let forward_ports = forward_forwards.clone().unwrap_or_default();
        // Under isolation the target is spawned by the PID 1 supervisor rather
        // than exec'd by this process, so its exact shape travels with the
        // closure (the command itself stays behind for the parent's spawn).
        let target_program = target.program.clone();
        let target_args = target.args.clone();
        let target_cwd = target.cwd.clone();
        let target_env: Vec<(OsString, OsString)> = command
            .get_envs()
            .filter_map(|(key, value)| {
                value.map(|value| (key.to_os_string(), value.to_os_string()))
            })
            .collect();

        let (setup_error_read, setup_error_write) =
            nix::unistd::pipe2(nix::fcntl::OFlag::O_CLOEXEC)
                .map_err(|err| BackendError::Io(io::Error::from_raw_os_error(err as i32)))?;
        let setup_error_fd = setup_error_write.as_raw_fd();
        let handoff = isolation
            .is_some()
            .then(UnixStream::pair)
            .transpose()
            .map_err(BackendError::Io)?;
        let handoff_fd = handoff.as_ref().map(|(_, child_end)| child_end.as_raw_fd());
        let kept: Vec<RawFd> = self
            .keep_in_init
            .iter()
            .copied()
            .chain(held.into_iter().flat_map(|(lock, entry)| [lock, entry]))
            .chain([setup_error_fd])
            .chain(handoff_fd)
            .chain(forward_fd)
            .collect();
        let confine = move || {
            let result = (|| -> io::Result<()> {
                if isolation.is_some() {
                    close_on_exec_now(&kept)?;
                }
                set_no_new_privs()?;
                // Set before the namespaces and before seccomp: an rlimit is
                // inherited across fork and exec, so every process the target
                // goes on to start carries it too, and lowering it here cannot
                // be undone by a target that has no privilege to raise it.
                if let Some(bytes) = file_bytes.filter(|_| held.is_none()) {
                    set_file_size_limit(bytes)?;
                }
                // A process may raise its own soft limit as far as the hard
                // one, so leaving the hard limit unlimited lets a target
                // arrange its own core dump. Where that dump goes is the
                // host's `core_pattern`, which may be a program that runs
                // outside the sandbox with the target's memory.
                set_no_core_dumps()?;
                if stop_before_exec {
                    // Trace ourselves, so the kernel stops this process at
                    // `execve` rather than before it. Stopping earlier would
                    // deadlock: the parent's spawn does not return until this
                    // process execs or fails.
                    unsafe {
                        libc::ptrace(
                            libc::PTRACE_TRACEME,
                            0,
                            std::ptr::null_mut::<libc::c_void>(),
                            std::ptr::null_mut::<libc::c_void>(),
                        )
                    };
                }
                // Before the namespaces, while the host's cgroup filesystem is
                // still reachable.
                if let Some(procs) = &procs {
                    std::fs::write(procs, "0")?;
                }
                if let (Some(isolation), Some(handoff)) = (&isolation, handoff_fd) {
                    isolation::enter(isolation, create_guard.then_some(namespaces), handoff)
                        .map_err(|error| io::Error::other(format!("enter: {error}")))?;
                } else if network_only {
                    network::enter_isolated(create_guard)?;
                }
                // After the namespaces, where the count starts at this process:
                // set before them it would charge the fork isolation makes to
                // reach PID 1 against the policy's number.
                if let Some(max) = pids_via_rlimit.filter(|_| held.is_none()) {
                    set_process_limit(max)?;
                }
                // Inside the namespace now and before any policy: the forward
                // listeners must bind the sandbox's own loopback, and Landlock
                // comes after. The descriptors cross to the parent and are
                // closed here at exec.
                if let Some(fd) = forward_fd {
                    forward::arm(fd, &forward_ports)?;
                }
                if let (Some(isolation), Some(handoff), Some((lock, entry))) =
                    (&isolation, handoff_fd, held)
                {
                    drop_capabilities(true)?;
                    return Err(environment::holder::execute(
                        &environment::holder::Holding {
                            staging: isolation.staging.clone(),
                            handoff,
                            errors: setup_error_fd,
                            lock,
                            entry,
                        },
                    ));
                }
                if let Some(isolation) = &isolation {
                    isolation::switch_root(&isolation.staging, &isolation.cwd)
                        .map_err(|error| io::Error::other(format!("enter: {error}")))?;
                }
                // Landlock and self-serve mounts cannot be combined: this
                // kernel refuses a new filesystem to any process under a
                // Landlock domain, and a FUSE mount is a new filesystem.
                // Confinement then rests on the reconstructed root alone,
                // which is why the config refuses the mount-backed
                // restrictions the target could take down.
                if !keep_mount {
                    plan.apply()?;
                }
                // Both rlimits land after the setup steps that open
                // descriptors or map memory (the namespace and root
                // reconstruction, the forward listeners, the Landlock
                // ruleset), so the target's numbers bound the target's tree
                // rather than the run's own scaffolding. Seccomp and the
                // capability drop after them need neither new descriptors nor
                // meaningful address space. The PID 1 supervisor that spawns
                // the target under isolation comes after and is bounded
                // too, save in the descriptors it needs to do that.
                if let Some(count) = open_files.filter(|_| handoff_fd.is_none()) {
                    set_open_files_limit(count)?;
                }
                if let Some(bytes) = address_space_via_rlimit {
                    set_address_space_limit(bytes)?;
                }
                seccompiler::apply_filter(&seccomp)
                    .map_err(|err| io::Error::other(format!("seccomp: {err}")))?;
                // Last, so everything above still has what it needs. With no
                // capabilities left, a user namespace a target reaches through
                // `clone` maps nothing the target could not already name, and
                // the mount syscalls it would need inside one are denied
                // outright; `unshare` and `setns` are denied for the same
                // reason.
                drop_capabilities(keep_mount)?;
                // The fallback audit's observer, armed last of all: nothing
                // bailey does in the child after this point is notified
                // except the final exec, and the listener crosses to the
                // supervisor before the target can name anything. The child
                // end of the handover socket is close-on-exec, so it does not
                // survive into the target either.
                if let Some(handover) = audit_listener {
                    // An inherited listener means this audit is nested
                    // inside another fallback audit, and a stack holds
                    // exactly one. The outer run arms the marker with its
                    // target's environment, so the marker is what refuses
                    // cleanly. Mainstream kernels answer the second install
                    // with EBUSY (EINVAL where the arming task is a fork of
                    // an observed process), which covers a listener nobody
                    // marked; some kernels let the install stand and fail
                    // the exec instead, and the errno mapping below is what
                    // names those.
                    if std::env::var_os(AUDIT_LISTENER_MARKER).is_some() {
                        return Err(io::Error::other(
                            "a seccomp listener already observes this \
                             process, and a fallback audit cannot run \
                             nested",
                        ));
                    }
                    audit_notify::arm(handover).map_err(|err| {
                        if err
                            .raw_os_error()
                            .is_some_and(|errno| errno == libc::EBUSY || errno == libc::EINVAL)
                        {
                            io::Error::other(
                                "a seccomp listener already observes this \
                                 process, and a fallback audit cannot run \
                                 nested",
                            )
                        } else {
                            err
                        }
                    })?;
                }
                // This process is PID 1 of the sandbox. Exec'ing the target
                // here would make the target the namespace's init, and the
                // kernel reaps nothing for an init: every orphan the target
                // leaves would stay a zombie pinning a host PID until the run
                // ended. The target runs as a child instead, and this process
                // waits, reaping what reparents to it. Only a non-isolated run
                // falls through to the exec below.
                if let Some(handoff) = handoff_fd {
                    isolation::run_as_init(
                        &target_program,
                        &target_args,
                        &target_env,
                        target_cwd.as_deref(),
                        open_files,
                        handoff,
                    )?;
                }
                Ok(())
            })();
            if let Err(error) = &result {
                send_setup_error(setup_error_fd, error);
            }
            result
        };

        if self.summary == Summary::Established {
            report.print_established();
        }

        let started = match handoff {
            Some((ours, childs)) => start_isolated(ours, childs, session.is_some(), confine),
            None => start_plain(&mut command, confine),
        };
        drop(setup_error_write);
        let started = started.map_err(|error| setup_failure(setup_error_read, error))?;
        let deadline = self
            .timeout
            .and_then(|timeout| Instant::now().checked_add(timeout));

        let mut forward_guard = None;
        drop(forward_child_end);
        if let (Some(announce), Some(forwards)) = (forward_announce, forward_forwards) {
            match forward::ForwardGuard::receive(&announce, &forwards) {
                Ok(guard) => {
                    forward_guard.insert(guard).serve(forward::PUMP_IDLE);
                    for forward in &forwards {
                        report.applied(&format!(
                            "forward 127.0.0.1:{} to host port {}",
                            forward.port, forward.host_port
                        ));
                    }
                }
                Err(error) => report.skipped("forward", &error.to_string()),
            }
        }
        let cgroup_kill = cgroup.kill_file();
        if let Some(claim) = &self.claim {
            let cgroup = match cgroup_kill {
                Ok(_) if started.init.is_none() => cgroup.id(),
                _ => None,
            };
            if let Err(error) = record_processes(claim, &started, cgroup, self.timeout) {
                report.note(format!(
                    "warning: `{}` cannot be ended by name: its processes could \
                     not be recorded: {error}",
                    claim.name()
                ));
            }
        }
        Ok(RunHandle {
            started,
            cgroup_kill,
            setup: Some(Setup {
                cgroup,
                _staging: staging,
                _fuse: fuse_guard,
                _relay: relay_guard,
                _forward: forward_guard,
            }),
            report,
            summary: self.summary,
            timeout: self.timeout,
            deadline,
            workspace: session,
            variables: policy.env.clone(),
            outcome: None,
        })
    }
}

/// The processes of a run whose target has been executed.
struct Started {
    target: PidFd,
    pid: u32,
    /// The child whose exit is the run's exit: the waiter in front of PID 1
    /// under isolation, the target itself without it.
    child: PidFd,
    child_pid: u32,
    init: Option<PidFd>,
    /// The root of the layer a workspace overlay writes into.
    layer: Option<OwnedFd>,
    /// Where PID 1 sends the target's status, under isolation.
    status: Option<UnixStream>,
}

/// Write a started run's processes into its record. A run that has already
/// ended has none to write.
fn record_processes(
    claim: &Claim,
    started: &Started,
    cgroup: Option<u64>,
    timeout: Option<Duration>,
) -> io::Result<()> {
    let identify = |handle| match Process::of(handle) {
        Err(_) if handle.has_exited()? => Ok(None),
        identified => identified.map(Some),
    };
    let Some(target) = identify(&started.target)? else {
        return Ok(());
    };
    let init = match &started.init {
        Some(init) => match identify(init)? {
            Some(init) => Some(init),
            None => return Ok(()),
        },
        None => None,
    };
    claim.publish(Running {
        target,
        init,
        cgroup,
        deadline: timeout
            .and_then(|timeout| SystemTime::now().checked_add(timeout))
            .map(registry::unix_time),
    })
}

/// Fork the waiter of an isolated run and receive handles to PID 1 and the
/// target once the target has been executed.
///
/// The waiter never executes, so `Command::spawn` would return only when the
/// run was over. PID 1 waits for an answer after it sends the handles, so a
/// failure here ends the sandbox instead of leaving one nothing holds.
fn start_isolated(
    ours: UnixStream,
    childs: UnixStream,
    has_layer: bool,
    mut confine: impl FnMut() -> io::Result<()>,
) -> io::Result<Started> {
    let waiter = match unsafe { libc::fork() } {
        -1 => return Err(io::Error::last_os_error()),
        0 => {
            let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(&mut confine));
            unsafe { libc::_exit(1) }
        }
        waiter => waiter as u32,
    };
    drop(childs);
    let started = (|| {
        let child = PidFd::open(waiter)?;
        let layer = has_layer
            .then(|| fdpass::recv_fds(&ours, 1, "workspace layer"))
            .transpose()?
            .and_then(|fds| fds.into_iter().next())
            .map(|fd| unsafe { OwnedFd::from_raw_fd(fd) });
        let mut handles = fdpass::recv_fds(&ours, 2, "process handles")?
            .into_iter()
            .map(|fd| PidFd::from(unsafe { OwnedFd::from_raw_fd(fd) }));
        let (Some(init), Some(target)) = (handles.next(), handles.next()) else {
            return Err(io::Error::other("the sandbox handed over too few handles"));
        };
        let pid = target.pid()?;
        isolation::accept_handover(&ours)?;
        Ok(Started {
            target,
            pid,
            child,
            child_pid: waiter,
            init: Some(init),
            layer,
            status: Some(ours),
        })
    })();
    if started.is_err() {
        reap(waiter)?;
    }
    started
}

/// Start the target of a run without isolation as this process's child.
fn start_plain(
    command: &mut Command,
    confine: impl FnMut() -> io::Result<()> + Send + Sync + 'static,
) -> io::Result<Started> {
    unsafe { command.pre_exec(confine) };
    let mut child = command.spawn()?;
    let pid = child.id();
    Ok(Started {
        target: PidFd::of_child(&mut child)?,
        pid,
        child: PidFd::of_child(&mut child)?,
        child_pid: pid,
        init: None,
        layer: None,
        status: None,
    })
}

/// Wait for a child that has exited or is about to.
pub(crate) fn reap(pid: u32) -> io::Result<std::process::ExitStatus> {
    let mut status = 0;
    while unsafe { libc::waitpid(pid as libc::pid_t, &mut status, 0) } < 0 {
        let error = io::Error::last_os_error();
        if error.kind() != io::ErrorKind::Interrupted {
            return Err(error);
        }
    }
    Ok(std::process::ExitStatus::from_raw(status))
}

/// Close every close-on-exec descriptor of this process but `kept`.
///
/// The waiter and PID 1 of an isolated run never execute, so they would hold
/// what an exec closes, and a target can open its PID 1's descriptors through
/// `/proc`.
fn close_on_exec_now(kept: &[RawFd]) -> io::Result<()> {
    let open: Vec<RawFd> = std::fs::read_dir("/proc/self/fd")?
        .filter_map(|entry| entry.ok()?.file_name().to_str()?.parse().ok())
        .collect();
    for fd in open {
        let flags = unsafe { libc::fcntl(fd, libc::F_GETFD) };
        if flags >= 0 && flags & libc::FD_CLOEXEC != 0 && !kept.contains(&fd) {
            unsafe { libc::close(fd) };
        }
    }
    Ok(())
}

/// Tell the supervising process why the setup failed: a zero byte and the
/// error number for a system error, the message for any other.
pub(crate) fn send_setup_error(fd: RawFd, error: &io::Error) {
    let bytes = match error.raw_os_error() {
        Some(errno) => [&[0], errno.to_ne_bytes().as_slice()].concat(),
        None => error.to_string().into_bytes(),
    };
    unsafe { libc::write(fd, bytes.as_ptr().cast(), bytes.len()) };
}

/// The error a failed start reports: what the child sent, or `fallback` when
/// it sent nothing.
pub(crate) fn setup_failure(sent: OwnedFd, fallback: io::Error) -> BackendError {
    let mut bytes = Vec::new();
    let _ = io::Read::read_to_end(&mut std::fs::File::from(sent), &mut bytes);
    match bytes.as_slice() {
        [] => BackendError::Io(fallback),
        [0, errno @ ..] => BackendError::Io(match errno.try_into() {
            Ok(errno) => io::Error::from_raw_os_error(i32::from_ne_bytes(errno)),
            Err(_) => fallback,
        }),
        message => BackendError::Command(String::from_utf8_lossy(message).into_owned()),
    }
}

/// A copy of `policy` with a grant for every FUSE mount, placed where the
/// target sees it.
fn policy_with_fuse(policy: &Policy, mounted: &[fuse::Mounted]) -> Policy {
    let mut extended = policy.clone();
    extended
        .filesystem
        .extend(mounted.iter().map(|mount| mount.rule()));
    extended
}

/// A copy of `policy` with a bind for every relay socket, placed where the
/// target sees it.
fn policy_with_relays(policy: &Policy, relays: &[relay::Relay]) -> Policy {
    let mut extended = policy.clone();
    extended
        .filesystem
        .extend(relays.iter().map(|relay| FsRule {
            path: relay.listener_path.clone(),
            // Connecting to the relay is what the relay exists for, and the
            // socket connect right is its own grant on a Landlock ABI 9
            // kernel, so read and write alone would refuse the handshake.
            access: policy::Access::READ
                | policy::Access::WRITE
                | policy::Access::EXECUTE
                | policy::Access::CONNECT,
            at: Some(relay.at.clone()),
        }));
    extended
}

/// A copy of `policy` with a read grant for each generated file, placed
/// where the target sees it, and each path held read-only.
fn policy_with_generated(policy: &Policy, generated: &[(PathBuf, PathBuf)]) -> Policy {
    let mut extended = policy.clone();
    for (source, at) in generated {
        extended.filesystem.push(FsRule {
            path: source.clone(),
            access: policy::Access::READ,
            at: Some(at.clone()),
        });
        extended.read_only.push(at.clone());
    }
    extended
}

/// Name the covered trust path in every variable a TLS client reads.
///
/// `SSL_CERT_FILE` alone would miss requests, which keeps its own bundle and
/// ignores the system path unless `REQUESTS_CA_BUNDLE` is set, so that
/// variable is load-bearing rather than convenient.
fn policy_with_ca_variables(policy: &Policy, path: &Path) -> Policy {
    let mut extended = policy.clone();
    let value = path.display().to_string();
    for name in [
        "SSL_CERT_FILE",
        "REQUESTS_CA_BUNDLE",
        "CURL_CA_BUNDLE",
        "GIT_SSL_CAINFO",
        "PIP_CERT",
        "NODE_EXTRA_CA_CERTS",
        "DENO_CERT",
        "CARGO_HTTP_CAINFO",
        "AWS_CA_BUNDLE",
    ] {
        extended.env.set.insert(name.into(), value.clone());
    }
    extended
}

/// Write the files a private run's names need.
///
/// `hosts` pins the names the policy resolved, one line per address in
/// answer order, with nothing else in the file: the sandbox resolves
/// exactly the names the policy pinned, and nothing more. `resolv.conf`
/// names the namespace's DNS forwarder when the setting allows questions.
/// Both live in one staging directory of their own, because the staging
/// root itself becomes the tmpfs mountpoint and anything written inside it
/// before that mount is covered.
///
/// The pair is the staging directory and the host-to-sandbox file placements
/// to bind.
type GeneratedFiles = (PathBuf, Vec<(PathBuf, PathBuf)>);

fn write_generated_files(
    pins: &[crate::launch::firewall::Pin],
    dns_forward: bool,
) -> io::Result<Option<GeneratedFiles>> {
    if pins.is_empty() && !dns_forward {
        return Ok(None);
    }
    let dir = staging_dir()?;
    let mut generated = Vec::new();
    if !pins.is_empty() {
        let mut body = String::from("# Generated by bailey from the policy's egress rules.\n");
        // The file replaces `/etc/hosts` whole, so the loopback names stay
        // answered whatever the policy pins.
        body.push_str("127.0.0.1 localhost\n::1 localhost\n");
        for pin in pins {
            for addr in &pin.addresses {
                body.push_str(&format!("{addr} {}\n", pin.name));
            }
        }
        let file = dir.join("hosts");
        std::fs::write(&file, body)?;
        generated.push((file, generated_destination(Path::new("/etc/hosts"))));
    }
    if dns_forward {
        let file = dir.join("resolv.conf");
        std::fs::write(
            &file,
            format!("nameserver {}\n", crate::launch::firewall::DNS_FORWARDER_V4),
        )?;
        generated.push((file, generated_destination(Path::new("/etc/resolv.conf"))));
    }
    Ok(Some((dir, generated)))
}

/// Where a generated file has to land for a reader of `path` to find it.
///
/// On a host whose `/etc/resolv.conf` is a link, as systemd-resolved lays it
/// out, the file a program reads is the link's destination. The link itself
/// arrives in the reconstructed root with `/etc`, and a bind cannot be placed
/// on a link, so the generated file goes where the link leads. Followed on the
/// host, a few hops at most, and lexically, so a destination the host lacks
/// still yields a path to create in the root.
fn generated_destination(path: &Path) -> PathBuf {
    let mut current = path.to_path_buf();
    for _ in 0..8 {
        let Ok(to) = std::fs::read_link(&current) else {
            break;
        };
        let joined = if to.is_absolute() {
            to
        } else {
            current.parent().unwrap_or(Path::new("/")).join(to)
        };
        current = crate::config::normalize_lexical(&joined);
    }
    current
}

/// Removes the host-visible staging directory a reconstructed root was built
/// in, however the run ends.
///
/// Cleanup used to happen only on the success path, so a `pre_exec` that failed
/// after creating the directory, or a caller that dropped the run without
/// waiting, left one behind for every attempt.
///
/// A signal still does not unwind, so it leaves a directory behind. The sweep
/// at the start of the next run is what heals that, which is why the staging
/// name carries the pid.
#[derive(Default)]
struct StagingGuard {
    dirs: Vec<PathBuf>,
    /// Staging that holds generated files. These are plain directories whose
    /// contents are ours alone, so removal takes the contents with them. The
    /// mountpoint staging above must stay `remove_dir`-only: it is empty on
    /// the host by construction, and a directory with contents was filled by
    /// something else.
    plain: Vec<PathBuf>,
}

impl Drop for StagingGuard {
    fn drop(&mut self) {
        for dir in &self.plain {
            let _ = std::fs::remove_dir_all(dir);
        }
        for dir in &self.dirs {
            let _ = std::fs::remove_dir(dir);
        }
    }
}

/// What the supervising process set up for a run, released in this order once
/// the run has ended.
struct Setup {
    cgroup: CgroupGuard,
    _staging: StagingGuard,
    _fuse: fuse::FuseGuard,
    _relay: Option<relay::RelayGuard>,
    _forward: Option<forward::ForwardGuard>,
}

/// How a finished run ended, and what it used.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Outcome {
    /// How the run ended.
    pub exit: Exit,
    /// The run's resource peaks, where its cgroup measured them.
    pub usage: Usage,
    /// How far the timeout reached, when it was what ended the run.
    pub timeout_reach: Option<Reach>,
    /// Whether changes to a copy-on-write workspace were asked to be
    /// committed or kept, and that was not completed.
    pub unsettled: bool,
}

impl Outcome {
    /// The status bailey exits with: the target's, or 1 when that is 0 and
    /// the workspace was not settled as asked.
    pub fn code(&self) -> i32 {
        match self.exit.code {
            0 if self.unsettled => 1,
            code => code,
        }
    }
}

/// How far ending a run reached.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Reach {
    /// Every process of the run.
    Run,
    /// The target alone, with the reason. Processes it started may survive.
    Target(String),
}

/// A run whose target has been executed.
///
/// Every signal goes through a process handle, so none can reach a process
/// that took over a pid. Dropping the handle neither signals nor reaps the
/// run. It does release what the run was set up with, such as its socket
/// relays and FUSE mounts, so a caller that wants the run to work keeps the
/// handle until [`Self::wait`] returns.
pub struct RunHandle {
    started: Started,
    /// The `cgroup.kill` of the run's own cgroup, or why there is none.
    cgroup_kill: Result<std::fs::File, String>,
    setup: Option<Setup>,
    report: RunReport,
    summary: Summary,
    timeout: Option<Duration>,
    deadline: Option<Instant>,
    workspace: Option<workspace::Session>,
    variables: crate::policy::EnvPolicy,
    outcome: Option<Outcome>,
}

impl RunHandle {
    /// A handle to a target that was started for an embedding caller, in the
    /// caller's `cgroup` if it gave one.
    pub(crate) fn embedded(
        target: PidFd,
        child: PidFd,
        pid: u32,
        cgroup: Option<CgroupGuard>,
        report: RunReport,
    ) -> Self {
        let cgroup = cgroup.unwrap_or_else(CgroupGuard::none);
        Self {
            started: Started {
                target,
                pid,
                child,
                child_pid: pid,
                init: None,
                layer: None,
                status: None,
            },
            cgroup_kill: cgroup.kill_file(),
            setup: Some(Setup {
                cgroup,
                _staging: StagingGuard::default(),
                _fuse: fuse::FuseGuard::default(),
                _relay: None,
                _forward: None,
            }),
            report,
            summary: Summary::Quiet,
            timeout: None,
            deadline: None,
            workspace: None,
            variables: Default::default(),
            outcome: None,
        }
    }

    /// What was enforced, and what could not be.
    pub fn report(&self) -> &RunReport {
        &self.report
    }

    /// The target's process id, in the calling process's PID namespace.
    pub fn pid(&self) -> u32 {
        self.started.pid
    }

    /// A pidfd for the target.
    pub fn pidfd(&self) -> BorrowedFd<'_> {
        self.started.target.as_fd()
    }

    /// The variables the target was given beyond what the caller's environment
    /// decides.
    pub(crate) fn variables(&self) -> &crate::policy::EnvPolicy {
        &self.variables
    }

    /// PID 1 of the sandbox, under isolation.
    pub(crate) fn init(&self) -> Option<&PidFd> {
        self.started.init.as_ref()
    }

    /// The file a process joins the run's own cgroup through, when it has one.
    pub(crate) fn cgroup_procs(&self) -> Option<PathBuf> {
        self.setup.as_ref()?.cgroup.procs_path()
    }

    /// The id of the cgroup the target belongs to, when it has one of its own.
    pub fn cgroup_id(&self) -> Option<u64> {
        self.setup.as_ref()?.cgroup.id()
    }

    /// Send a signal to the target alone, failing with `ESRCH` once it is
    /// gone.
    pub fn signal(&self, signal: i32) -> io::Result<()> {
        self.started.target.signal(signal)
    }

    /// End the whole run with SIGKILL, and say how far that reached.
    ///
    /// An isolated run ends with its PID namespace, and one with a cgroup of
    /// its own ends with that. A run with neither loses its target only. The
    /// run is still to be waited on afterwards.
    pub fn kill(&self) -> io::Result<Reach> {
        if let Some(init) = &self.started.init {
            init.signal(libc::SIGKILL)?;
            return Ok(Reach::Run);
        }
        let reason = match &self.cgroup_kill {
            Ok(file) => match io::Write::write_all(&mut &*file, b"1") {
                Ok(()) => return Ok(Reach::Run),
                Err(error) => format!("the run's cgroup could not be killed: {error}"),
            },
            Err(reason) => reason.clone(),
        };
        self.started.target.signal(libc::SIGKILL)?;
        Ok(Reach::Target(reason))
    }

    /// Return how the run ended, or `None` while it is still running.
    ///
    /// This does not wait for the run, and does not end one that is past its
    /// timeout. Only [`Self::wait`] does that. The call that sees the end also
    /// releases what the run was set up with, which can take a moment.
    pub fn try_wait(&mut self) -> Result<Option<Outcome>, BackendError> {
        if self.outcome.is_none() && !self.started.child.has_exited()? {
            return Ok(None);
        }
        self.finish(None).map(Some)
    }

    /// Wait for the run to end, ending it when its timeout expires first.
    ///
    /// The first call to see the end releases what the run was set up with
    /// and prints its summary. Later calls return the same outcome.
    pub fn wait(&mut self) -> Result<Outcome, BackendError> {
        let mut reach = None;
        if self.outcome.is_none() && !self.started.target.wait_exit(self.deadline)? {
            match self.kill() {
                Ok(reached) => reach = Some(reached),
                Err(error) if error.raw_os_error() == Some(libc::ESRCH) => {}
                Err(error) => return Err(BackendError::Io(error)),
            }
        }
        if let Some(Reach::Target(reason)) = &reach {
            let reason = format!("it reached the target process only: {reason}");
            self.report.skipped("timeout", &reason);
        }
        self.finish(reach)
    }

    /// Reap the ended run, read its peaks while its cgroup still exists, and
    /// release what it was set up with.
    fn finish(&mut self, timeout_reach: Option<Reach>) -> Result<Outcome, BackendError> {
        if let Some(outcome) = &self.outcome {
            return Ok(outcome.clone());
        }
        self.started.child.wait_exit(None)?;
        let reaped = reap(self.started.child_pid)?;
        let status = self
            .started
            .status
            .as_ref()
            .and_then(isolation::sent_status)
            .unwrap_or(reaped);
        let exit = match (&timeout_reach, self.timeout) {
            (Some(_), Some(timeout)) => Exit::after_timeout(timeout),
            _ => Exit::of(status),
        };
        let setup = self.setup.take();
        let usage = setup
            .as_ref()
            .map_or_else(CgroupGuard::unmeasured, |setup| setup.cgroup.peaks());
        if let Some(setup) = &setup
            && status.signal() == Some(libc::SIGKILL)
        {
            setup.cgroup.wait_empty();
        }
        drop(setup);
        if let (Some(session), Some(layer)) = (self.workspace.take(), self.started.layer.take()) {
            self.report.workspace = Some(session.settle(layer, &exit, self.summary));
        }
        match self.summary {
            Summary::Text => self.report.print(exit),
            Summary::Json => println!("{}", self.report.to_json(exit)),
            Summary::Established | Summary::Quiet => {}
        }
        let outcome = Outcome {
            exit,
            usage,
            timeout_reach,
            unsettled: self
                .report
                .workspace
                .as_ref()
                .is_some_and(|outcome| !outcome.fulfilled),
        };
        Ok(self.outcome.insert(outcome).clone())
    }
}

/// Open a granted path for Landlock without opening the file itself.
///
/// `O_PATH` names the path while performing no device open and requiring no
/// permission on the file, which is what lets a grant install on `/dev/tty`
/// where there is no controlling terminal, and on anything unreadable.
///
/// Written against `libc::open` rather than `landlock::PathFd::new`, which
/// opens through `std::fs::OpenOptions`: that masks custom flags with
/// `!O_ACCMODE`, and musl counts `O_PATH` within `O_ACCMODE`, so the flag is
/// dropped and the open degrades to a plain read. Both shipped binaries are
/// musl, where that failed every run with an unopenable grant.
fn open_grant(path: &Path) -> io::Result<OwnedFd> {
    let raw = std::ffi::CString::new(path.as_os_str().as_encoded_bytes()).map_err(|_| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("grant holds a nul byte: {}", path.display()),
        )
    })?;
    // SAFETY: `raw` is a valid nul-terminated string, and the returned
    // descriptor, when non-negative, is owned from here on.
    let fd = unsafe { libc::open(raw.as_ptr(), libc::O_PATH | libc::O_CLOEXEC) };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(unsafe { OwnedFd::from_raw_fd(fd) })
}

/// The Landlock rules derived from a policy, owned so it can move into the
/// `pre_exec` closure.
pub(crate) struct LandlockPlan {
    filesystem: Vec<(PathBuf, BitFlags<AccessFs>)>,
    handle_connect: bool,
    /// Whether any rule grants the socket-connect right, which decides
    /// whether the ruleset handles it at all.
    socket_connect: bool,
    handle_bind: bool,
    connect_ports: Vec<u16>,
    bind_ports: Vec<u16>,
}

impl LandlockPlan {
    /// Build the Landlock rules for a policy.
    ///
    /// `relocates` says whether a reconstructed root will be built. It decides
    /// which path a relocated grant is named by, and getting it wrong inverts
    /// the grant: with no root to pivot into, `at` names a host path the policy
    /// never granted, while the path it did grant goes unnamed.
    /// `own_network` says whether the run gets a network namespace of its own.
    /// Such a namespace has no route out, or a firewall that holds the egress
    /// rules by address, and a port rule here would only keep the target from
    /// the services on its own loopback.
    pub(crate) fn build(policy: &Policy, relocates: bool, own_network: bool) -> Self {
        let mut filesystem = Vec::new();
        let mut socket_connect = false;
        for rule in &policy.filesystem {
            socket_connect |= rule.access.contains(policy::Access::CONNECT);
            if let Some(bits) = fs_access_bits(rule.access) {
                // The path as the target sees it. Landlock is applied after the
                // pivot, so a relocated hierarchy must be named where it ended
                // up: naming the host path would open nothing and the rule
                // would be dropped as a path that does not exist. Without the
                // pivot there is no such path, and the host one is what exists.
                let path = if relocates {
                    rule.visible().clone()
                } else {
                    rule.path.clone()
                };
                filesystem.push((path, bits));
            }
        }
        for rule in &policy.devices {
            if let Some(bits) = fs_access_bits(rule.access) {
                filesystem.push((rule.path.clone(), bits));
            }
        }

        let (handle_connect, mut connect_ports) = match &policy.network.egress {
            _ if own_network => (false, Vec::new()),
            Egress::AllowAll => (false, Vec::new()),
            Egress::DenyAll => (true, Vec::new()),
            // Landlock's connect list is TCP only, so a UDP rule's port is
            // not this list's to carry: the private namespace's netfilter
            // table enforces it.
            Egress::Allow(rules) => (
                true,
                rules
                    .iter()
                    .filter(|rule| rule.protocol == crate::policy::Protocol::Tcp)
                    .filter_map(|rule| rule.port)
                    .collect(),
            ),
        };
        // DNS over TCP reaches the forwarder when the setting allows it; the
        // netfilter table is what keeps the port from anywhere else. A run
        // whose egress is allowed outright handles no connect right at all,
        // so it names no port here either: adding one would refuse the
        // ruleset the policy never asked to bind.
        if handle_connect
            && matches!(policy.network.egress, Egress::Allow(_))
            && policy.network.dns_allowed()
        {
            connect_ports.push(53);
            connect_ports.sort_unstable();
            connect_ports.dedup();
        }
        let handle_bind = handle_connect || !policy.network.bind_ports.is_empty();

        Self {
            filesystem,
            handle_connect,
            socket_connect,
            handle_bind,
            connect_ports,
            bind_ports: policy.network.bind_ports.clone(),
        }
    }

    /// Grant the writable areas the sandbox itself provides.
    ///
    /// These are not in the policy, because they are decided when the world is
    /// built: a private home the target may write to, and, under isolation, the
    /// private `/tmp` and `/dev/shm` that replace the host's shared ones.
    fn add_world_grants(&mut self, world: &World) {
        // Read means exactly reading. `AccessFs::from_read` would also carry
        // `Execute`, which the policy never asked for here: a run would be
        // able to execute what it wrote into its private home, `/tmp`, or
        // `/dev/shm` while `policy.toml` said it could not. Execute is a
        // separate right, granted where the policy grants it.
        let read_write = AccessFs::ReadFile | AccessFs::ReadDir | AccessFs::from_write(TARGET_ABI);
        if let Some(terminal) = &world.terminal {
            self.filesystem.push((terminal.clone(), read_write));
        }
        if world.home_host.is_some() {
            self.filesystem
                .push((world.home_inside.clone(), read_write));
        }
        if world.private_tmp {
            self.filesystem.push((PathBuf::from("/tmp"), read_write));
        }
        if world.private_shm {
            self.filesystem
                .push((PathBuf::from("/dev/shm"), read_write));
        }
    }

    fn apply(&self) -> io::Result<()> {
        let mut net = BitFlags::<AccessNet>::empty();
        if self.handle_connect {
            net |= AccessNet::ConnectTcp;
        }
        if self.handle_bind {
            net |= AccessNet::BindTcp;
        }

        let mut ruleset = Ruleset::default()
            .set_compatibility(CompatLevel::BestEffort)
            .handle_access(AccessFs::from_all(TARGET_ABI))
            .map_err(landlock_err)?;
        // The socket connect right arrived in ABI v9, after everything else
        // the policy uses, so it is handled beside the rest: without it the
        // kernel restricts no pathname socket at all, and an unlisted socket
        // would be reachable through any granted directory. On a kernel
        // without the right, best-effort drops it, and the warning below says
        // so rather than letting a connect list quietly turn decorative.
        ruleset = ruleset
            .handle_access(AccessFs::ResolveUnix)
            .map_err(landlock_err)?;
        if !net.is_empty() {
            ruleset = ruleset.handle_access(net).map_err(landlock_err)?;
        }
        // Abstract UNIX sockets live outside the filesystem, so no path rule can
        // reach them, and signals are not filesystem access at all. Scoping is
        // the only rule that covers either. Older kernels drop it best-effort.
        ruleset = ruleset
            .scope(Scope::from_all(TARGET_ABI))
            .map_err(landlock_err)?;

        let mut created = ruleset.create().map_err(landlock_err)?;
        for (path, access) in &self.filesystem {
            match open_grant(path) {
                Ok(fd) => {
                    created = created
                        .add_rule(PathBeneath::new(fd, *access))
                        .map_err(landlock_err)?;
                }
                // A granted path that does not exist is skipped rather than
                // aborting the whole run. Anything else means the rule could
                // not be installed for a reason the policy did not ask for,
                // and carrying on would report a grant that is not there.
                Err(source) if source.kind() == std::io::ErrorKind::NotFound => {}
                Err(source) => {
                    return Err(io::Error::new(
                        source.kind(),
                        format!("could not grant {}: {source}", path.display()),
                    ));
                }
            }
        }
        for port in &self.connect_ports {
            created = created
                .add_rule(NetPort::new(*port, AccessNet::ConnectTcp))
                .map_err(landlock_err)?;
        }
        for port in &self.bind_ports {
            created = created
                .add_rule(NetPort::new(*port, AccessNet::BindTcp))
                .map_err(landlock_err)?;
        }

        created.restrict_self().map_err(landlock_err)?;
        Ok(())
    }

    /// Whether the policy limits which TCP ports the target reaches.
    pub(crate) fn limits_network(&self) -> bool {
        self.handle_connect || self.handle_bind
    }

    /// The part of the ruleset that a kernel speaking Landlock `abi` enforces in
    /// full, or `None` where it has no Landlock.
    ///
    /// Made for [`restrict_fully`], so nothing is left to best effort, and a
    /// right that means nothing for a file is not asked for on one.
    pub(crate) fn ruleset(
        &self,
        abi: u32,
        report: &mut RunReport,
    ) -> io::Result<Option<RulesetCreated>> {
        if abi == 0 {
            return Ok(None);
        }
        let level = landlock_abi_of(abi);
        let mut handled = AccessFs::from_all(level);
        if abi >= ABI_SOCKET_CONNECT {
            handled |= AccessFs::ResolveUnix;
        }
        let mut ruleset = Ruleset::default()
            .set_compatibility(CompatLevel::HardRequirement)
            .handle_access(handled)
            .map_err(landlock_err)?;
        let mut net = BitFlags::<AccessNet>::empty();
        if self.handle_connect {
            net |= AccessNet::ConnectTcp;
        }
        if self.handle_bind {
            net |= AccessNet::BindTcp;
        }
        net &= AccessNet::from_all(level);
        if !net.is_empty() {
            ruleset = ruleset.handle_access(net).map_err(landlock_err)?;
        }
        let scope = Scope::from_all(level);
        if !scope.is_empty() {
            ruleset = ruleset.scope(scope).map_err(landlock_err)?;
        }

        let mut created = ruleset.create().map_err(landlock_err)?;
        for (path, access) in &self.filesystem {
            let cannot = |error: io::Error| {
                io::Error::new(
                    error.kind(),
                    format!("could not grant {}: {error}", path.display()),
                )
            };
            let file = match open_grant(path) {
                Ok(fd) => std::fs::File::from(fd),
                Err(error) if error.kind() == io::ErrorKind::NotFound => {
                    report.note(format!(
                        "`{}` is granted and does not exist, so nothing beneath it is reachable",
                        path.display()
                    ));
                    continue;
                }
                Err(error) => return Err(cannot(error)),
            };
            let mut access = *access & handled;
            if !file.metadata().map_err(cannot)?.is_dir() {
                access &= AccessFs::from_file(ABI::V9);
            }
            if !access.is_empty() {
                created = created
                    .add_rule(PathBeneath::new(file, access))
                    .map_err(landlock_err)?;
            }
        }
        for (ports, right) in [
            (&self.connect_ports, AccessNet::ConnectTcp),
            (&self.bind_ports, AccessNet::BindTcp),
        ] {
            for port in ports.iter().filter(|_| net.contains(right)) {
                created = created
                    .add_rule(NetPort::new(*port, right))
                    .map_err(landlock_err)?;
            }
        }
        Ok(Some(created))
    }

    /// Note what this kernel leaves out of the ruleset.
    fn report_gaps(&self, report: &mut RunReport) {
        let Some(current) = crate::backend::probe::landlock_abi() else {
            report.note("warning: Landlock is not enforced by this kernel");
            return;
        };
        // `PartiallyEnforced` is not the signal it reads as: best effort trims
        // the rights of any rule that cannot carry them, such as directory
        // rights on a file, so an ordinary run reports it on a kernel that
        // supports everything asked of it. What does mean part of the policy
        // is unexpressible is a kernel older than the ABI the rules are
        // written against, which is worth saying once.
        if current < TARGET_ABI as u32 {
            report.note(format!(
                "warning: this kernel speaks Landlock ABI {current}, and the policy is \
                 written for {}, so the rights added after it are not enforced",
                TARGET_ABI as u32
            ));
        }
        // Socket connect is newer than everything else the policy asks for, so
        // a kernel between ABI 6 and 8 enforces the rest of the policy exactly
        // while every connect listed is allowed. Saying so is the difference
        // between a degraded run and a silently open one.
        if self.socket_connect && current < ABI_SOCKET_CONNECT {
            report.note(
                "warning: connecting to UNIX sockets is not restricted on this \
                 kernel: the socket connect right needs Landlock ABI 9, so every entry \
                 in the connect list is allowed",
            );
        }
    }
}

/// The host directory a reconstructed root is staged in.
///
/// Under the session runtime directory when there is a private one, in the
/// temp directory otherwise. Either way the name is fresh for this run.
fn staging_dir() -> io::Result<PathBuf> {
    match runtime_dir_host() {
        Some(runtime) => fresh_dir(&runtime),
        None => fresh_dir(&std::env::temp_dir()),
    }
}

/// Create a staging directory with a fresh name under `parent`.
///
/// The name carries the run's pid alongside the unpredictable suffix, so a
/// later run can tell whose a leftover was and whether that run is still
/// alive, which is what makes it sweepable. The suffix is what stops another
/// user naming the path in advance: the pid is observable, the suffix is not.
fn fresh_dir(parent: &Path) -> io::Result<PathBuf> {
    claim_staging(&parent.join(format!(
        "{STAGING_PREFIX}{}.{}",
        std::process::id(),
        random_suffix()
    )))
}

/// Create `path` as a private staging directory, refusing one that is taken.
fn claim_staging(path: &Path) -> io::Result<PathBuf> {
    use std::os::unix::fs::DirBuilderExt;

    std::fs::DirBuilder::new()
        .mode(0o700)
        .create(path)
        .map_err(|err| {
            if err.kind() == io::ErrorKind::AlreadyExists {
                io::Error::new(
                    err.kind(),
                    format!("the staging directory `{}` already exists", path.display()),
                )
            } else {
                err
            }
        })?;
    Ok(path.to_path_buf())
}

/// The session runtime directory to stage in, when it is a private one.
///
/// `$XDG_RUNTIME_DIR` is per-user, mode 0700, and owned by the session
/// manager where one exists, so a directory created there cannot be
/// pre-created or named by another user. Any other mode does not qualify and
/// the run falls back to an unpredictable name in the temp directory.
///
/// The mode alone is not the test: a 0700 directory owned by someone else is
/// unreadable to us but not ours, and a run that staged in one would fail on
/// the create rather than fall back. Ownership is asked as well.
pub(crate) fn runtime_dir_host() -> Option<PathBuf> {
    use std::os::unix::fs::{MetadataExt, PermissionsExt};

    let dir = PathBuf::from(std::env::var_os("XDG_RUNTIME_DIR")?);
    if !dir.is_absolute() {
        return None;
    }
    let meta = dir.metadata().ok()?;
    let me = unsafe { libc::geteuid() };
    if meta.uid() != me {
        return None;
    }
    (meta.permissions().mode() & 0o777 == 0o700).then_some(dir)
}

/// Remove the staging leftovers of runs that are no longer alive.
///
/// [`StagingGuard`] removes the directory on every path a run can return by,
/// but a signal does not unwind: a Ctrl-C, or anything else that kills bailey
/// without unwinding, leaves it behind. Sweeping before making our own means
/// a leftover heals on the next run rather than accumulating one per
/// interrupted run.
///
/// A leftover is identified by the pid its name carries, and removed only when
/// that pid is gone, the entry is this user's own directory, and the directory
/// is empty. A run still alive may well be a concurrent one, another user's
/// staging is not ours to remove, and a directory with contents was filled by
/// something else, so none of the three is touched.
///
/// Both places a run may stage are swept, because a run that staged under the
/// session runtime directory leaves a directory the temp directory never sees.
fn sweep_stale_staging() {
    let temp = std::env::temp_dir();
    sweep_staging(&temp);
    if let Some(runtime) = runtime_dir_host()
        && runtime != temp
    {
        sweep_staging(&runtime);
    }
}

/// Remove the dead runs' staging leftovers from `dir`.
fn sweep_staging(dir: &Path) {
    use std::os::unix::fs::MetadataExt;

    let me = unsafe { libc::geteuid() };
    let Ok(entries) = std::fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        let name = entry.file_name();
        let Some(name) = name.to_str() else {
            continue;
        };
        let Some(rest) = name.strip_prefix(STAGING_PREFIX) else {
            continue;
        };
        // The name is `<pid>.<suffix>`. A bare pid is the shape the staging
        // directory had before the suffix existed, so a leftover written by an
        // older bailey is recognized too. Anything else is not ours to
        // interpret.
        let (pid, _) = rest.split_once('.').unwrap_or((rest, ""));
        if pid.is_empty() || !pid.bytes().all(|b| b.is_ascii_digit()) {
            continue;
        }
        // A process id that is still running belongs to a run in progress,
        // which may well be a concurrent one.
        if Path::new("/proc").join(pid).exists() {
            continue;
        }
        // Another user's leftovers are not ours to remove, and saying so would
        // be noise on every run. The entry must also be a directory we own.
        let Ok(meta) = entry.metadata() else {
            continue;
        };
        if !meta.is_dir() || meta.uid() != me {
            continue;
        }
        // A mountpoint staging directory is empty on the host by construction:
        // the tmpfs is mounted over it inside the target's own mount
        // namespace, so nothing a run does ever lands in it. The other shape a
        // run leaves is the generated-files staging, which holds nothing but
        // the files bailey wrote there. A non-empty directory that is neither
        // was filled by something else and is not ours however its name is
        // spelled. `remove_dir` refusing a non-empty directory is the whole
        // guarantee.
        let generated = generated_file_names(&entry.path());
        match generated {
            None => {
                let _ = std::fs::remove_dir(entry.path());
            }
            Some(names) => {
                for name in names {
                    let _ = std::fs::remove_file(entry.path().join(name));
                }
                let _ = std::fs::remove_dir(entry.path());
            }
        }
    }
}

/// The generated files a staging directory holds, when it holds only those.
///
/// A run that died between writing the generated files and mounting them left
/// a directory that the mountpoint rule above would refuse forever: the files
/// make it non-empty, and nothing else would ever empty it. A directory whose
/// every entry is one of the names the generated-files staging uses is one of
/// those, and it is safe to empty.
fn generated_file_names(dir: &Path) -> Option<Vec<&'static str>> {
    let mut names = Vec::new();
    for entry in std::fs::read_dir(dir).ok()?.flatten() {
        let name = match entry.file_name().to_str()? {
            "hosts" => "hosts",
            "resolv.conf" => "resolv.conf",
            _ => return None,
        };
        if entry.metadata().ok()?.is_dir() {
            return None;
        }
        names.push(name);
    }
    if names.is_empty() { None } else { Some(names) }
}

/// The host path behind one the target sees, following a relocated grant.
pub(crate) fn to_host_path(policy: &Policy, path: &Path) -> PathBuf {
    for rule in &policy.filesystem {
        if let Some(at) = &rule.at
            && let Ok(rest) = path.strip_prefix(at)
        {
            return rule.path.join(rest);
        }
    }
    path.to_path_buf()
}

/// Where the target sees a host path, following a relocated grant.
fn to_visible_path(policy: &Policy, path: &Path) -> PathBuf {
    for rule in &policy.filesystem {
        if let Some(at) = &rule.at
            && let Ok(rest) = path.strip_prefix(&rule.path)
        {
            return at.join(rest);
        }
    }
    path.to_path_buf()
}

/// The `statfs` magic of a FUSE filesystem.
const FUSE_MAGIC: i64 = 0x6573_5546;

/// Build the bind-mount and concealment set for isolation from the policy.
///
/// Nested paths under an already-included directory are skipped (they come
/// along with the parent bind), and `/proc` is omitted because a fresh `/proc`
/// is mounted in the new PID namespace.
///
/// A denied path is never bound. Where a denial sits beneath a path that is
/// bound, it arrives with its parent and is covered over instead, which is what
/// makes a nested denial enforceable: Landlock rules can only add access.
fn build_isolation_plan(
    policy: &Policy,
    mode: NetworkMode,
    world: &World,
    implicit_write: &[PathBuf],
    workspace: Option<isolation::Overlay>,
    ca_bundle: Option<&Path>,
    reserved: &[PathBuf],
) -> Result<IsolationPlan, BackendError> {
    sweep_stale_staging();

    // A deny or a read-only island may be written either where the host keeps
    // the path or where the target will see it, and a relocated grant makes
    // those different. Each is put into the terms the step that uses it works
    // in, or it matches nothing and is silently dropped.
    let denied_paths: Vec<PathBuf> = policy
        .denied
        .iter()
        .map(|path| to_host_path(policy, path))
        .collect();
    let denied = |path: &Path| denied_paths.iter().any(|deny| path.starts_with(deny));

    let relocation: BTreeMap<PathBuf, PathBuf> = policy
        .filesystem
        .iter()
        .filter_map(|rule| rule.at.clone().map(|at| (rule.path.clone(), at)))
        .collect();

    let mut paths: Vec<PathBuf> = policy
        .filesystem
        .iter()
        .map(|rule| rule.path.clone())
        .chain(policy.devices.iter().map(|rule| rule.path.clone()))
        // The terminal has to exist inside the reconstructed root, or a program
        // that opens its own tty by name finds nothing there.
        .chain(world.terminal.clone())
        .filter(|path| !path.starts_with("/proc"))
        .filter(|path| !denied(path))
        .collect();
    paths.sort();
    paths.dedup();

    // What the policy names, before any of it is turned into mounts: a symlink
    // is only worth preserving when following it lands somewhere granted.
    let granted: Vec<PathBuf> = paths.clone();

    let mut binds = Vec::new();
    let mut links = Vec::new();
    // Each bound directory as its host source and where it lands. A path
    // beneath one arrives through it, but only at the root's landing spot: a
    // grant relocated anywhere else, such as a generated `resolv.conf`
    // staged under a granted `/run`, still needs a bind of its own.
    //
    // The project of an overlay is such a directory that is never bound. What
    // the policy grants beneath it arrives through the overlay.
    let overlay = workspace.as_ref().map(|mount| BindMount {
        source: mount.project.clone(),
        at: mount.visible.clone(),
        is_dir: true,
    });
    let mut roots: Vec<(PathBuf, PathBuf)> = overlay
        .iter()
        .map(|overlay| (overlay.source.clone(), overlay.at.clone()))
        .collect();
    for path in paths {
        let at = relocation
            .get(&path)
            .cloned()
            .unwrap_or_else(|| path.clone());
        let arrives = roots.iter().any(|(source, landed)| {
            path.strip_prefix(source)
                .is_ok_and(|rest| landed.join(rest) == at)
        });
        if arrives {
            continue;
        }
        let meta = match probe_grant(&path)? {
            GrantState::Missing => continue,
            GrantState::Live(meta) => meta,
        };
        // A symlink is recreated rather than bound when the policy already
        // provides what it points at. Binding through it would put a regular
        // file where the link was, and a program that resolves paths relative to
        // itself, an interpreter loading its own modules, then looks beside the
        // link rather than beside the file: node fails to find its own code that
        // way.
        //
        // Where the policy does *not* cover the destination, the link is bound
        // through as before. That is what makes a lone symlinked binary run
        // without granting the store it points into, which is the ordinary case
        // for anything installed by a version manager.
        if let Ok(to) = std::fs::read_link(&path) {
            let resolved = std::fs::canonicalize(&path).unwrap_or_else(|_| path.clone());
            let provided = granted.iter().any(|grant| resolved.starts_with(grant));
            // Files only. A link to a directory is a mountpoint other paths are
            // placed under, and on a system where `/bin` is a link to `usr/bin`,
            // recreating it means the next path beneath it is created inside the
            // bound `/usr` rather than in the new root.
            let to_file = std::fs::metadata(&resolved)
                .map(|meta| meta.is_file())
                .unwrap_or(false);
            if provided && to_file {
                links.push(isolation::SymLink { at: path, to });
                continue;
            }
        }
        let is_dir = meta.is_dir();
        if is_dir {
            roots.push((path.clone(), at.clone()));
        }
        binds.push(BindMount {
            source: path,
            at,
            is_dir,
        });
    }
    // Mounted in this order, so a bind must follow any bind it lands inside.
    // Sorting by host source alone lets a relocated file land first and be
    // covered by its destination's directory.
    binds.sort_by(|a, b| a.at.cmp(&b.at));

    let mut conceal = Vec::new();
    for path in &denied_paths {
        // Concealment covers a denied path where it ends up, which is not
        // where the host keeps it once its parent has been relocated.
        // Covering the host path would leave the denied one reachable at
        // its new location, which is the grant leaking exactly what the
        // deny was written to withhold. A relocated grant beneath a bound
        // directory shows the same host path in both places, so every bind
        // that carries it gets a cover.
        let carriers: Vec<&BindMount> = match &overlay {
            Some(overlay) if path.starts_with(&overlay.source) => vec![overlay],
            _ => binds
                .iter()
                .filter(|bind| path.starts_with(&bind.source))
                .collect(),
        };
        if carriers.is_empty() {
            continue;
        }
        let is_dir = match probe_grant(path)? {
            // A denied path that does not exist needs no cover: there is
            // nothing on the host, so nothing can arrive inside the bind.
            GrantState::Missing => continue,
            GrantState::Live(meta) => meta.is_dir(),
        };
        for bind in carriers {
            let Ok(relative) = path.strip_prefix(&bind.source) else {
                continue;
            };
            conceal.push(Conceal {
                path: bind.at.join(relative),
                is_dir,
            });
        }
    }
    let temporary = policy.resources.tmp_dir.iter().map(|dir| BindMount {
        source: dir.clone(),
        at: "/tmp".into(),
        is_dir: true,
    });
    let shown: Vec<BindMount> = binds
        .iter()
        .cloned()
        .chain(temporary.filter(|_| world.private_tmp))
        .chain(overlay.clone())
        .collect();
    conceal.extend(reserved_covers(&shown, reserved));

    // The remount happens inside the reconstructed root, so an island is named
    // where the target sees it. The host spelling travels with it, because the
    // question of whether the sandbox lost the path can only be asked there.
    let mut read_only: Vec<ReadOnly> = policy
        .read_only
        .iter()
        .map(|path| ReadOnly {
            host: path.clone(),
            visible: to_visible_path(policy, path),
        })
        .collect();
    read_only.extend(unwritable_beneath_implicit(policy, world, implicit_write));
    read_only.extend(metadata_read_only(policy));
    read_only.sort_by(|a, b| a.visible.cmp(&b.visible));
    read_only.dedup_by(|a, b| a.visible == b.visible);
    let writable = writable_beneath(policy, &read_only);

    // The interception bundle: bound read-only over every
    // system trust path the reconstructed root carries, and the host's own
    // bundle added as a bind of its own when the root carries none, so
    // there is always one to cover. A path a denial covers over is
    // skipped: the cover would hide the bundle again.
    let mut ca_bundle_source = None;
    let mut ca_bundle_overlays = Vec::new();
    let mut ca_bundle_visible = None;
    if !policy.http.intercept.is_empty() {
        let Some(bundle) = ca_bundle else {
            return Err(BackendError::Command(
                "the policy intercepts hosts, which needs the CA bundle \
                 directory this run did not create; the run is refused"
                    .into(),
            ));
        };
        ca_bundle_source = Some(bundle.to_path_buf());
        for listed in crate::broker::CA_BUNDLE_PATHS {
            let path = PathBuf::from(listed);
            if conceal.iter().any(|cover| path.starts_with(&cover.path)) {
                continue;
            }
            let present = binds
                .iter()
                .any(|bind| (bind.is_dir && path.starts_with(&bind.at)) || bind.at == path)
                || links.iter().any(|link| link.at == path);
            if present {
                if ca_bundle_visible.is_none() {
                    ca_bundle_visible = Some(path.clone());
                }
                ca_bundle_overlays.push(path);
            }
        }
        if ca_bundle_overlays.is_empty() {
            let host = crate::broker::system_ca_bundle().ok_or_else(|| {
                BackendError::Command(
                    "no system trust bundle exists on this host, and an \
                     intercepted run has nothing to bind its CA over; the \
                     run is refused"
                        .into(),
                )
            })?;
            binds.push(BindMount {
                source: host.clone(),
                at: host.clone(),
                is_dir: false,
            });
            ca_bundle_visible = Some(host.clone());
            ca_bundle_overlays.push(host);
        }
    }

    Ok(IsolationPlan {
        binds,
        links,
        conceal,
        read_only,
        writable,
        network: mode == NetworkMode::Isolated,
        home: world
            .home_host
            .as_ref()
            .map(|host| (host.clone(), world.home_inside.clone())),
        private_tmp: world.private_tmp,
        tmp_bytes: policy.resources.tmp_bytes.unwrap_or(DEFAULT_TMP_BYTES),
        tmp_dir: policy.resources.tmp_dir.clone(),
        devpts: world.devpts,
        private_shm: world.private_shm,
        shm_bytes: policy.resources.shm_bytes.unwrap_or(DEFAULT_SHM_BYTES),
        runtime_dir: world::runtime_dir_inside(policy),
        cwd: world.cwd.clone(),
        staging: staging_dir()?,
        ca_bundle_source,
        ca_bundle_overlays,
        ca_bundle_visible,
        overlay: workspace,
        read_only_binds: false,
    })
}

/// Covers for every place a bind shows a directory bailey keeps for itself,
/// such as the registry of runs or the store of kept layers.
///
/// Compared by resolved path, because a grant may reach the directory through
/// an alias such as `/var/run`. The whole directory is covered, since a target
/// could move it aside with a cover further down, and a missing one is created,
/// since a later run may put something there.
fn reserved_covers(binds: &[BindMount], reserved: &[PathBuf]) -> Vec<Conceal> {
    use std::os::unix::fs::DirBuilderExt;

    let shown = |dir: &Path| {
        let sources = binds
            .iter()
            .filter_map(|bind| bind.source.canonicalize().ok());
        sources.into_iter().any(|source| dir.starts_with(source))
    };
    let reserved: Vec<PathBuf> = reserved
        .iter()
        .filter_map(|dir| {
            let nearest = dir
                .ancestors()
                .skip(1)
                .find_map(|dir| dir.canonicalize().ok());
            if nearest.is_some_and(|dir| shown(&dir)) {
                let _ = std::fs::DirBuilder::new()
                    .recursive(true)
                    .mode(0o700)
                    .create(dir);
            }
            dir.canonicalize().ok().filter(|dir| dir.is_dir())
        })
        .collect();
    let mut covers = Vec::new();
    for bind in binds {
        let Ok(source) = bind.source.canonicalize() else {
            continue;
        };
        for reserved in &reserved {
            if source.starts_with(reserved) {
                covers.push(Conceal {
                    path: bind.at.clone(),
                    is_dir: bind.is_dir,
                });
            } else if let Ok(relative) = reserved.strip_prefix(&source) {
                covers.push(Conceal {
                    path: bind.at.join(relative),
                    is_dir: true,
                });
            }
        }
    }
    covers
}

/// Granted paths that sit beneath something bailey granted for writing on the
/// user's behalf, and that the user did not grant for writing.
///
/// Bailey adds grants nobody wrote, because a policy that cannot reach the thing
/// it is about is not a policy: the private home, private temporary storage, and
/// a confined shell's launch directory. Landlock rights only add, so a writable
/// implicit grant covers every narrower grant beneath it and the narrower one
/// cannot take the right back. A user who wrote `read` would get write, and the
/// write would reach the host file through the bind mount.
///
/// Remounting those paths read-only is what holds the grant the user actually
/// wrote. It is the same mechanism a `read_only` island uses, and the VFS
/// enforces it whatever Landlock says.
///
/// This deliberately does not apply to two grants the *user* wrote. Granting
/// write on a directory and read on something beneath it resolves to a writable
/// path, which is the documented merge rule and is what they asked for.
fn unwritable_beneath_implicit(
    policy: &Policy,
    world: &World,
    implicit: &[PathBuf],
) -> Vec<ReadOnly> {
    // The remount that consumes this vector strips the leading `/` and resolves
    // what is left beneath the reconstructed root, so every entry has to be
    // spelled where the target sees it. The roots are translated into the same
    // spelling before they are compared against the rules, or a relocated grant
    // is never recognised as sitting beneath its own root and is skipped in
    // silence.
    let mut roots: Vec<PathBuf> = implicit
        .iter()
        .map(|path| to_visible_path(policy, path))
        .collect();
    if world.home_host.is_some() {
        roots.push(world.home_inside.clone());
    }
    if roots.is_empty() {
        return Vec::new();
    }

    policy
        .filesystem
        .iter()
        .filter(|rule| !rule.access.contains(policy::Access::WRITE))
        .map(|rule| ReadOnly {
            host: rule.path.clone(),
            visible: rule.visible().clone(),
        })
        .filter(|entry| {
            roots.iter().any(|root| {
                entry.visible.as_path() != root.as_path() && entry.visible.starts_with(root)
            })
        })
        .collect()
}

/// Writable grants beneath a path in `read_only` that the policy does not name
/// as an island, as the target sees them. An island holds for all beneath it.
fn writable_beneath(policy: &Policy, read_only: &[ReadOnly]) -> Vec<PathBuf> {
    let islands: Vec<PathBuf> = policy
        .read_only
        .iter()
        .map(|path| to_visible_path(policy, path))
        .collect();
    let mut writable: Vec<PathBuf> = policy
        .filesystem
        .iter()
        .filter(|rule| rule.access.contains(policy::Access::WRITE))
        .map(|rule| rule.visible().clone())
        .filter(|path| !islands.iter().any(|island| path.starts_with(island)))
        .filter(|path| {
            read_only
                .iter()
                .any(|entry| path.starts_with(&entry.visible))
        })
        .collect();
    writable.sort();
    writable.dedup();
    writable
}

/// Read-only grants that no writable grant overlaps, so the path is read-only
/// in effect and can be mounted read-only.
///
/// Landlock does not mediate chmod, chown, utimes or xattr, so without the
/// mount those still succeed on a path the policy only grants read. A grant a
/// writable grant overlaps in either direction is left alone: a writable
/// ancestor keeps the path writable, which is the documented merge rule, and a
/// writable descendant would be broken by remounting its parent.
fn metadata_read_only(policy: &Policy) -> Vec<ReadOnly> {
    policy
        .filesystem
        .iter()
        .filter(|rule| !rule.access.contains(policy::Access::WRITE))
        // A kernel filesystem cannot be remounted read-only from a user
        // namespace: it is inherited with its flags locked, and the attempt
        // fails the whole run. There is nothing to close there either, since
        // its attributes are the kernel's rather than a file's.
        .filter(|rule| !is_kernel_filesystem(&rule.path))
        .filter(|rule| {
            !policy.filesystem.iter().any(|other| {
                other.access.contains(policy::Access::WRITE)
                    && (rule.path.starts_with(other.path.as_path())
                        || other.path.starts_with(rule.path.as_path()))
            })
        })
        .map(|rule| ReadOnly {
            host: rule.path.clone(),
            visible: rule.visible().clone(),
        })
        .collect()
}

/// Whether a path sits on a filesystem the kernel synthesises.
///
/// Read with `statfs`, so a path is judged by what it is really on rather than
/// by matching its name.
fn is_kernel_filesystem(path: &Path) -> bool {
    // sysfs, proc, cgroup v1 and v2, devpts, debugfs, securityfs, tracefs, bpf.
    const KERNEL_MAGIC: [i64; 9] = [
        0x6265_6572,
        0x9fa0,
        0x0027_e0eb,
        0x6367_7270,
        0x1cd1,
        0x6462_6720,
        0x7363_6673,
        0x7472_6163,
        -0x3501_b5ef,
    ];
    statfs_magic(path).is_some_and(|magic| KERNEL_MAGIC.contains(&magic))
}

/// Whether a path sits on a FUSE filesystem.
fn is_fuse(path: &Path) -> bool {
    statfs_magic(path) == Some(FUSE_MAGIC)
}

/// The `statfs` magic of the filesystem a path sits on.
fn statfs_magic(path: &Path) -> Option<i64> {
    let Ok(raw) = std::ffi::CString::new(path.as_os_str().as_encoded_bytes()) else {
        return None;
    };
    let mut buf: libc::statfs = unsafe { std::mem::zeroed() };
    if unsafe { libc::statfs(raw.as_ptr(), &mut buf) } != 0 {
        return None;
    }
    Some(buf.f_type as i64)
}

/// What a failed read of a granted path usually means.
///
/// A mount whose server has gone away answers reads with EIO or ESTALE once
/// the connection is torn down, and hangs before that. FUSE is where this
/// happens most, so the note names it when `statfs` can still see the mount.
fn stale_mount_note(path: &Path) -> String {
    if is_fuse(path) {
        "The path sits on a FUSE filesystem; check that the mount is alive.".to_string()
    } else {
        "A stale FUSE or network mount is the usual cause; check that the \
         mounts this path depends on are alive."
            .to_string()
    }
}

/// The state of a path the policy names.
enum GrantState {
    /// The path does not exist. Grants may name optional paths, so this is a
    /// normal skip.
    Missing,
    /// The path exists.
    Live(std::fs::Metadata),
}

/// Read the state of a path the policy names.
///
/// A missing path is skipped, and any other failure refuses the run: a grant
/// that cannot be read would leave the target narrower than the policy says,
/// which is a silence this tool exists to refuse.
fn probe_grant(path: &Path) -> Result<GrantState, BackendError> {
    match std::fs::metadata(path) {
        Ok(meta) => Ok(GrantState::Live(meta)),
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(GrantState::Missing),
        Err(err) => Err(BackendError::UnreadablePath(format!(
            "the policy grants `{}`, but it could not be read: {}. {} The run is \
             refused rather than started narrower than the policy says.",
            path.display(),
            err,
            stale_mount_note(path),
        ))),
    }
}

fn fs_access_bits(access: policy::Access) -> Option<BitFlags<AccessFs>> {
    let mut bits = BitFlags::<AccessFs>::empty();
    if access.contains(policy::Access::READ) {
        bits |= AccessFs::ReadFile | AccessFs::ReadDir;
    }
    if access.contains(policy::Access::WRITE) {
        bits |= AccessFs::from_write(TARGET_ABI);
    }
    if access.contains(policy::Access::EXECUTE) {
        bits |= AccessFs::Execute;
    }
    // Socket connect is the ABI v9 right, so naming it here is what keeps a
    // `connect` grant from being folded into a read or write grant, which
    // would hand every socket in the hierarchy to any granted path.
    if access.contains(policy::Access::CONNECT) {
        bits |= AccessFs::ResolveUnix;
    }
    if bits.is_empty() { None } else { Some(bits) }
}

/// Confine the calling thread, failing unless the kernel enforces all of
/// `ruleset`.
pub(crate) fn restrict_fully(ruleset: RulesetCreated) -> io::Result<()> {
    let status = ruleset.restrict_self().map_err(|error| {
        std::iter::successors(Some(&error as &dyn std::error::Error), |e| e.source())
            .find_map(|e| e.downcast_ref::<io::Error>()?.raw_os_error())
            .map_or_else(|| landlock_err(&error), io::Error::from_raw_os_error)
    })?;
    if status.ruleset != RulesetStatus::FullyEnforced {
        return Err(io::ErrorKind::Unsupported.into());
    }
    Ok(())
}

fn landlock_err(err: impl std::fmt::Display) -> io::Error {
    io::Error::other(format!("landlock: {err}"))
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
fn report_widened_grants(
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

fn report_unenforceable_denials(policy: &Policy, nested: bool, report: &mut RunReport) {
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
fn note_runtime_dir_grant(policy: &Policy, report: &mut RunReport) {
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

pub(crate) fn set_no_new_privs() -> io::Result<()> {
    // Required before applying seccomp or Landlock without CAP_SYS_ADMIN.
    let result = unsafe { libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) };
    if result != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

/// Drop every capability, so the target cannot act on the namespace it is in.
///
/// With `keep_mount`, `CAP_SYS_ADMIN` survives instead. This is what
/// `self_fuse` promises: the power to mount inside the run's own namespace, and
/// nothing beyond it.
///
/// A run without a user namespace of its own cannot trim its bounding set. It
/// has no capability to begin with, and `no_new_privs` keeps it from gaining
/// one.
pub(crate) fn drop_capabilities(keep_mount: bool) -> io::Result<()> {
    let kept: &[Capability] = if keep_mount {
        &[Capability::SysAdmin]
    } else {
        &[]
    };
    let trimmed = trim_bounding_set(kept)?;
    hold_only(kept, trimmed)
}

/// Pin `RLIMIT_CORE` to zero, hard as well as soft.
pub(crate) fn set_no_core_dumps() -> io::Result<()> {
    let limit = libc::rlimit {
        rlim_cur: 0,
        rlim_max: 0,
    };
    if unsafe { libc::setrlimit(libc::RLIMIT_CORE, &limit) } != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

/// Lower the caller's own rlimit to the policy's ceiling, never raise it.
///
/// An unprivileged process cannot raise a hard limit, so a policy asking for
/// more than the caller has would fail in the child and refuse the run for
/// nothing. Taking the minimum of the two means the target is always bounded
/// by at most the policy's number, and never granted anything the caller
/// could not already do. The soft limit stays where it was when that was
/// already lower, rather than being lifted to the policy's number, which
/// keeps programs using `select()` from being handed descriptors above 1024
/// they never asked for.
macro_rules! lower_rlimit {
    ($resource:expr, $ceiling:expr) => {{
        let ceiling = $ceiling as libc::rlim_t;
        let mut current = libc::rlimit {
            rlim_cur: 0,
            rlim_max: 0,
        };
        if unsafe { libc::getrlimit($resource, &mut current) } != 0 {
            return Err(io::Error::last_os_error());
        }
        let limit = libc::rlimit {
            rlim_cur: current.rlim_cur.min(ceiling),
            rlim_max: current.rlim_max.min(ceiling),
        };
        if unsafe { libc::setrlimit($resource, &limit) } != 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    }};
}

/// Bound the number of processes with `RLIMIT_NPROC`, standing in for the
/// cgroup's `pids.max` where no cgroup was delegated.
///
/// The count behind this limit is kept per user within a user namespace, so it
/// only means the policy's number on a run that made one: there the count
/// begins at the target, and every process it goes on to start is charged to
/// it. On a run that stayed in the caller's namespace the same number would
/// count every process the caller already owns, which is why this is not set
/// there at all.
///
/// The soft and hard limit are both set, since a process may raise its own
/// soft limit as far as the hard one.
pub(crate) fn set_process_limit(max: u64) -> io::Result<()> {
    lower_rlimit!(libc::RLIMIT_NPROC, max)
}

/// Caps the size of any single file the target writes.
///
/// Both the soft and hard limit are set. Leaving the hard limit alone would
/// leave the soft one advisory, since a process may raise its own soft limit
/// up to the hard one, and the target is exactly the party being restrained.
///
/// Exceeding it raises SIGXFSZ, and a write past the limit fails with EFBIG
/// for a process that handles or ignores the signal.
pub(crate) fn set_file_size_limit(bytes: u64) -> io::Result<()> {
    lower_rlimit!(libc::RLIMIT_FSIZE, bytes)
}

/// `RLIMIT_NOFILE`: the largest descriptor number a process may newly open.
/// Inherited descriptors above it stay open, which is how the kernel defines
/// the limit, not something bailey chooses.
pub(crate) fn set_open_files_limit(count: u64) -> io::Result<()> {
    lower_rlimit!(libc::RLIMIT_NOFILE, count)
}

/// `RLIMIT_AS`: what a process may map, which is not what it may keep
/// resident. Applied only as the opt-in stand-in for a memory limit no cgroup
/// could carry, and reported as exactly that.
pub(crate) fn set_address_space_limit(bytes: u64) -> io::Result<()> {
    lower_rlimit!(libc::RLIMIT_AS, bytes)
}

/// The per-process address-space fallback is a stand-in for `memory` where no
/// cgroup could carry it, so it applies only when a memory limit is set and
/// the run got no cgroup. A cgroup's `memory.max` is the sound answer where
/// one exists, and layering an address-space bound on top would only add the
/// large-reservation breakage.
pub(crate) fn address_space_fallback(resources: &ResourceLimits, cgroup: bool) -> Option<u64> {
    resources
        .address_space_bytes
        .filter(|_| resources.memory_bytes.is_some() && !cgroup)
}

/// `kexec_file_load`, which libc does not name on every target it exists on.
///
/// The syscall is present on aarch64, but the musl bindings have no constant for
/// it, so naming it through libc alone makes the crate build for glibc and not
/// for musl. The number is stable kernel ABI.
#[cfg(all(target_arch = "aarch64", target_env = "musl"))]
const SYS_KEXEC_FILE_LOAD: libc::c_long = 294;
#[cfg(not(all(target_arch = "aarch64", target_env = "musl")))]
const SYS_KEXEC_FILE_LOAD: libc::c_long = libc::SYS_kexec_file_load;

/// Syscalls denied to the target, each entry carrying the kernel name the
/// documentation page uses. These are not needed by normal applications and
/// are common building blocks for sandbox escape, privilege escalation, or
/// tampering with other processes. Every new refusal goes into this table or
/// one of the other named tables below, so the docs test can hold the page
/// and the filter to the same list.
fn denied_syscalls() -> &'static [(&'static str, i64)] {
    &[
        ("ptrace", libc::SYS_ptrace),
        ("add_key", libc::SYS_add_key),
        ("request_key", libc::SYS_request_key),
        ("keyctl", libc::SYS_keyctl),
        ("kexec_load", libc::SYS_kexec_load),
        ("kexec_file_load", SYS_KEXEC_FILE_LOAD),
        ("init_module", libc::SYS_init_module),
        ("finit_module", libc::SYS_finit_module),
        ("delete_module", libc::SYS_delete_module),
        ("bpf", libc::SYS_bpf),
        ("perf_event_open", libc::SYS_perf_event_open),
        ("userfaultfd", libc::SYS_userfaultfd),
        ("swapon", libc::SYS_swapon),
        ("swapoff", libc::SYS_swapoff),
        ("reboot", libc::SYS_reboot),
        ("pivot_root", libc::SYS_pivot_root),
        ("setns", libc::SYS_setns),
        ("unshare", libc::SYS_unshare),
        ("process_vm_readv", libc::SYS_process_vm_readv),
        ("process_vm_writev", libc::SYS_process_vm_writev),
        ("open_by_handle_at", libc::SYS_open_by_handle_at),
        ("acct", libc::SYS_acct),
        // `memfd_create` makes an anonymous executable inode that no
        // filesystem rule can name, so a `PathBeneath` rule on execute cannot
        // reach it. With it denied there is nothing for `execveat` to name
        // through `AT_EMPTY_PATH`, and everything the target runs comes off a
        // path the policy granted.
        ("memfd_create", libc::SYS_memfd_create),
        // Landlock is checked when a file is opened, not when a descriptor is
        // duplicated, so a descriptor taken from bailey carries the access
        // bailey had. Without a PID namespace the target can name bailey and
        // ask for one, which reaches the trust store and the config that was
        // just verified.
        ("pidfd_getfd", libc::SYS_pidfd_getfd),
        // Landlock still mediates the filesystem operations a ring issues, but
        // a ring does not go through `sys_ioctl`, so the subvolume denials
        // below would be reachable through it. Nothing here needs io_uring.
        ("io_uring_setup", libc::SYS_io_uring_setup),
        ("io_uring_enter", libc::SYS_io_uring_enter),
        ("io_uring_register", libc::SYS_io_uring_register),
        ("chroot", libc::SYS_chroot),
        ("quotactl", libc::SYS_quotactl),
        // Same-uid cross-process reach that neither Landlock nor the namespace
        // covers.
        ("kcmp", libc::SYS_kcmp),
        ("process_madvise", libc::SYS_process_madvise),
        ("process_mrelease", libc::SYS_process_mrelease),
        // Bounded only by the ambient memlock limit, which is the host's.
        ("mlockall", libc::SYS_mlockall),
    ]
}

/// The mount syscall family: `mount(2)` and the new mount API that reaches
/// the same power across several calls.
///
/// Denied by default. A policy with `self_fuse` lets them through, because
/// the kernel still gates every one on `CAP_SYS_ADMIN` in the run's user
/// namespace, which is exactly the capability `self_fuse` keeps. Each entry
/// carries the kernel name the documentation page uses.
const MOUNT_SYSCALLS: &[(&str, i64)] = &[
    ("mount", libc::SYS_mount),
    ("umount2", libc::SYS_umount2),
    ("fsopen", libc::SYS_fsopen),
    ("fsconfig", libc::SYS_fsconfig),
    ("fsmount", libc::SYS_fsmount),
    ("move_mount", libc::SYS_move_mount),
    ("open_tree", libc::SYS_open_tree),
    ("fspick", libc::SYS_fspick),
    ("mount_setattr", libc::SYS_mount_setattr),
];

/// Type bytes of the ioctl families that create a subvolume or a snapshot,
/// `_IOC_TYPE(nr)`, in bits 8 to 15 of the request.
///
/// Landlock mediates the VFS path operations, so `mkdir`, `open(O_CREAT)` and
/// `symlink` outside the granted tree are already denied. It does not mediate
/// ioctls on a directory, and a filesystem with subvolumes creates them that
/// way. A snapshot of a subvolume the target controls, taken into any host
/// directory it may merely read that sits on the same filesystem, plants a
/// directory of arbitrary files outside the sandbox. Denying these families
/// here, where Landlock cannot reach, closes that. `0x94` is btrfs (and
/// `FICLONE`, so a reflink copy is refused with it and falls back to a full
/// copy); `0xbc` is bcachefs. Each entry carries the filesystem name the
/// documentation page uses.
const SUBVOL_IOCTL_TYPES: [(&str, u64); 2] = [("btrfs", 0x94), ("bcachefs", 0xbc)];

/// Terminal requests that put bytes into the input queue of a shared tty.
///
/// `TIOCSTI` pushes a byte as though it had been typed, so a target that can
/// reach the caller's terminal can run a command in the caller's shell after
/// the sandbox exits. `TIOCLINUX` reaches the console selection buffer the same
/// way. Current kernels gate `TIOCSTI` behind a capability and a sysctl, and
/// the older ones this still supports do not. Each entry carries the request
/// name the documentation page uses.
const TERMINAL_INJECTION_IOCTLS: [(&str, u64); 2] = [("TIOCSTI", 0x5412), ("TIOCLINUX", 0x541c)];

/// The `CLONE_NEW*` flags a namespace can be built one `clone` at a time
/// with, each carrying the flag name the documentation page uses.
const NAMESPACE_CLONE_FLAGS: [(&str, u64); 7] = [
    ("CLONE_NEWNS", libc::CLONE_NEWNS as u64),
    ("CLONE_NEWCGROUP", libc::CLONE_NEWCGROUP as u64),
    ("CLONE_NEWUTS", libc::CLONE_NEWUTS as u64),
    ("CLONE_NEWIPC", libc::CLONE_NEWIPC as u64),
    ("CLONE_NEWUSER", libc::CLONE_NEWUSER as u64),
    ("CLONE_NEWPID", libc::CLONE_NEWPID as u64),
    ("CLONE_NEWNET", libc::CLONE_NEWNET as u64),
];

pub(crate) fn build_seccomp_filter(
    self_fuse: bool,
    allowed: &[SyscallGroup],
) -> anyhow::Result<seccompiler::BpfProgram> {
    use seccompiler::{
        SeccompAction, SeccompCmpArgLen, SeccompCmpOp, SeccompCondition, SeccompFilter, SeccompRule,
    };

    let mut rules = BTreeMap::new();
    for &(_, nr) in denied_syscalls() {
        // An empty rule vector matches the syscall unconditionally.
        rules.insert(nr, Vec::new());
    }
    for nr in allowed.iter().flat_map(|group| group.syscalls()) {
        rules.remove(nr);
    }
    if !self_fuse {
        for &(_, nr) in MOUNT_SYSCALLS {
            rules.insert(nr, Vec::new());
        }
    }

    // ioctl carries too much that is ordinary to deny whole, so only the
    // subvolume families are refused, each matched on the type byte of the
    // request. The rules are alternatives: an ioctl of either type is denied,
    // every other is left to the kernel.
    let mut ioctl_rules = SUBVOL_IOCTL_TYPES
        .iter()
        .map(|&(_, ty)| {
            Ok(SeccompRule::new(vec![SeccompCondition::new(
                1,
                SeccompCmpArgLen::Dword,
                SeccompCmpOp::MaskedEq(0xff00),
                ty << 8,
            )?])?)
        })
        .collect::<anyhow::Result<Vec<_>>>()?;
    // The terminal is shared with the caller's shell, and these two write to
    // it as though the user had typed. Whole request numbers rather than a
    // family, so only these are refused.
    for (_, request) in TERMINAL_INJECTION_IOCTLS {
        ioctl_rules.push(SeccompRule::new(vec![SeccompCondition::new(
            1,
            SeccompCmpArgLen::Dword,
            SeccompCmpOp::Eq,
            request,
        )?])?);
    }
    rules.insert(libc::SYS_ioctl, ioctl_rules);

    // A namespace can be built one `clone` at a time, so the `CLONE_NEW*`
    // flags are matched where they sit: in the low word of the first
    // argument. Ordinary thread and process creation sets none of them, and
    // is untouched.
    let clone_rules = NAMESPACE_CLONE_FLAGS
        .iter()
        .map(|&(_, flag)| {
            Ok(SeccompRule::new(vec![SeccompCondition::new(
                0,
                SeccompCmpArgLen::Dword,
                SeccompCmpOp::MaskedEq(flag),
                flag,
            )?])?)
        })
        .collect::<anyhow::Result<Vec<_>>>()?;
    rules.insert(libc::SYS_clone, clone_rules);
    // `clone3` carries the same flags behind a pointer, which no seccomp
    // filter can dereference. The prologue answers it `ENOSYS`, so every libc
    // and runtime that tries `clone3` first falls back to `clone`, where the
    // flags above decide, and the kernel limit in the run's guard namespace
    // holds whatever still slips through. The capability drop after everything
    // here is what leaves a namespace a target does build holding nothing it
    // could not already reach.

    let filter = SeccompFilter::new(
        rules,
        SeccompAction::Allow,
        SeccompAction::Errno(libc::EPERM as u32),
        target_arch()?,
    )?;
    Ok(prepend_seccomp_guards(filter.try_into()?))
}

/// The filter of everything that runs in an environment.
///
/// A program there may build sandboxes, so namespaces and mounts are left to
/// the kernel's own checks. What is refused reaches past every namespace: the
/// caller's terminal and keyrings, and large kernel surfaces no sandbox needs.
pub(crate) fn environment_seccomp_program() -> anyhow::Result<seccompiler::BpfProgram> {
    use seccompiler::{
        SeccompAction, SeccompCmpArgLen, SeccompCmpOp, SeccompCondition, SeccompFilter, SeccompRule,
    };

    let mut rules: BTreeMap<libc::c_long, Vec<SeccompRule>> = [
        libc::SYS_keyctl,
        libc::SYS_add_key,
        libc::SYS_request_key,
        libc::SYS_io_uring_setup,
        libc::SYS_io_uring_enter,
        libc::SYS_io_uring_register,
        libc::SYS_userfaultfd,
        libc::SYS_bpf,
        libc::SYS_perf_event_open,
    ]
    .into_iter()
    .map(|nr| (nr, Vec::new()))
    .collect();
    let injections = TERMINAL_INJECTION_IOCTLS
        .iter()
        .map(|&(_, request)| {
            Ok(SeccompRule::new(vec![SeccompCondition::new(
                1,
                SeccompCmpArgLen::Dword,
                SeccompCmpOp::Eq,
                request,
            )?])?)
        })
        .collect::<anyhow::Result<Vec<_>>>()?;
    rules.insert(libc::SYS_ioctl, injections);
    let filter = SeccompFilter::new(
        rules,
        SeccompAction::Allow,
        SeccompAction::Errno(libc::EPERM as u32),
        target_arch()?,
    )?;
    Ok(prepend_seccomp_guards(filter.try_into()?))
}

/// `AUDIT_ARCH_*` value for the architecture the filter was built for. seccomp
/// reports it in `seccomp_data.arch`, and every rule's syscall number is only
/// meaningful for this one.
#[cfg(target_arch = "x86_64")]
pub(crate) const NATIVE_AUDIT_ARCH: u32 = 0xc000_003e;
#[cfg(target_arch = "aarch64")]
pub(crate) const NATIVE_AUDIT_ARCH: u32 = 0xc000_00b7;

/// Builds the guard instructions that precede every generated filter.
///
/// These carry the refusals the generated seccompiler filter cannot express,
/// because seccompiler gives every rule in a filter the same action and these
/// need errnos of their own, plus the architecture check that seccompiler
/// never writes.
///
/// seccompiler compares the syscall number and never looks at
/// `seccomp_data.arch`. A denied syscall reached through a foreign ABI carries
/// a different number under a different architecture, matches no rule, and
/// falls through to the allow action. On x86_64 both the i386 `int 0x80` entry
/// and the x32 ABI do exactly this: measured, a filter that denies a syscall by
/// its native number still runs it when it arrives as the i386 or x32 number.
///
/// The prologue refuses anything whose architecture is not the one the rules
/// were written for. On x86_64 it also refuses the x32 numbering, which shares
/// the native architecture but sets bit 30 of the number. A refused call
/// returns `EPERM`, the same as any other denial, so a foreign ABI is closed
/// rather than left to the incidental behaviour of the rest of the filter.
fn seccomp_guards() -> Vec<seccompiler::sock_filter> {
    use seccompiler::sock_filter;

    // Classic BPF opcodes and seccomp offsets, which libc does not name.
    const BPF_LD_W_ABS: u16 = 0x20;
    const BPF_JMP_JEQ_K: u16 = 0x15;
    const BPF_JMP_JGE_K: u16 = 0x35;
    const BPF_RET_K: u16 = 0x06;
    const ARCH_OFFSET: u32 = 4; // offsetof(seccomp_data, arch)
    const NR_OFFSET: u32 = 0; // offsetof(seccomp_data, nr)
    // Low words of `seccomp_data.args[0]` and `args[2]`, the `socket` family
    // and protocol. Little-endian, which is all bailey builds for.
    const SOCKET_FAMILY_OFFSET: u32 = 16;
    const SOCKET_PROTOCOL_OFFSET: u32 = 32;
    const X32_SYSCALL_BIT: u32 = 0x4000_0000;
    const RET_ERRNO_EPERM: u32 = 0x0005_0000 | (libc::EPERM as u32);
    const RET_ERRNO_EAFNOSUPPORT: u32 = 0x0005_0000 | (libc::EAFNOSUPPORT as u32);
    const RET_ERRNO_EPROTONOSUPPORT: u32 = 0x0005_0000 | (libc::EPROTONOSUPPORT as u32);
    const RET_ERRNO_ENOPROTOOPT: u32 = 0x0005_0000 | (libc::ENOPROTOOPT as u32);
    const RET_ERRNO_ENOSYS: u32 = 0x0005_0000 | (libc::ENOSYS as u32);

    const AF_SMC: i32 = 43;
    const IPPROTO_SMC: i32 = 256;
    const IPPROTO_MPTCP: i32 = 262;

    let stmt = |code: u16, k: u32| sock_filter {
        code,
        jt: 0,
        jf: 0,
        k,
    };
    let jump = |code: u16, k: u32, jt: u8, jf: u8| sock_filter { code, jt, jf, k };

    let mut prologue = vec![
        // A = seccomp_data.arch
        stmt(BPF_LD_W_ABS, ARCH_OFFSET),
        // native arch: skip the refusal; otherwise fall into it
        jump(BPF_JMP_JEQ_K, NATIVE_AUDIT_ARCH, 1, 0),
        stmt(BPF_RET_K, RET_ERRNO_EPERM),
    ];
    // On x86_64 the x32 ABI shares the native arch and only differs by bit 30
    // of the syscall number, so the arch check alone does not stop it.
    #[cfg(target_arch = "x86_64")]
    {
        prologue.extend_from_slice(&[
            // A = seccomp_data.nr
            stmt(BPF_LD_W_ABS, NR_OFFSET),
            // nr with the x32 bit set: fall into the refusal; otherwise skip it
            jump(BPF_JMP_JGE_K, X32_SYSCALL_BIT, 0, 1),
            stmt(BPF_RET_K, RET_ERRNO_EPERM),
        ]);
    }

    // Landlock's TCP rules act only on sockets where `sk_is_tcp()` holds, so
    // these socket kinds would slip past every TCP port rule while still
    // reaching TCP endpoints: MPTCP is a stream protocol that falls back to
    // plain TCP on the wire, and SMC falls back through a socket the kernel
    // opens without the caller's Landlock domain. SMC answers either as its
    // own family or, on 6.11 and later, as an INET socket naming the SMC
    // protocol, so both shapes are refused at `socket()`, before a socket
    // exists to connect or bind with, and with the errno a kernel without
    // the feature returns, so aware clients fall back to TCP and stay under
    // Landlock. The block matches the arguments by their low words, as an
    // `int` argument's upper register word carries nothing the kernel itself
    // relies on. It reloads the syscall number rather than reusing the load
    // above, so it reads the same on every supported architecture.
    let mut socket_guards = vec![
        // A = seccomp_data.nr
        stmt(BPF_LD_W_ABS, NR_OFFSET),
        // not a socket call: jump past the rest of the block to the filter
        sock_filter {
            code: BPF_JMP_JEQ_K,
            jt: 0,
            jf: 0,
            k: libc::SYS_socket as u32,
        },
        // A = the family argument
        stmt(BPF_LD_W_ABS, SOCKET_FAMILY_OFFSET),
        // family AF_SMC: fall into the refusal; otherwise skip it
        jump(BPF_JMP_JEQ_K, AF_SMC as u32, 0, 1),
        stmt(BPF_RET_K, RET_ERRNO_EAFNOSUPPORT),
        // A = the protocol argument
        stmt(BPF_LD_W_ABS, SOCKET_PROTOCOL_OFFSET),
        // protocol IPPROTO_SMC: fall into the refusal; otherwise skip it
        jump(BPF_JMP_JEQ_K, IPPROTO_SMC as u32, 0, 1),
        stmt(BPF_RET_K, RET_ERRNO_EPROTONOSUPPORT),
        // protocol IPPROTO_MPTCP: fall into the refusal; otherwise skip it
        jump(BPF_JMP_JEQ_K, IPPROTO_MPTCP as u32, 0, 1),
        stmt(BPF_RET_K, RET_ERRNO_ENOPROTOOPT),
    ];
    // From the gate, a jump of `jf` skips everything between it and the first
    // instruction after the block.
    socket_guards[1].jf = (socket_guards.len() - 2) as u8;
    prologue.extend_from_slice(&socket_guards);

    // `clone3` carries the namespace flags in a struct a filter cannot read,
    // so it is refused whole, with the errno that makes libcs treat it as
    // unimplemented and fall back to `clone`, whose flags the rules in the
    // filter below do read. `EPERM` would end thread pools rather than route
    // them to the fallback. What no filter sees, the guard user namespace of
    // the run bounds instead.
    let clone3_guards = vec![
        // A = seccomp_data.nr
        stmt(BPF_LD_W_ABS, NR_OFFSET),
        // not clone3: skip the refusal and fall into the filter
        jump(BPF_JMP_JEQ_K, libc::SYS_clone3 as u32, 0, 1),
        stmt(BPF_RET_K, RET_ERRNO_ENOSYS),
    ];
    prologue.extend_from_slice(&clone3_guards);

    prologue
}

/// Prepends the guard prologue to a generated filter.
fn prepend_seccomp_guards(program: seccompiler::BpfProgram) -> seccompiler::BpfProgram {
    let mut guarded = seccomp_guards();
    guarded.extend(program);
    guarded
}

fn target_arch() -> anyhow::Result<seccompiler::TargetArch> {
    #[cfg(target_arch = "x86_64")]
    {
        Ok(seccompiler::TargetArch::x86_64)
    }
    #[cfg(target_arch = "aarch64")]
    {
        Ok(seccompiler::TargetArch::aarch64)
    }
    #[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
    {
        anyhow::bail!("unsupported architecture for seccomp")
    }
}

/// The sockets the broker may create: the internet protocol families only.
///
/// The broker needs no local IPC once it has its descriptors, and a broker
/// that could open a UNIX socket could reach the caller's session bus,
/// `ssh-agent` or `gpg-agent`, which hold the caller's authority. Its filter
/// therefore refuses `socket` and `socketpair` for every family except
/// `AF_INET` and `AF_INET6`.
/// The family is an integer argument, so the filter reads it from the
/// registers and there is nothing to race. `AF_NETLINK` needs no exception:
/// glibc's `AI_ADDRCONFIG` probe fails and it assumes both families, which
/// is what a run wants anyway.
fn broker_socket_family_guards() -> Vec<seccompiler::sock_filter> {
    use seccompiler::sock_filter;

    const BPF_LD_W_ABS: u16 = 0x20;
    const BPF_JMP_JEQ_K: u16 = 0x15;
    const BPF_RET_K: u16 = 0x06;
    const NR_OFFSET: u32 = 0;
    const SOCKET_FAMILY_OFFSET: u32 = 16;
    const RET_ERRNO_EPERM: u32 = 0x0005_0000 | (libc::EPERM as u32);

    let stmt = |code: u16, k: u32| sock_filter {
        code,
        jt: 0,
        jf: 0,
        k,
    };
    let jump = |code: u16, k: u32, jt: u8, jf: u8| sock_filter { code, jt, jf, k };

    // Block layout, with `past` the first instruction after it:
    //   [0] load the syscall number
    //   [1] socket:     fall into the family check
    //   [2] socketpair: fall into the family check, else jump to past
    //   [3] load the family
    //   [4] AF_INET:        jump to past
    //   [5] AF_INET6:       jump to past
    //   [6] refuse the rest
    vec![
        stmt(BPF_LD_W_ABS, NR_OFFSET),
        jump(BPF_JMP_JEQ_K, libc::SYS_socket as u32, 1, 0),
        jump(BPF_JMP_JEQ_K, libc::SYS_socketpair as u32, 0, 4),
        stmt(BPF_LD_W_ABS, SOCKET_FAMILY_OFFSET),
        jump(BPF_JMP_JEQ_K, libc::AF_INET as u32, 2, 0),
        jump(BPF_JMP_JEQ_K, libc::AF_INET6 as u32, 1, 0),
        stmt(BPF_RET_K, RET_ERRNO_EPERM),
    ]
}

/// bailey's seccomp denylist with the broker's IPC boundary.
///
/// The broker runs under the same denylist the target runs, with the socket
/// family guard in front. Applied by [`confine_broker`],
/// which refuses rather than continuing without it.
pub(crate) fn broker_seccomp_program() -> anyhow::Result<seccompiler::BpfProgram> {
    let mut program = broker_socket_family_guards();
    program.extend(prepend_seccomp_guards(build_seccomp_filter(false, &[])?));
    Ok(program)
}

/// The Landlock ABI the broker confines under: a test's forced value when
/// one is set, the kernel's otherwise.
///
/// `BAILEY_BROKER_LANDLOCK_ABI` exists so the below-ABI-6 behaviour the
/// kernel-matrix job sees on old kernels can also be exercised on a new
/// one. Forcing a value higher than the kernel has is answered honestly:
/// the ruleset then covers more than the kernel enforces, and the layers
/// report what was actually enforced.
fn broker_landlock_abi() -> Option<u32> {
    if let Ok(forced) = std::env::var("BAILEY_BROKER_LANDLOCK_ABI")
        && let Ok(version) = forced.trim().parse::<u32>()
    {
        return Some(version);
    }
    crate::backend::probe::landlock_abi()
}

/// The `landlock` crate's ABI value for a version number, clamped to the
/// newest the crate names.
fn landlock_abi_of(version: u32) -> ABI {
    match version {
        1 => ABI::V1,
        2 => ABI::V2,
        3 => ABI::V3,
        4 => ABI::V4,
        5 => ABI::V5,
        _ => ABI::V6,
    }
}

/// Whether the HTTP rules allow a connect to any port.
///
/// A rule without a port allows every port to its host, and Landlock can
/// bound a connect by port alone, so no set of port grants covers such a
/// rule. The caller drops the connect layer instead: every port passes
/// Landlock, and the broker's own ACL stays the boundary for hosts and
/// ports.
fn broker_connects_any_port(http: &crate::policy::HttpPolicy) -> bool {
    http.allow.iter().any(|rule| rule.port.is_none())
}

/// The TCP connect ports the HTTP rules can produce, plus 53 for DNS over
/// TCP.
///
/// A rule without a port can produce both the CONNECT default and the
/// cleartext default. Denied rules never produce a connect, so only the
/// allowances are read.
fn broker_connect_ports(http: &crate::policy::HttpPolicy) -> Vec<u16> {
    let mut ports = std::collections::BTreeSet::new();
    ports.insert(53);
    for rule in &http.allow {
        match rule.port {
            Some(port) => {
                ports.insert(port);
            }
            None => {
                ports.insert(443);
                ports.insert(80);
            }
        }
    }
    ports.into_iter().collect()
}

/// Confine the broker process itself.
///
/// Landlock first: read access to the two files name resolution needs, TCP
/// connect only to the ports the HTTP rules can produce plus 53, abstract
/// UNIX sockets and signals scoped where the kernel has ABI 6, and pathname
/// UNIX resolution handled with no grant from ABI 9. No socket is granted
/// for name resolution: glibc falls back from an unreachable NSS socket to
/// plain DNS. Then bailey's seccomp denylist with the socket family filter.
///
/// A kernel without Landlock degrades rather than refuses: the seccomp
/// family filter is the boundary and holds there. The returned layers say
/// what was actually enforced, for the ready line and the run summary. The
/// seccomp filter is not optional: its failure refuses.
pub fn confine_broker(http: &crate::policy::HttpPolicy) -> io::Result<crate::broker::BrokerLayers> {
    let mut layers = crate::broker::BrokerLayers::default();

    if let Some(version) = broker_landlock_abi()
        && version >= 1
    {
        let abi = landlock_abi_of(version);
        let read: BitFlags<AccessFs> = AccessFs::ReadFile | AccessFs::ReadDir;
        let ruleset = Ruleset::default()
            .set_compatibility(CompatLevel::BestEffort)
            .handle_access(AccessFs::from_all(abi))
            .and_then(|ruleset| {
                if version >= 9 {
                    // Handled with no grant: a pathname UNIX socket cannot
                    // be resolved into an open, and nothing is added to
                    // permit one.
                    ruleset.handle_access(AccessFs::ResolveUnix)
                } else {
                    Ok(ruleset)
                }
            })
            .and_then(|ruleset| {
                // The connect layer is only handled when the port grants
                // can cover the rules: a portless allowance allows every
                // port to its host, and handling the right with no grants
                // would deny what the rule allows.
                if version >= 4 && !broker_connects_any_port(http) {
                    ruleset.handle_access(AccessNet::ConnectTcp)
                } else {
                    Ok(ruleset)
                }
            })
            .and_then(|ruleset| {
                if version >= 6 {
                    ruleset.scope(Scope::from_all(landlock_abi_of(6)))
                } else {
                    Ok(ruleset)
                }
            })
            .map_err(|error| io::Error::other(format!("landlock ruleset: {error}")))?;
        let mut created = ruleset
            .create()
            .map_err(|error| io::Error::other(format!("landlock create: {error}")))?;
        for path in ["/etc/resolv.conf", "/etc/hosts"] {
            if let Ok(file) = std::fs::File::open(path) {
                created = created
                    .add_rule(PathBeneath::new(&file, read))
                    .map_err(|error| io::Error::other(format!("landlock grant {path}: {error}")))?;
            }
        }
        // The upstream TLS sessions verify certificates against the host's
        // own roots, so the bundle files are readable to the
        // broker, and the directories beside them, because the loader lists
        // a hashed-certificates directory as well as reading a bundle file.
        // Nothing else of /etc is granted.
        for path in crate::broker::CA_BUNDLE_PATHS {
            if let Ok(file) = std::fs::File::open(path) {
                created = created
                    .add_rule(PathBeneath::new(&file, AccessFs::ReadFile))
                    .map_err(|error| io::Error::other(format!("landlock grant {path}: {error}")))?;
            }
            if let Some(dir) = std::path::Path::new(path).parent()
                && let Ok(handle) = std::fs::File::open(dir)
            {
                created = created
                    .add_rule(PathBeneath::new(&handle, read))
                    .map_err(|error| {
                        io::Error::other(format!("landlock grant {}: {error}", dir.display()))
                    })?;
            }
        }
        // A portless allowance allows every port to its host, and no set of
        // port grants covers that, so the connect layer is left unhandled
        // and the broker's ACL is the boundary. With only ported rules, the
        // grants cover what they can produce. Before Landlock ABI 4 there is
        // no network right to grant, so the broker's ports go unrestricted,
        // which its layers report.
        if version >= 4 && !broker_connects_any_port(http) {
            for port in broker_connect_ports(http) {
                created = created
                    .add_rule(NetPort::new(port, AccessNet::ConnectTcp))
                    .map_err(|error| {
                        io::Error::other(format!("landlock grant port {port}: {error}"))
                    })?;
            }
        }
        let status = created
            .restrict_self()
            .map_err(|error| io::Error::other(format!("landlock restrict: {error}")))?;
        // A kernel that reports PartiallyEnforced here has dropped the
        // crate's preview rights, such as pathname UNIX resolution when its
        // ABI has no such right yet. Everything it supports was enforced,
        // and the layers below report that, gated by the ABI each layer
        // needs. Only a ruleset that is not enforced at all leaves a layer
        // false beside the version gates.
        let enforced = status.ruleset != RulesetStatus::NotEnforced;
        layers.landlock = enforced && version >= 6;
        layers.landlock_network = enforced && version >= 4 && !broker_connects_any_port(http);
    }

    unsafe {
        if libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0 {
            return Err(io::Error::last_os_error());
        }
    }
    let program =
        broker_seccomp_program().map_err(|error| io::Error::other(format!("seccomp: {error}")))?;
    seccompiler::apply_filter(&program)
        .map_err(|error| io::Error::other(format!("seccomp: {error}")))?;
    layers.seccomp = true;
    Ok(layers)
}

/// Applies cgroup v2 resource limits for the duration of a run and removes the
/// cgroup when dropped. All operations are best-effort: on a system without a
/// writable delegated cgroup the limits are skipped with a warning rather than
/// failing the run.
///
/// The cgroup is created before the target is spawned; the target joins it
/// itself from `pre_exec`, so membership is inherited by everything it forks.
pub(crate) struct CgroupGuard {
    /// The directory of a cgroup that belongs to the caller, which is left in
    /// place. `dir` then names it through this descriptor.
    lent: Option<OwnedFd>,
    dir: Option<PathBuf>,
    failure: Option<String>,
    /// The user-manager scope the run's cgroup came from, when one was asked
    /// for and granted.
    scope: Option<String>,
    /// Why the scope request failed after it was sent, when it was. A gate
    /// that stopped the request leaves this unset: the run's reason stays
    /// what it was before scope requests existed.
    scope_failure: Option<String>,
}

impl CgroupGuard {
    /// Use the cgroup `held` is the directory of, without owning it.
    pub(crate) fn lent(held: OwnedFd) -> Self {
        let dir = PathBuf::from(format!("/proc/self/fd/{}", held.as_raw_fd()));
        Self {
            lent: Some(held),
            dir: Some(dir),
            failure: None,
            scope: None,
            scope_failure: None,
        }
    }

    fn none() -> Self {
        Self {
            lent: None,
            dir: None,
            failure: None,
            scope: None,
            scope_failure: None,
        }
    }

    /// The directory of the cgroup, which a [`Self::lent`] one always has.
    pub(crate) fn path(&self) -> &Path {
        self.dir.as_deref().unwrap_or(Path::new(""))
    }

    fn create(limits: &ResourceLimits, even_without_limits: bool) -> Self {
        if !even_without_limits
            && limits.memory_bytes.is_none()
            && limits.pids_max.is_none()
            && limits.cpu_percent.is_none()
        {
            return Self {
                lent: None,
                dir: None,
                failure: None,
                scope: None,
                scope_failure: None,
            };
        }
        let needed = cgroup::needed_controllers(limits);
        // A run asked for a cgroup without limits is also asked for the
        // measuring controllers, so the peaks can be read from it. Falling
        // back to the limits' controllers alone is today's request: a host
        // that delegates only those keeps the scoping and loses the peaks.
        let wanted = if even_without_limits {
            cgroup::measuring_controllers(&needed)
        } else {
            needed.clone()
        };
        let mut base = None;
        for controllers in cgroup::controller_searches(even_without_limits, &wanted, &needed) {
            if let Some(root) = cgroup::usable_root(&controllers) {
                base = Some(root);
                break;
            }
        }
        let mut scope = None;
        let mut scope_failure = None;
        if base.is_none() {
            match cgroup::request_user_scope() {
                cgroup::UserScope::Granted(unit) => {
                    // The scope holds bailey now, so the same walk as before
                    // finds it as the nearest usable ancestor.
                    base = cgroup::usable_root(&wanted);
                    scope = Some(unit);
                }
                cgroup::UserScope::Refused(reason) => scope_failure = Some(reason),
                cgroup::UserScope::Unavailable(_) => {}
            }
        }
        // Not reported here: the run summary carries it, so a single fact
        // does not appear twice.
        match base
            .ok_or_else(|| {
                io::Error::other(
                    "no cgroup this user may create runs in; a delegated subtree is \
                     needed, or name one with BAILEY_CGROUP_ROOT",
                )
            })
            .and_then(|base| create_run_cgroup(base, limits))
        {
            Ok(dir) => Self {
                lent: None,
                dir: Some(dir),
                failure: None,
                scope,
                scope_failure: None,
            },
            Err(err) => Self {
                lent: None,
                dir: None,
                failure: Some(err.to_string()),
                scope: None,
                scope_failure,
            },
        }
    }

    /// The `cgroup.procs` path the target writes itself into before exec.
    fn procs_path(&self) -> Option<PathBuf> {
        self.dir.as_ref().map(|dir| dir.join("cgroup.procs"))
    }

    /// The run's resource peaks, read from the cgroup before it is removed.
    /// A run with no cgroup reports both peaks as unmeasured, with the reason.
    fn peaks(&self) -> Usage {
        match &self.dir {
            Some(dir) => cgroup::read_peaks(dir),
            None => Self::unmeasured(),
        }
    }

    fn unmeasured() -> Usage {
        Usage {
            memory_peak_bytes: None,
            tasks_peak: None,
            unmeasured: vec![
                "memory: no cgroup for this run".to_owned(),
                "tasks: no cgroup for this run".to_owned(),
            ],
        }
    }

    /// Open the cgroup's `cgroup.kill`, or say why the run has none.
    fn kill_file(&self) -> Result<std::fs::File, String> {
        let Some(dir) = &self.dir else {
            return Err(limits_skip_reason(
                self.failure
                    .as_deref()
                    .or(Some("the run has no cgroup of its own")),
                self.scope_failure.as_deref(),
            ));
        };
        std::fs::OpenOptions::new()
            .write(true)
            .open(dir.join("cgroup.kill"))
            .map_err(|error| format!("the kernel cannot kill a cgroup (needs Linux 5.14): {error}"))
    }

    /// Wait briefly for a killed cgroup's last members to exit, since it cannot
    /// be removed before.
    fn wait_empty(&self) {
        let Some(events) = self.dir.as_ref().map(|dir| dir.join("cgroup.events")) else {
            return;
        };
        for _ in 0..50 {
            match std::fs::read_to_string(&events) {
                Ok(text) if text.contains("populated 1") => {
                    std::thread::sleep(Duration::from_millis(2));
                }
                _ => return,
            }
        }
    }

    /// The kernel's id for this cgroup, which is what a BPF program comparing
    /// `bpf_get_current_cgroup_id()` sees. On cgroup v2 it is the directory's
    /// inode number.
    fn id(&self) -> Option<u64> {
        use std::os::unix::fs::MetadataExt;
        let dir = self.dir.as_ref()?;
        std::fs::metadata(dir).ok().map(|meta| meta.ino())
    }
}

impl Drop for CgroupGuard {
    fn drop(&mut self) {
        if let (Some(dir), None) = (&self.dir, &self.lent) {
            let _ = std::fs::remove_dir(dir);
        }
    }
}

/// Create the run's own cgroup under an already-found `base`, with the
/// policy's limits written into it.
///
/// The pid alone would not name it, since one process may have several runs and
/// a pid is reused.
fn create_run_cgroup(base: PathBuf, limits: &ResourceLimits) -> io::Result<PathBuf> {
    sweep_run_cgroups(&base);
    let dir = base.join(format!("bailey.{}.{}", std::process::id(), random_suffix()));
    std::fs::create_dir(&dir)?;
    if let Err(error) = write_limits(&dir, limits) {
        let _ = std::fs::remove_dir(&dir);
        return Err(error);
    }
    Ok(dir)
}

/// Remove the cgroups of runs whose supervisor is gone. One that still holds a
/// process outlives this, since the kernel removes an empty cgroup alone.
fn sweep_run_cgroups(base: &Path) {
    let Ok(entries) = std::fs::read_dir(base) else {
        return;
    };
    for entry in entries.flatten() {
        let name = entry.file_name();
        let owner = name
            .to_str()
            .and_then(|name| name.strip_prefix("bailey."))
            .and_then(|rest| rest.split_once('.'))
            .and_then(|(pid, _)| pid.parse::<u32>().ok());
        if owner.is_some_and(|pid| !Path::new("/proc").join(pid.to_string()).exists()) {
            let _ = std::fs::remove_dir(entry.path());
        }
    }
}

pub(crate) fn write_limits(dir: &Path, limits: &ResourceLimits) -> io::Result<()> {
    if let Some(memory) = limits.memory_bytes {
        std::fs::write(dir.join("memory.max"), memory.to_string())?;
    }
    if let Some(pids) = limits.pids_max {
        std::fs::write(dir.join("pids.max"), pids.to_string())?;
    }
    if let Some(cpu) = limits.cpu_percent {
        let quota = u64::from(cpu) * 1000;
        std::fs::write(dir.join("cpu.max"), format!("{quota} 100000"))?;
    }

    Ok(())
}

/// The skipped reason for resource limits: the failure that stopped the
/// cgroup, with the user manager's refusal appended when one was received. A
/// request that no gate let through leaves the reason unchanged.
fn limits_skip_reason(failure: Option<&str>, scope_failure: Option<&str>) -> String {
    let reason = failure.unwrap_or("no writable delegated cgroup");
    match scope_failure {
        Some(refusal) => format!("{reason}; systemd user scope: {refusal}"),
        None => reason.to_owned(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_support::skip;

    /// A listener handover cannot be combined with namespace isolation. The
    /// guard runs before any setup, so the refusal costs nothing and leaves
    /// no world behind.
    #[test]
    fn an_audit_listener_refuses_isolation() {
        let backend = EnforceBackend {
            isolate: true,
            audit_listener: Some(3),
            ..EnforceBackend::default()
        };
        let target = Target {
            program: PathBuf::from("/bin/true"),
            args: Vec::new(),
            cwd: None,
        };
        let err = match backend.spawn(&Policy::default(), &target) {
            Err(err) => err,
            Ok(_) => panic!("the combination is refused"),
        };
        assert!(err.to_string().contains("namespace isolation"), "{err}");
    }
    use crate::policy::{Access, DeviceRule, Egress, FsRule, PortForward, ResourceLimits};
    use std::collections::BTreeSet;

    /// The skip reason is the one place a user learns what an older kernel
    /// costs a connect-list policy, so it must say both the requirement and
    /// the consequence.
    #[test]
    fn the_connect_skip_reason_names_the_kernel_and_the_cost() {
        assert!(
            CONNECT_SKIP_REASON.contains("ABI 9"),
            "the reason must name the ABI: {CONNECT_SKIP_REASON}"
        );
        assert!(
            CONNECT_SKIP_REASON.contains("can be connected to"),
            "the reason must say what the policy loses: {CONNECT_SKIP_REASON}"
        );
    }

    /// A run that never got a cgroup reports both peaks as unmeasured with
    /// the reason, which is what an audit on such a host writes to its trace.
    #[test]
    fn a_run_without_a_cgroup_reports_its_peaks_unmeasured() {
        let guard = CgroupGuard::create(&ResourceLimits::default(), false);
        assert!(guard.dir.is_none());
        let usage = guard.peaks();
        assert_eq!(usage.memory_peak_bytes, None);
        assert_eq!(usage.tasks_peak, None);
        assert_eq!(
            usage.unmeasured,
            vec![
                "memory: no cgroup for this run",
                "tasks: no cgroup for this run",
            ]
        );
    }

    /// The skipped reason for limits must stay byte-identical on a host where
    /// no request was ever sent, and name the manager's refusal when one was.
    #[test]
    fn the_limits_skip_reason_carries_the_scope_refusal() {
        assert_eq!(
            limits_skip_reason(
                Some(
                    "no cgroup this user may create runs in; a delegated subtree is \
                      needed, or name one with BAILEY_CGROUP_ROOT"
                ),
                None,
            ),
            "no cgroup this user may create runs in; a delegated subtree is \
             needed, or name one with BAILEY_CGROUP_ROOT"
        );
        assert_eq!(
            limits_skip_reason(
                None,
                Some("org.freedesktop.systemd1.ScopeNotRunning: refused")
            ),
            "no writable delegated cgroup; systemd user scope: \
             org.freedesktop.systemd1.ScopeNotRunning: refused"
        );
    }

    /// The fallback is opt-in twice over: it needs both `address_space` set
    /// and `memory` set, and a run that got a cgroup never layers it on. If
    /// this ever applies without those, an opt-in has become a default.
    #[test]
    fn the_address_space_fallback_applies_only_where_it_was_asked_for() {
        let resources = ResourceLimits {
            memory_bytes: Some(2_000_000_000),
            address_space_bytes: Some(8_000_000_000),
            ..ResourceLimits::default()
        };
        assert_eq!(
            address_space_fallback(&resources, false),
            Some(8_000_000_000),
            "a cgroup-less run with both keys set applies the fallback"
        );
        assert_eq!(
            address_space_fallback(&resources, true),
            None,
            "a cgroup carries the memory limit, so the fallback must stay off"
        );
        let memory_only = ResourceLimits {
            memory_bytes: Some(2_000_000_000),
            ..ResourceLimits::default()
        };
        assert_eq!(
            address_space_fallback(&memory_only, false),
            None,
            "memory alone must not imply the fallback"
        );
        let fallback_only = ResourceLimits {
            address_space_bytes: Some(8_000_000_000),
            ..ResourceLimits::default()
        };
        assert_eq!(
            address_space_fallback(&fallback_only, false),
            None,
            "resolution refuses a fallback without memory, and the decision \
             must agree with it"
        );
    }

    /// Builds a plan for a test and removes the staging directory it created,
    /// since only a run holds the guard that removes it.
    fn plan_for(policy: &Policy, implicit: &[PathBuf]) -> IsolationPlan {
        let world = World::derive(Path::new("/bin/true"), policy, true);
        let plan = build_isolation_plan(
            policy,
            NetworkMode::Isolated,
            &world,
            implicit,
            None,
            None,
            &[],
        )
        .unwrap();
        let _ = std::fs::remove_dir(&plan.staging);
        plan
    }

    /// A grant descriptor must be path-only: reading through it fails.
    ///
    /// This is what proves the `O_PATH` survived. A descriptor that lost it
    /// still opens the path, so only the read tells the two apart.
    fn assert_path_only(fd: &OwnedFd) {
        use std::os::fd::AsFd;
        let file = std::fs::File::from(fd.as_fd().try_clone_to_owned().unwrap());
        let err = std::io::Read::read(&mut &file, &mut [0u8; 1]).unwrap_err();
        assert_eq!(
            err.raw_os_error(),
            Some(libc::EBADF),
            "a grant descriptor must not carry read access"
        );
    }

    #[test]
    fn grant_descriptors_are_path_only() {
        let fd = open_grant(Path::new("/dev/null")).expect("a grant opens");
        assert_path_only(&fd);
    }

    #[test]
    fn a_tty_grant_installs_without_opening_the_device() {
        // The daemon case from issue #32: a plain open of `/dev/tty` fails
        // with `ENXIO` where there is no controlling terminal, and naming it
        // must not. Skipped where the node itself is absent, which is about
        // the host rather than the grant.
        if !Path::new("/dev/tty").exists() {
            return;
        }
        let fd = open_grant(Path::new("/dev/tty")).expect("a tty grant installs");
        assert_path_only(&fd);
    }

    #[test]
    fn read_grants_read_without_execute() {
        let read = fs_access_bits(Access::READ).unwrap();
        assert!(read.contains(AccessFs::ReadFile));
        assert!(read.contains(AccessFs::ReadDir));
        assert!(!read.contains(AccessFs::Execute));

        let exec = fs_access_bits(Access::EXECUTE).unwrap();
        assert!(exec.contains(AccessFs::Execute));
        assert!(!exec.contains(AccessFs::ReadFile));

        assert!(fs_access_bits(Access::empty()).is_none());
    }

    /// Walking every combination of access bits, the socket connect right
    /// appears exactly where `Access::CONNECT` is set. Read or write on a
    /// hierarchy must never read as the right to connect to the sockets in
    /// it, and connect must never arrive unasked.
    #[test]
    fn the_connect_right_appears_only_where_connect_is_set() {
        let bits = [
            Access::READ,
            Access::WRITE,
            Access::EXECUTE,
            Access::CONNECT,
        ];
        for mask in 0..(1 << bits.len()) {
            let access = bits
                .iter()
                .enumerate()
                .filter(|(position, _)| mask & (1 << position) != 0)
                .map(|(_, bit)| *bit)
                .fold(Access::empty(), |acc, bit| acc | bit);
            let mapped = fs_access_bits(access);
            match (access.contains(Access::CONNECT), mapped) {
                (true, Some(mapped)) => {
                    assert!(
                        mapped.contains(AccessFs::ResolveUnix),
                        "`{access:?}` must carry the socket connect right"
                    );
                    let without = mapped & !AccessFs::ResolveUnix;
                    // Everything else the entry grants must survive the
                    // mapping: connect adds a bit, it does not replace any.
                    // A connect-only entry maps to the connect right alone.
                    let expected = fs_access_bits(access - Access::CONNECT).unwrap_or_default();
                    assert_eq!(
                        without, expected,
                        "`{access:?}` must map to its other rights plus connect, nothing else"
                    );
                }
                (true, None) => {
                    panic!("a connect-only grant must map to the connect right");
                }
                (false, Some(mapped)) => {
                    assert!(
                        !mapped.contains(AccessFs::ResolveUnix),
                        "`{access:?}` must not carry the socket connect right"
                    );
                }
                (false, None) => {}
            }
        }

        // The areas the sandbox provides on its own behalf are never
        // connectable: nothing the target talks to through them is a socket
        // bailey did not put there itself, and the relays carry their own
        // connect grant.
        let world = World::derive(Path::new("/bin/true"), &Policy::default(), false);
        let mut plan = LandlockPlan {
            filesystem: Vec::new(),
            handle_connect: false,
            socket_connect: false,
            handle_bind: false,
            connect_ports: Vec::new(),
            bind_ports: Vec::new(),
        };
        plan.add_world_grants(&world);
        assert!(
            plan.filesystem
                .iter()
                .all(|(_, access)| !access.contains(AccessFs::ResolveUnix)),
            "world grants must never carry the socket connect right"
        );
    }

    /// The areas the sandbox provides are granted for reading and writing,
    /// not for running what the target puts there. `AccessFs::from_read`
    /// carries `Execute`, and using it here made `/tmp` and `/dev/shm`
    /// executable in every run while the policy said otherwise.
    #[test]
    fn world_grants_read_and_write_without_execute() {
        let policy = Policy::default();
        let world = World::derive(Path::new("/bin/true"), &policy, true);
        assert!(world.private_tmp, "isolation gives the run a private /tmp");

        let mut plan = LandlockPlan::build(&policy, true, false);
        plan.add_world_grants(&world);
        let tmp = plan
            .filesystem
            .iter()
            .find(|(path, _)| path == &PathBuf::from("/tmp"))
            .map(|(_, bits)| *bits)
            .expect("the private /tmp is granted");
        assert!(tmp.contains(AccessFs::ReadFile));
        assert!(tmp.contains(AccessFs::WriteFile));
        assert!(
            !tmp.contains(AccessFs::Execute),
            "a run must not execute what it wrote into /tmp"
        );
    }

    /// `memfd_create` makes an anonymous executable inode no filesystem rule
    /// can name, so it is denied outright rather than left to the grants.
    #[test]
    fn memfd_create_is_denied() {
        assert!(denied_syscalls().contains(&("memfd_create", libc::SYS_memfd_create)));
    }

    /// The enforcement page holds the same refusal list the named tables do.
    /// The backticked names between the markers must equal the union of the
    /// tables exactly, so the next refusal updates the page in the same
    /// commit. Only the named tables are covered: a refusal written into the
    /// prologue without a table is invisible here and must be documented by
    /// hand, which the module documentation says.
    #[test]
    fn the_documented_refusals_match_the_named_tables() {
        const PAGE: &str = include_str!(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../docs/guide/enforcement.md"
        ));
        const MARKER_START: &str = "<!-- seccomp-denied:start -->";
        const MARKER_END: &str = "<!-- seccomp-denied:end -->";

        assert_eq!(
            PAGE.matches(MARKER_START).count(),
            1,
            "docs/guide/enforcement.md must contain exactly one {MARKER_START}"
        );
        assert_eq!(
            PAGE.matches(MARKER_END).count(),
            1,
            "docs/guide/enforcement.md must contain exactly one {MARKER_END}"
        );
        let (before, rest) = PAGE
            .split_once(MARKER_START)
            .expect("the start marker is present, checked above");
        let (marked, _) = rest
            .split_once(MARKER_END)
            .expect("the end marker is present, checked above");
        assert!(
            !before.contains(MARKER_END)
                && !rest[rest.rfind(MARKER_END).unwrap() + MARKER_END.len()..]
                    .contains(MARKER_START),
            "the markers must wrap one block, not overlap"
        );

        // Backticked spans are the odd segments of a backtick split.
        let documented: BTreeSet<&str> = marked
            .split('`')
            .enumerate()
            .filter(|(i, _)| i % 2 == 1)
            .map(|(_, name)| name)
            .collect();
        assert!(!documented.is_empty(), "the marked block names nothing");

        let refused: BTreeSet<&str> = denied_syscalls()
            .iter()
            .map(|(name, _)| *name)
            .chain(MOUNT_SYSCALLS.iter().map(|(name, _)| *name))
            .chain(SUBVOL_IOCTL_TYPES.iter().map(|(name, _)| *name))
            .chain(TERMINAL_INJECTION_IOCTLS.iter().map(|(name, _)| *name))
            .chain(NAMESPACE_CLONE_FLAGS.iter().map(|(name, _)| *name))
            .collect();

        let missing: Vec<_> = refused.difference(&documented).collect();
        let extra: Vec<_> = documented.difference(&refused).collect();
        assert!(
            missing.is_empty() && extra.is_empty(),
            "docs/guide/enforcement.md and the filter disagree. \
             denied by the filter but missing from the page: {missing:?}; \
             named on the page but not denied: {extra:?}"
        );
    }

    /// The namespace flags are matched on `clone`'s first argument, and the
    /// filter only proves it builds: a rule seccompiler rejected would surface
    /// here rather than as every run failing to start.
    #[test]
    fn the_seccomp_filter_builds_with_the_clone_rules() {
        assert!(build_seccomp_filter(false, &[]).is_ok());
        assert!(build_seccomp_filter(true, &[]).is_ok());
    }

    /// Mirrors `seccomp_data` so a probe can be written field by field and
    /// read back as the bytes a BPF program loads from.
    #[repr(C)]
    struct SeccompDataProbe {
        nr: i32,
        arch: u32,
        instruction_pointer: u64,
        args: [u64; 6],
    }

    const BPF_LD_W_ABS: u16 = 0x20;
    const BPF_JMP_JEQ_K: u16 = 0x15;
    const BPF_JMP_JGE_K: u16 = 0x35;
    const BPF_RET_K: u16 = 0x06;
    const SECCOMP_RET_ERRNO: u32 = 0x0005_0000;

    /// Runs the guards over a probe's bytes and returns the `SECCOMP_RET_*`
    /// action. `None` means the guards fell through to the generated filter,
    /// which is where allowed calls go.
    fn simulate_guards(guards: &[seccompiler::sock_filter], data: &[u8]) -> Option<u32> {
        let mut pc = 0usize;
        let mut acc: u32 = 0;
        loop {
            let insn = guards.get(pc)?;
            match insn.code {
                BPF_LD_W_ABS => {
                    let at = insn.k as usize;
                    acc = u32::from_le_bytes(data[at..at + 4].try_into().unwrap());
                    pc += 1;
                }
                BPF_JMP_JEQ_K => {
                    pc = if acc == insn.k {
                        pc + 1 + insn.jt as usize
                    } else {
                        pc + 1 + insn.jf as usize
                    };
                }
                BPF_JMP_JGE_K => {
                    pc = if acc >= insn.k {
                        pc + 1 + insn.jt as usize
                    } else {
                        pc + 1 + insn.jf as usize
                    };
                }
                BPF_RET_K => return Some(insn.k),
                other => panic!("guard instruction at {pc} has unknown opcode {other:#x}"),
            }
        }
    }

    fn probe_bytes(data: &SeccompDataProbe) -> &[u8] {
        unsafe {
            std::slice::from_raw_parts(
                std::ptr::from_ref(data).cast::<u8>(),
                std::mem::size_of::<SeccompDataProbe>(),
            )
        }
    }

    /// The socket guards match the arguments by their low words at the offsets
    /// the `seccomp_data` layout defines, and refuse exactly MPTCP and SMC.
    /// The probe is built field by field, so a wrong offset in the guards
    /// reads the wrong word and fails here.
    /// An architecture other than the one the filter was built for.
    #[cfg(target_arch = "x86_64")]
    const FOREIGN_AUDIT_ARCH: u32 = 0xc000_00b7;
    #[cfg(target_arch = "aarch64")]
    const FOREIGN_AUDIT_ARCH: u32 = 0xc000_003e;

    #[test]
    fn the_socket_guards_read_the_low_words_of_the_family_and_protocol() {
        assert_eq!(std::mem::offset_of!(SeccompDataProbe, args), 16);
        assert_eq!(
            std::mem::offset_of!(SeccompDataProbe, args) + 2 * std::mem::size_of::<u64>(),
            32
        );

        let guards = seccomp_guards();
        let probe = |nr: i32, arch: u32, family: i32, protocol: i32| {
            let data = SeccompDataProbe {
                nr,
                arch,
                instruction_pointer: 0,
                args: [
                    family as u64,
                    libc::SOCK_STREAM as u64,
                    protocol as u64,
                    0,
                    0,
                    0,
                ],
            };
            simulate_guards(&guards, probe_bytes(&data))
        };

        let socket = libc::SYS_socket as i32;
        assert_eq!(
            probe(socket, NATIVE_AUDIT_ARCH, libc::AF_INET, 262),
            Some(SECCOMP_RET_ERRNO | libc::ENOPROTOOPT as u32),
            "an MPTCP socket must be refused with ENOPROTOOPT"
        );
        assert_eq!(
            probe(socket, NATIVE_AUDIT_ARCH, libc::AF_INET, 256),
            Some(SECCOMP_RET_ERRNO | libc::EPROTONOSUPPORT as u32),
            "an INET socket naming the SMC protocol must be refused with \
             EPROTONOSUPPORT, not left to become an SMC socket on kernels \
             that have it"
        );
        assert_eq!(
            probe(socket, NATIVE_AUDIT_ARCH, libc::AF_INET6, 256),
            Some(SECCOMP_RET_ERRNO | libc::EPROTONOSUPPORT as u32),
            "the SMC protocol refusal must not depend on the address family"
        );
        assert_eq!(
            probe(socket, NATIVE_AUDIT_ARCH, 43, 0),
            Some(SECCOMP_RET_ERRNO | libc::EAFNOSUPPORT as u32),
            "an AF_SMC socket must be refused with EAFNOSUPPORT"
        );
        // Both refusals must work regardless of what the other argument holds,
        // which is what pins the two offsets apart.
        assert_eq!(
            probe(socket, NATIVE_AUDIT_ARCH, 43, 262),
            Some(SECCOMP_RET_ERRNO | libc::EAFNOSUPPORT as u32),
            "the family check must fire before the protocol check"
        );
        assert_eq!(
            probe(socket, NATIVE_AUDIT_ARCH, libc::AF_INET, 0),
            None,
            "protocol 0 is ordinary TCP and must reach the filter"
        );
        assert_eq!(
            probe(socket, NATIVE_AUDIT_ARCH, libc::AF_INET, libc::IPPROTO_TCP),
            None,
            "protocol IPPROTO_TCP must reach the filter"
        );
        assert_eq!(
            probe(socket, NATIVE_AUDIT_ARCH, libc::AF_INET6, 132),
            None,
            "SCTP stays outside these guards"
        );
        assert_eq!(
            probe(socket, NATIVE_AUDIT_ARCH, libc::AF_INET6, 262),
            Some(SECCOMP_RET_ERRNO | libc::ENOPROTOOPT as u32),
            "the MPTCP refusal must not depend on the address family"
        );
        assert_eq!(
            probe(libc::SYS_clone as i32, NATIVE_AUDIT_ARCH, libc::AF_INET, 0),
            None,
            "a non-socket call must leave the guard block untouched"
        );
        assert_eq!(
            probe(socket, FOREIGN_AUDIT_ARCH, libc::AF_INET, 0),
            Some(SECCOMP_RET_ERRNO | libc::EPERM as u32),
            "a foreign architecture must still be refused with EPERM"
        );
    }

    /// Installs the built filter in a forked child and probes `clone3` and
    /// thread creation through it, so the refusal is the errno libcs fall
    /// back on and the fallback itself really runs.
    #[test]
    fn clone3_is_refused_while_threads_still_start() {
        let program = build_seccomp_filter(false, &[]).expect("the filter builds");

        let pid = unsafe { libc::fork() };
        assert!(pid >= 0, "fork failed: {}", std::io::Error::last_os_error());
        if pid == 0 {
            unsafe {
                if libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0 {
                    libc::_exit(PROBE_PRCTL_FAILED);
                }
                let fprog = libc::sock_fprog {
                    len: program.len() as u16,
                    filter: program.as_ptr().cast::<libc::sock_filter>().cast_mut(),
                };
                if libc::syscall(libc::SYS_seccomp, libc::SECCOMP_SET_MODE_FILTER, 0, &fprog) != 0 {
                    libc::_exit(PROBE_SECCOMP_FAILED);
                }
                // A clone3 asking for a fresh user namespace. The struct is
                // `clone_args`: flags first, exit signal fifth, 64 bytes.
                const CLONE_NEWUSER: u64 = 0x1000_0000;
                const CLONE_NEWNET: u64 = 0x4000_0000;
                let request: [u64; 8] = [
                    CLONE_NEWUSER | CLONE_NEWNET,
                    0,
                    0,
                    0,
                    libc::SIGCHLD as u64,
                    0,
                    0,
                    0,
                ];
                let created = libc::syscall(libc::SYS_clone3, request.as_ptr(), 64usize);
                if created == 0 {
                    // The filter let clone3 through and this is the new
                    // process it made, inside a user namespace of its own.
                    libc::_exit(1);
                }
                if created > 0 {
                    let mut status: libc::c_int = 0;
                    libc::waitpid(created as libc::pid_t, &mut status, 0);
                    libc::_exit(2);
                }
                if *libc::__errno_location() != libc::ENOSYS {
                    libc::_exit(3);
                }
                // Thread creation tries clone3 first on glibc and must reach
                // its clone fallback, which the filter leaves alone.
                extern "C" fn thread_body(_arg: *mut libc::c_void) -> *mut libc::c_void {
                    std::ptr::null_mut()
                }
                // `pthread_t` is a pointer on musl and an integer on glibc, so
                // it is zeroed rather than assigned a number.
                let mut tid: libc::pthread_t = std::mem::zeroed();
                if libc::pthread_create(
                    &mut tid,
                    std::ptr::null(),
                    thread_body,
                    std::ptr::null_mut(),
                ) != 0
                {
                    libc::_exit(4);
                }
                if libc::pthread_join(tid, std::ptr::null_mut()) != 0 {
                    libc::_exit(5);
                }
                libc::_exit(0);
            }
        }

        let mut status = 0;
        let waited = unsafe { libc::waitpid(pid, &mut status, 0) };
        assert_eq!(
            waited,
            pid,
            "waitpid failed: {}",
            std::io::Error::last_os_error()
        );
        assert!(libc::WIFEXITED(status), "the probe child did not exit");
        match libc::WEXITSTATUS(status) {
            0 => {}
            code if code == PROBE_SECCOMP_FAILED => {
                skip("this host will not install an unprivileged seccomp filter")
            }
            code if code == PROBE_PRCTL_FAILED => skip("this host will not set no_new_privs"),
            1 => panic!("clone3 was not refused: a process was created in a new user namespace"),
            2 => panic!("clone3 was not refused: a child was created"),
            3 => panic!("clone3 must be refused with ENOSYS, which libcs fall back on"),
            4 => panic!("pthread_create failed under the filter"),
            5 => panic!("pthread_join failed under the filter"),
            other => panic!("the probe child exited with unexpected code {other}"),
        }
    }

    /// Exit codes the probe child reports back. 1 to 5 name the assertion that
    /// failed, 70 and 72 name the setup steps, so a host without unprivileged
    /// seccomp reads as a skip rather than as a broken filter.
    const PROBE_PRCTL_FAILED: i32 = 70;
    const PROBE_SECCOMP_FAILED: i32 = 72;

    /// Installs the built filter in a forked child and probes `socket()`
    /// through it, so each guard's errno is the one the kernel actually hands
    /// to userspace.
    #[test]
    fn the_filter_refuses_mptcp_and_smc_sockets_in_a_child() {
        let program = build_seccomp_filter(false, &[]).expect("the filter builds");

        let pid = unsafe { libc::fork() };
        assert!(pid >= 0, "fork failed: {}", std::io::Error::last_os_error());
        if pid == 0 {
            unsafe {
                if libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0 {
                    libc::_exit(PROBE_PRCTL_FAILED);
                }
                let fprog = libc::sock_fprog {
                    len: program.len() as u16,
                    filter: program.as_ptr().cast::<libc::sock_filter>().cast_mut(),
                };
                if libc::syscall(libc::SYS_seccomp, libc::SECCOMP_SET_MODE_FILTER, 0, &fprog) != 0 {
                    libc::_exit(PROBE_SECCOMP_FAILED);
                }
                let errno_of = |family: i32, kind: i32, protocol: i32| {
                    let fd = libc::socket(family, kind, protocol);
                    if fd >= 0 {
                        libc::close(fd);
                        0
                    } else {
                        *libc::__errno_location()
                    }
                };
                if errno_of(43, libc::SOCK_STREAM, 0) != libc::EAFNOSUPPORT {
                    libc::_exit(1);
                }
                if errno_of(libc::AF_INET, libc::SOCK_STREAM, 262) != libc::ENOPROTOOPT {
                    libc::_exit(2);
                }
                if errno_of(libc::AF_INET, libc::SOCK_STREAM, 256) != libc::EPROTONOSUPPORT {
                    libc::_exit(6);
                }
                if errno_of(libc::AF_INET, libc::SOCK_STREAM, 0) != 0 {
                    libc::_exit(3);
                }
                if errno_of(libc::AF_INET, libc::SOCK_STREAM, libc::IPPROTO_TCP) != 0 {
                    libc::_exit(4);
                }
                if errno_of(libc::AF_INET, libc::SOCK_DGRAM, 0) != 0 {
                    libc::_exit(5);
                }
                libc::_exit(0);
            }
        }

        let mut status = 0;
        let waited = unsafe { libc::waitpid(pid, &mut status, 0) };
        assert_eq!(
            waited,
            pid,
            "waitpid failed: {}",
            std::io::Error::last_os_error()
        );
        assert!(libc::WIFEXITED(status), "the probe child did not exit");
        match libc::WEXITSTATUS(status) {
            0 => {}
            code if code == PROBE_SECCOMP_FAILED => {
                skip("this host will not install an unprivileged seccomp filter")
            }
            code if code == PROBE_PRCTL_FAILED => skip("this host will not set no_new_privs"),
            1 => panic!("the AF_SMC refusal returned the wrong errno"),
            2 => panic!("the MPTCP refusal returned the wrong errno"),
            6 => panic!("the SMC protocol refusal returned the wrong errno"),
            3 => panic!("socket(AF_INET, SOCK_STREAM, 0) was refused by the filter"),
            4 => panic!("socket(AF_INET, SOCK_STREAM, IPPROTO_TCP) was refused by the filter"),
            5 => panic!("socket(AF_INET, SOCK_DGRAM, 0) was refused by the filter"),
            other => panic!("the probe child exited with unexpected code {other}"),
        }
    }

    /// Installs the broker's filter in a forked child and probes the IPC
    /// boundary: `socket` and `socketpair` for `AF_UNIX` are
    /// refused with `EPERM`, the internet families pass.
    #[test]
    fn the_broker_filter_refuses_unix_sockets_in_a_child() {
        let program = broker_seccomp_program().expect("the filter builds");

        let pid = unsafe { libc::fork() };
        assert!(pid >= 0, "fork failed: {}", std::io::Error::last_os_error());
        if pid == 0 {
            unsafe {
                if libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0 {
                    libc::_exit(PROBE_PRCTL_FAILED);
                }
                let fprog = libc::sock_fprog {
                    len: program.len() as u16,
                    filter: program.as_ptr().cast::<libc::sock_filter>().cast_mut(),
                };
                if libc::syscall(libc::SYS_seccomp, libc::SECCOMP_SET_MODE_FILTER, 0, &fprog) != 0 {
                    libc::_exit(PROBE_SECCOMP_FAILED);
                }
                let errno_of = |family: i32| {
                    let fd = libc::socket(family, libc::SOCK_STREAM, 0);
                    if fd >= 0 {
                        libc::close(fd);
                        0
                    } else {
                        *libc::__errno_location()
                    }
                };
                let mut pair = [0 as libc::c_int; 2];
                let paired =
                    libc::socketpair(libc::AF_UNIX, libc::SOCK_STREAM, 0, pair.as_mut_ptr());
                let pair_errno = if paired == 0 {
                    0
                } else {
                    *libc::__errno_location()
                };
                if errno_of(libc::AF_UNIX) != libc::EPERM {
                    libc::_exit(1);
                }
                if pair_errno != libc::EPERM {
                    libc::_exit(2);
                }
                if errno_of(libc::AF_INET) != 0 {
                    libc::_exit(3);
                }
                if errno_of(libc::AF_INET6) != 0 {
                    libc::_exit(4);
                }
                libc::_exit(0);
            }
        }

        let mut status = 0;
        let waited = unsafe { libc::waitpid(pid, &mut status, 0) };
        assert_eq!(
            waited,
            pid,
            "waitpid failed: {}",
            std::io::Error::last_os_error()
        );
        assert!(libc::WIFEXITED(status), "the probe child did not exit");
        match libc::WEXITSTATUS(status) {
            0 => {}
            code if code == PROBE_SECCOMP_FAILED => {
                skip("this host will not install an unprivileged seccomp filter")
            }
            code if code == PROBE_PRCTL_FAILED => skip("this host will not set no_new_privs"),
            1 => panic!("socket(AF_UNIX) was not refused with EPERM"),
            2 => panic!("socketpair(AF_UNIX) was not refused with EPERM"),
            3 => panic!("socket(AF_INET) was refused by the broker filter"),
            4 => panic!("socket(AF_INET6) was refused by the broker filter"),
            other => panic!("the probe child exited with unexpected code {other}"),
        }
    }

    /// The layout table in the change design, asserted for all four rows: a
    /// run that builds namespaces from the host creates a fresh guard, and a
    /// proxied run runs beneath the guard the proxy namespace already is.
    #[test]
    fn the_layout_table_decides_who_creates_the_guard() {
        assert!(creates_guard(false), "an isolated run creates a guard");
        assert!(
            creates_guard(false),
            "a network-only run without a proxy creates a guard too"
        );
        assert!(
            !creates_guard(true),
            "a proxied isolated run runs beneath the proxy namespace's guard"
        );
        assert!(
            !creates_guard(true),
            "a proxied run without isolation runs in the guard directly"
        );
    }

    /// A run in a network namespace of its own has its services there too, and
    /// a rule over ports could not tell those from the ones it is kept from.
    #[test]
    fn a_network_of_its_own_leaves_loopback_free() {
        for egress in [
            Egress::DenyAll,
            Egress::AllowAll,
            Egress::Allow(vec![crate::policy::EgressRule {
                host: crate::policy::Destination::Any,
                protocol: crate::policy::Protocol::Tcp,
                port: Some(443),
            }]),
        ] {
            let mut policy = Policy::default();
            policy.network.egress = egress;
            assert!(!LandlockPlan::build(&policy, true, true).limits_network());

            policy.network.bind_ports.push(8080);
            let plan = LandlockPlan::build(&policy, true, true);
            assert!(plan.handle_bind && !plan.handle_connect);
        }
    }

    #[test]
    fn read_only_grants_with_no_writable_overlap_are_remounted() {
        let mut policy = Policy::default();
        policy.filesystem.push(FsRule {
            path: PathBuf::from("/data"),
            access: Access::READ,
            at: None,
        });
        assert_eq!(
            metadata_read_only(&policy)
                .iter()
                .map(|entry| entry.visible.clone())
                .collect::<Vec<_>>(),
            vec![PathBuf::from("/data")]
        );

        policy.filesystem.push(FsRule {
            path: PathBuf::from("/data/logs"),
            access: Access::WRITE,
            at: None,
        });
        assert!(metadata_read_only(&policy).is_empty());
    }

    #[test]
    fn a_relocated_read_only_grant_is_remounted_where_it_lands() {
        let mut policy = Policy::default();
        policy.filesystem.push(FsRule {
            path: PathBuf::from("/host/project"),
            access: Access::READ,
            at: Some(PathBuf::from("/workspace")),
        });
        assert_eq!(
            metadata_read_only(&policy)
                .iter()
                .map(|entry| entry.visible.clone())
                .collect::<Vec<_>>(),
            vec![PathBuf::from("/workspace")]
        );
    }

    /// A relocated grant beneath an implicit-write root is the case where the two
    /// producers disagreed: one answered with the host spelling, the other with
    /// the spelling the target sees, and the remount consumer resolves under the
    /// new root, so only the second one can ever match. The whole vector has to
    /// be in that spelling, or the entry is skipped in silence and the path stays
    /// writable against the host file.
    #[test]
    fn a_relocated_read_grant_beneath_an_implicit_root_is_remounted() {
        let mut policy = Policy::default();
        policy.filesystem.push(FsRule {
            path: PathBuf::from("/var/tmp/proj/src"),
            access: Access::READ | Access::WRITE,
            at: Some(PathBuf::from("/workspace")),
        });
        policy.filesystem.push(FsRule {
            path: PathBuf::from("/var/tmp/proj/src/versions"),
            access: Access::READ,
            at: Some(PathBuf::from("/workspace/versions")),
        });
        let implicit = [PathBuf::from("/var/tmp/proj/src")];

        let plan = plan_for(&policy, &implicit);
        assert!(
            plan.read_only
                .iter()
                .any(|entry| entry.visible == Path::new("/workspace/versions")),
            "the read-only entry must be spelled where the target sees it: {:?}",
            plan.read_only
        );
        assert!(
            !plan
                .read_only
                .iter()
                .any(|entry| entry.visible.starts_with("/var/tmp")),
            "no entry may keep the host spelling, which the remount cannot \
             resolve: {:?}",
            plan.read_only
        );
    }

    #[test]
    fn the_isolation_plan_remounts_a_read_only_grant() {
        let mut policy = Policy::default();
        policy.filesystem.push(FsRule {
            path: PathBuf::from("/data"),
            access: Access::READ,
            at: None,
        });
        let plan = plan_for(&policy, &[]);
        assert!(
            plan.read_only
                .iter()
                .any(|entry| entry.visible == Path::new("/data"))
        );
    }

    /// A forward needs the sandbox's own loopback, which only exists while
    /// egress is denied: an allowance keeps the target in the host's
    /// namespace, and the refusal must say that rather than send the user
    /// hunting for an isolation flag that is already on.
    #[test]
    fn forwards_under_an_egress_allowance_name_the_allowance() {
        let mut policy = Policy::default();
        policy.network.egress = Egress::AllowAll;
        policy.forwards.push(PortForward {
            port: 11434,
            host_port: 11434,
        });
        let backend = EnforceBackend::default();
        let target = Target {
            program: "/bin/true".into(),
            args: Vec::new(),
            cwd: None,
        };
        let message = backend
            .run(&policy, &target)
            .expect_err("an egress allowance must refuse forwards")
            .to_string();
        assert!(message.contains("allows egress"), "{message}");
        assert!(!message.contains("isolation on"), "{message}");
    }

    /// A grant whose state cannot be read would start the target narrower
    /// than the policy says, which is the silence this run refuses. A dead
    /// FUSE or network mount answers exactly this way, with an error that is
    /// not `NotFound`.
    #[test]
    fn an_unreadable_grant_refuses_the_plan() {
        use std::os::unix::fs::PermissionsExt;
        if unsafe { libc::geteuid() } == 0 {
            // Root reads through every mode bit, so there is no way to stage
            // the failure this test is about.
            return;
        }
        let dir = tempfile::tempdir().unwrap();
        let jail = dir.path().join("jail");
        let secret = jail.join("secret");
        std::fs::create_dir_all(&secret).unwrap();
        std::fs::set_permissions(&jail, std::fs::Permissions::from_mode(0o000)).unwrap();
        struct Restore(PathBuf);
        impl Drop for Restore {
            fn drop(&mut self) {
                let _ = std::fs::set_permissions(&self.0, std::fs::Permissions::from_mode(0o755));
            }
        }
        let _restore = Restore(jail.clone());

        let mut policy = Policy::default();
        policy.filesystem.push(FsRule {
            path: secret.clone(),
            access: Access::READ,
            at: None,
        });
        let world = World::derive(Path::new("/bin/true"), &policy, true);
        let err = match build_isolation_plan(
            &policy,
            NetworkMode::Isolated,
            &world,
            &[],
            None,
            None,
            &[],
        ) {
            Err(err) => err,
            Ok(_) => {
                if unsafe { libc::geteuid() } == 0 {
                    return;
                }
                panic!("an unreadable grant must refuse the run");
            }
        };
        let message = err.to_string();
        assert!(message.contains("could not be read"), "{message}");
        assert!(message.contains(&secret.display().to_string()), "{message}");
    }

    /// A grant naming a path that does not exist is a normal skip: policies
    /// name optional paths, and that behavior predates the refusal.
    #[test]
    fn a_missing_grant_is_still_skipped() {
        let mut policy = Policy::default();
        policy.filesystem.push(FsRule {
            path: PathBuf::from("/nonexistent/grant/target"),
            access: Access::READ,
            at: None,
        });
        let plan = plan_for(&policy, &[]);
        assert!(plan.binds.is_empty(), "a missing path is not bound");
    }

    fn read_rule(path: PathBuf, at: Option<PathBuf>) -> FsRule {
        FsRule {
            path,
            access: Access::READ,
            at,
        }
    }

    fn bind_pairs(plan: &IsolationPlan) -> Vec<(&Path, &Path)> {
        plan.binds
            .iter()
            .map(|bind| (bind.source.as_path(), bind.at.as_path()))
            .collect()
    }

    fn bind_index(plan: &IsolationPlan, source: &Path, at: &Path) -> usize {
        bind_pairs(plan)
            .iter()
            .position(|pair| *pair == (source, at))
            .unwrap_or_else(|| {
                panic!(
                    "no bind of {} at {}: {:?}",
                    source.display(),
                    at.display(),
                    bind_pairs(plan)
                )
            })
    }

    /// The generated `resolv.conf` is staged under the runtime directory. A
    /// policy granting `/run` must not swallow it: the file has to land over
    /// `/etc/resolv.conf`, after `/etc` itself, or every lookup asks the
    /// host's resolver from inside the private namespace and fails.
    #[test]
    fn a_relocated_file_beneath_a_bound_directory_lands_where_it_is_placed() {
        let dir = tempfile::tempdir().unwrap();
        let run = dir.path().join("run");
        let etc = dir.path().join("etc");
        std::fs::create_dir_all(&run).unwrap();
        std::fs::create_dir_all(&etc).unwrap();
        let staged = run.join("resolv.conf");
        std::fs::write(&staged, "nameserver 10.0.2.3\n").unwrap();
        std::fs::write(etc.join("resolv.conf"), "nameserver 127.0.0.1\n").unwrap();
        let landing = etc.join("resolv.conf");

        let mut policy = Policy::default();
        policy.filesystem.push(read_rule(run.clone(), None));
        policy.filesystem.push(read_rule(etc.clone(), None));
        policy
            .filesystem
            .push(read_rule(staged.clone(), Some(landing.clone())));

        let plan = plan_for(&policy, &[]);
        bind_index(&plan, &run, &run);
        assert!(
            bind_index(&plan, &etc, &etc) < bind_index(&plan, &staged, &landing),
            "the file must be mounted after the directory it lands in: {:?}",
            bind_pairs(&plan)
        );
    }

    /// Binds mount in plan order, so a relocated file whose host path sorts
    /// before its destination's directory must still follow that directory.
    #[test]
    fn a_relocated_file_mounts_after_the_directory_it_lands_in() {
        let dir = tempfile::tempdir().unwrap();
        let early = dir.path().join("a");
        let late = dir.path().join("z");
        std::fs::create_dir_all(&early).unwrap();
        std::fs::create_dir_all(&late).unwrap();
        let source = early.join("file");
        std::fs::write(&source, "").unwrap();
        let landing = late.join("file");

        let mut policy = Policy::default();
        policy.filesystem.push(read_rule(late.clone(), None));
        policy
            .filesystem
            .push(read_rule(source.clone(), Some(landing.clone())));

        let plan = plan_for(&policy, &[]);
        assert!(
            bind_index(&plan, &late, &late) < bind_index(&plan, &source, &landing),
            "{:?}",
            bind_pairs(&plan)
        );
    }

    /// A project relocated out of a granted home shows the same host files in
    /// two places. A denied file inside it must be covered in both, or the
    /// deny holds at one spelling and leaks at the other.
    #[test]
    fn a_deny_is_covered_everywhere_a_relocated_grant_shows_it() {
        let dir = tempfile::tempdir().unwrap();
        let home = dir.path().join("home");
        let project = home.join("proj");
        std::fs::create_dir_all(&project).unwrap();
        let secret = project.join(".env");
        std::fs::write(&secret, "TOKEN=x\n").unwrap();

        let mut policy = Policy::default();
        policy.filesystem.push(read_rule(home.clone(), None));
        policy.filesystem.push(read_rule(
            project.clone(),
            Some(PathBuf::from("/workspace")),
        ));
        policy.denied.push(secret.clone());

        let plan = plan_for(&policy, &[]);
        let covered: Vec<&Path> = plan.conceal.iter().map(|c| c.path.as_path()).collect();
        assert!(covered.contains(&secret.as_path()), "{covered:?}");
        assert!(
            covered.contains(&Path::new("/workspace/.env")),
            "{covered:?}"
        );
    }

    /// A grant that reaches the registry, by its own path, relocated, through
    /// an alias, or from inside it, shows an empty directory in its place.
    #[test]
    fn the_registry_is_covered_everywhere_a_grant_shows_it() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().canonicalize().unwrap();
        let runtime = root.join("runtime");
        let registry = runtime.join("bailey/runs");
        std::fs::create_dir_all(&registry).unwrap();
        let record = registry.join("one.json");
        std::fs::write(&record, "").unwrap();
        let alias = root.join("alias");
        std::os::unix::fs::symlink(&runtime, &alias).unwrap();
        let bailey = runtime.join("bailey");

        let mut policy = Policy::default();
        policy.filesystem.push(read_rule(runtime.clone(), None));
        policy.filesystem.push(read_rule(alias.clone(), None));
        policy
            .filesystem
            .push(read_rule(bailey, Some(PathBuf::from("/shown"))));
        policy
            .filesystem
            .push(read_rule(record, Some(PathBuf::from("/record"))));

        let world = World::derive(Path::new("/bin/true"), &policy, true);
        let missing = root.join("missing/bailey/runs");
        let plan = build_isolation_plan(
            &policy,
            NetworkMode::Isolated,
            &world,
            &[],
            None,
            None,
            &[registry.clone(), missing],
        )
        .unwrap();
        let _ = std::fs::remove_dir(&plan.staging);
        let mut covered: Vec<(&Path, bool)> = plan
            .conceal
            .iter()
            .map(|cover| (cover.path.as_path(), cover.is_dir))
            .collect();
        covered.sort();
        let through_alias = alias.join("bailey/runs");
        let mut expected = vec![
            (registry.as_path(), true),
            (through_alias.as_path(), true),
            (Path::new("/shown/runs"), true),
            (Path::new("/record"), false),
        ];
        expected.sort();
        assert_eq!(covered, expected);
    }

    /// The staging directory a plan names exists the moment the plan is built,
    /// is private, and is not named by the run's pid alone.
    ///
    /// `build_isolation_plan` is the entry runs and tests share, so these hold
    /// wherever the run stages: under the session runtime directory when one
    /// qualifies, in the temp directory otherwise.
    #[test]
    fn a_generated_file_lands_where_a_link_leads() {
        let dir = tempfile::tempdir().unwrap();
        let etc = dir.path().join("etc");
        let stub = dir.path().join("run/resolve/stub.conf");
        std::fs::create_dir_all(&etc).unwrap();
        std::fs::create_dir_all(stub.parent().unwrap()).unwrap();
        std::os::unix::fs::symlink("../run/resolve/stub.conf", etc.join("resolv.conf")).unwrap();
        assert_eq!(generated_destination(&etc.join("resolv.conf")), stub);

        // An absolute link, and a chain of two, land at the last destination.
        std::os::unix::fs::symlink(etc.join("resolv.conf"), etc.join("chained")).unwrap();
        assert_eq!(generated_destination(&etc.join("chained")), stub);

        // A destination the host lacks is still a path to create in the root.
        std::os::unix::fs::symlink("../missing/file", etc.join("dangling")).unwrap();
        assert_eq!(
            generated_destination(&etc.join("dangling")),
            dir.path().join("missing/file")
        );

        // A plain file, or nothing at all, stays where it is named.
        assert_eq!(generated_destination(&etc.join("hosts")), etc.join("hosts"));
    }

    #[test]
    fn the_staging_directory_is_fresh_and_private() {
        use std::os::unix::fs::PermissionsExt;

        let policy = Policy::default();
        let world = World::derive(Path::new("/bin/true"), &policy, true);

        let plan =
            build_isolation_plan(&policy, NetworkMode::Isolated, &world, &[], None, None, &[])
                .unwrap();
        let meta = std::fs::metadata(&plan.staging)
            .expect("the staging directory exists once the plan is built");
        assert_eq!(
            meta.permissions().mode() & 0o777,
            0o700,
            "the staging directory is private: {}",
            plan.staging.display()
        );
        let name = plan
            .staging
            .file_name()
            .unwrap()
            .to_string_lossy()
            .into_owned();
        assert!(
            name.starts_with(STAGING_PREFIX),
            "the staging directory is named for bailey: {name}"
        );
        // The name carries the pid so a later run can tell whose a leftover
        // was, and an unpredictable suffix so nobody else can name it first.
        let rest = name.strip_prefix(STAGING_PREFIX).unwrap();
        let (pid, suffix) = rest.split_once('.').expect("the name is <pid>.<suffix>");
        assert_eq!(pid, std::process::id().to_string(), "the pid is carried");
        assert!(!suffix.is_empty(), "the suffix is carried: {name}");
        assert_ne!(
            name,
            format!("{STAGING_PREFIX}{}", std::process::id()),
            "the name must not be the pid alone: {name}"
        );

        // A concurrent run stages beside this one, never at its name.
        let other =
            build_isolation_plan(&policy, NetworkMode::Isolated, &world, &[], None, None, &[])
                .unwrap();
        assert_ne!(plan.staging, other.staging, "the name is fresh per run");

        let _ = std::fs::remove_dir(&plan.staging);
        let _ = std::fs::remove_dir(&other.staging);
    }

    /// A staging path that is taken is refused, and the refusal names it.
    ///
    /// `fresh_dir` is called with an injected base, so the test controls where
    /// the directories land and does not depend on what the shared temp
    /// directory holds.
    #[test]
    fn a_taken_staging_path_is_refused_by_its_name() {
        use std::os::unix::fs::PermissionsExt;

        let base = tempfile::tempdir().unwrap();

        let first = fresh_dir(base.path()).expect("a fresh staging directory is created");
        let mode = std::fs::metadata(&first).unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o700, "the staging directory is private");

        let second = fresh_dir(base.path()).expect("the next staging directory is fresh");
        assert_ne!(first, second, "two staging directories never share a name");

        let err = claim_staging(&first).expect_err("a taken staging path is refused");
        assert!(
            err.to_string().contains(&first.display().to_string()),
            "the refusal names the path: {err}"
        );

        let _ = std::fs::remove_dir(&first);
        let _ = std::fs::remove_dir(&second);
    }

    /// The sweep heals a leftover and touches nothing it cannot prove is ours.
    ///
    /// A leftover is matched by the pid its name carries, and removed only when
    /// that pid is gone, the entry is a directory this user owns, and the
    /// directory is empty. A run still alive may be a concurrent one, so its
    /// staging stays. A bare pid is the shape an older bailey wrote, so a
    /// leftover of that shape heals too.
    #[test]
    fn the_sweep_heals_a_leftover_and_leaves_the_rest_alone() {
        let dir = tempfile::tempdir().unwrap();

        // A leftover of a run whose pid is gone: the shape `fresh_dir` makes.
        let healed = dir
            .path()
            .join(format!("{STAGING_PREFIX}987654321.deadbeefdeadbeef"));
        std::fs::create_dir_all(&healed).unwrap();
        // The shape a staging directory had before the suffix existed.
        let old = dir.path().join(format!("{STAGING_PREFIX}987654320"));
        std::fs::create_dir_all(&old).unwrap();
        // A live run's staging, which may well be a concurrent one.
        let live = dir
            .path()
            .join(format!("{STAGING_PREFIX}{}.cafe", std::process::id()));
        std::fs::create_dir_all(&live).unwrap();
        // A name that carries no pid is not ours to interpret.
        let unparsed = dir.path().join(format!("{STAGING_PREFIX}nonsense"));
        std::fs::create_dir_all(&unparsed).unwrap();
        std::fs::write(unparsed.join("decoy"), "not ours").unwrap();

        sweep_staging(dir.path());

        assert!(!healed.exists(), "a dead run's leftover is healed");
        assert!(!old.exists(), "a leftover of the old name shape is healed");
        assert!(live.is_dir(), "a live run's staging is left alone");
        assert!(
            unparsed.join("decoy").is_file(),
            "a name carrying no pid is left alone"
        );

        let _ = std::fs::remove_dir_all(&live);
        let _ = std::fs::remove_dir_all(&unparsed);
    }

    /// A directory with contents is not a staging leftover however its name is
    /// spelled.
    ///
    /// A staging directory is empty on the host by construction: the tmpfs is
    /// mounted over it inside the target's own mount namespace, so nothing a
    /// run does ever lands in it. Emptiness is what identifies one, so files
    /// under a staging-shaped name were put there by something else and are
    /// not ours to remove. `remove_dir` refusing a non-empty directory is the
    /// guarantee, the same one the sweep before the pid carried in its name
    /// relied on.
    #[test]
    fn a_leftover_with_contents_is_left_alone() {
        let dir = tempfile::tempdir().unwrap();

        // The shape the current run makes, filled in.
        let current = dir
            .path()
            .join(format!("{STAGING_PREFIX}987654321.feedface"));
        std::fs::create_dir_all(current.join("nested")).unwrap();
        std::fs::write(current.join("kept"), "not a staging directory").unwrap();
        std::fs::write(
            current.join("nested").join("kept"),
            "not a staging directory",
        )
        .unwrap();
        // The shape an older bailey made, also filled in.
        let old = dir.path().join(format!("{STAGING_PREFIX}987654320"));
        std::fs::create_dir_all(&old).unwrap();
        std::fs::write(old.join("kept"), "not a staging directory").unwrap();

        sweep_staging(dir.path());

        assert!(
            current.join("kept").is_file(),
            "a filled directory is not swept"
        );
        assert!(
            current.join("nested").join("kept").is_file(),
            "the sweep does not recurse"
        );
        assert!(
            old.join("kept").is_file(),
            "a filled old-shape directory is not swept"
        );
    }

    /// A generated-files staging a dead run left is healed, and a lookalike
    /// that holds anything else is not.
    ///
    /// A run that died between writing the generated files and tearing them
    /// down leaves a directory the emptiness rule above would refuse forever,
    /// because nothing would ever empty it. The sweep recognizes the exact
    /// shape the generated-files staging has (only `hosts` and `resolv.conf`
    /// files) and empties that one; a directory that carries any other name
    /// stays untouched.
    #[test]
    fn the_sweep_heals_a_generated_files_leftover_and_no_lookalike() {
        let dir = tempfile::tempdir().unwrap();

        // The exact shape a dead run's generated-files staging has.
        let healed = dir.path().join(format!("{STAGING_PREFIX}987654321.c0ffee"));
        std::fs::create_dir_all(&healed).unwrap();
        std::fs::write(healed.join("hosts"), "127.0.0.1 pinned\n").unwrap();
        std::fs::write(healed.join("resolv.conf"), "nameserver 10.0.2.3\n").unwrap();
        // The same shape plus one name the generated staging never writes.
        let lookalike = dir.path().join(format!("{STAGING_PREFIX}987654320.c0ffee"));
        std::fs::create_dir_all(&lookalike).unwrap();
        std::fs::write(lookalike.join("hosts"), "127.0.0.1 pinned\n").unwrap();
        std::fs::write(lookalike.join("kept"), "not ours").unwrap();

        sweep_staging(dir.path());

        assert!(!healed.exists(), "a generated-files leftover is healed");
        assert!(
            lookalike.join("kept").is_file(),
            "a lookalike holding another file is not swept"
        );

        let _ = std::fs::remove_dir_all(&healed);
        let _ = std::fs::remove_dir_all(&lookalike);
    }

    /// A session runtime directory that is not this user's own is refused, even
    /// at mode 0700.
    ///
    /// The mode alone is not the test: a private directory owned by somebody
    /// else is unreadable to us but not ours, and a run that staged in one
    /// would fail on the create rather than fall back to the temp directory.
    /// What is pinned here is the mode half and the own-directory half; a
    /// directory of another uid cannot be created in a test, so the ownership
    /// branch is read rather than executed.
    #[test]
    fn a_runtime_directory_must_be_private_and_ours() {
        use std::os::unix::fs::PermissionsExt;
        let _env = crate::test_support::env_lock();

        let dir = tempfile::tempdir().unwrap();
        std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
        unsafe { std::env::set_var("XDG_RUNTIME_DIR", dir.path()) };
        assert_eq!(
            runtime_dir_host(),
            Some(dir.path().to_path_buf()),
            "this process's own 0700 directory qualifies"
        );

        std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o755)).unwrap();
        assert_eq!(
            runtime_dir_host(),
            None,
            "a directory that is not 0700 does not qualify"
        );

        unsafe { std::env::remove_var("XDG_RUNTIME_DIR") };
    }

    /// The classifier reads what a path is really on, so a plain directory is
    /// never mistaken for FUSE.
    #[test]
    fn a_plain_directory_is_not_fuse() {
        let dir = tempfile::tempdir().unwrap();
        assert!(statfs_magic(dir.path()).is_some(), "statfs answers");
        assert!(!is_fuse(dir.path()), "a tmpfs directory is not FUSE");
    }

    #[test]
    fn plan_includes_devices_and_derives_net_handling() {
        let mut policy = Policy::default();
        policy.filesystem.push(FsRule {
            path: PathBuf::from("/usr"),
            access: Access::READ | Access::EXECUTE,
            at: None,
        });
        policy.devices.push(DeviceRule {
            path: PathBuf::from("/dev/dri"),
            access: Access::READ | Access::WRITE,
        });

        let plan = LandlockPlan::build(&policy, true, false);
        assert_eq!(plan.filesystem.len(), 2);
        // Default egress is DenyAll, so connect is handled with no allowed ports.
        assert!(plan.handle_connect);
        assert!(plan.connect_ports.is_empty());
    }

    /// DNS over TCP reaches the forwarder only when the setting allows it,
    /// and never under denied egress, where port 53 would be the one hole in
    /// an otherwise closed policy.
    #[test]
    fn landlock_connect_gains_port_53_only_when_dns_is_allowed() {
        use crate::policy::{DnsSetting, Egress, EgressRule};
        let policy = |dns, egress| {
            let mut policy = Policy::default();
            policy.network.dns = dns;
            policy.network.egress = egress;
            policy
        };
        let wildcard = |dns| {
            policy(
                dns,
                Egress::Allow(vec![EgressRule {
                    host: crate::policy::Destination::Any,
                    protocol: crate::policy::Protocol::Tcp,
                    port: Some(443),
                }]),
            )
        };
        let plan = LandlockPlan::build(&wildcard(DnsSetting::Auto), true, false);
        assert!(plan.connect_ports.contains(&53));
        assert!(plan.connect_ports.contains(&443));

        let plan = LandlockPlan::build(&wildcard(DnsSetting::Allow), true, false);
        assert!(plan.connect_ports.contains(&53));

        let plan = LandlockPlan::build(&wildcard(DnsSetting::Deny), true, false);
        assert!(!plan.connect_ports.contains(&53));
        assert!(plan.connect_ports.contains(&443));

        // A policy of named hosts only allows no DNS automatically.
        let mut named = Policy::default();
        named.network.egress = Egress::Allow(vec![EgressRule {
            host: crate::policy::Destination::Address("203.0.113.7".parse().unwrap()),
            protocol: crate::policy::Protocol::Tcp,
            port: Some(443),
        }]);
        let plan = LandlockPlan::build(&named, true, false);
        assert!(!plan.connect_ports.contains(&53));

        // Denied egress keeps the port closed whatever the setting says.
        let plan = LandlockPlan::build(&policy(DnsSetting::Allow, Egress::DenyAll), true, false);
        assert!(!plan.connect_ports.contains(&53));
    }

    /// Landlock's connect list carries TCP only, so a UDP-only allowance
    /// puts no port on it: the port a UDP rule names is the private
    /// namespace's netfilter table to carry, not Landlock's.
    #[test]
    fn a_udp_only_rule_contributes_no_landlock_connect_port() {
        use crate::policy::{Destination, Egress, EgressRule, Protocol};
        let mut policy = Policy::default();
        policy.network.egress = Egress::Allow(vec![EgressRule {
            host: Destination::Any,
            protocol: Protocol::Udp,
            port: Some(5353),
        }]);
        let plan = LandlockPlan::build(&policy, true, false);
        assert!(
            !plan.connect_ports.contains(&5353),
            "a UDP rule's port must not open TCP connect: {:?}",
            plan.connect_ports
        );
        assert!(plan.handle_connect);
    }

    fn with_generated_files(
        pins: &[crate::launch::firewall::Pin],
        check: impl FnOnce(&[(PathBuf, PathBuf)]),
    ) {
        let (dir, files) = write_generated_files(pins, true).unwrap().unwrap();
        let guard = StagingGuard {
            dirs: Vec::new(),
            plain: vec![dir.clone()],
        };
        check(&files);
        drop(guard);
        for path in [dir.join("hosts"), dir.join("resolv.conf"), dir] {
            assert!(!path.try_exists().unwrap(), "staging left {path:?}");
        }
    }

    /// The generated files a private run carries: the pinned names, one line
    /// per address, and the forwarder address when DNS is allowed.
    #[test]
    fn generated_files_pin_names_and_name_the_forwarder() {
        let pins = [crate::launch::firewall::Pin {
            name: "api.example.com".to_owned(),
            addresses: vec![
                "203.0.113.7".parse().unwrap(),
                "2001:db8::7".parse().unwrap(),
            ],
        }];
        with_generated_files(&pins, |files| {
            let hosts = String::from_utf8(std::fs::read(&files[0].0).unwrap()).unwrap();
            assert_eq!(
                hosts,
                "# Generated by bailey from the policy's egress rules.\n\
                 127.0.0.1 localhost\n\
                 ::1 localhost\n\
                 203.0.113.7 api.example.com\n\
                 2001:db8::7 api.example.com\n"
            );
            assert_eq!(files[0].1, PathBuf::from("/etc/hosts"));
            let resolv = String::from_utf8(std::fs::read(&files[1].0).unwrap()).unwrap();
            assert_eq!(
                resolv,
                format!("nameserver {}\n", crate::launch::firewall::DNS_FORWARDER_V4)
            );
            assert_eq!(
                files[1].1,
                generated_destination(Path::new("/etc/resolv.conf"))
            );
        });

        // Nothing to generate, no directory and no files.
        assert!(write_generated_files(&[], false).unwrap().is_none());
    }

    /// The generated hosts always answers localhost: the file replaces the
    /// sandbox's `/etc/hosts` whole, so the pinned names alone would leave
    /// the loopback name to whatever the resolver falls back to.
    #[test]
    fn generated_hosts_answer_localhost() {
        let pins = [crate::launch::firewall::Pin {
            name: "api.example.com".to_owned(),
            addresses: vec!["203.0.113.7".parse().unwrap()],
        }];
        with_generated_files(&pins, |files| {
            let hosts = String::from_utf8(std::fs::read(&files[0].0).unwrap()).unwrap();
            assert!(hosts.contains("127.0.0.1 localhost\n"), "{hosts}");
            assert!(hosts.contains("::1 localhost\n"), "{hosts}");
        });
    }

    /// The grants the generated files ride in on: read at the paths the
    /// target sees, and each path held read-only.
    #[test]
    fn generated_files_extend_the_policy_with_read_only_grants() {
        let policy = Policy::default();
        let generated = vec![(
            PathBuf::from("/run/user/1000/.bailey-generated.x/hosts"),
            PathBuf::from("/etc/hosts"),
        )];
        let extended = policy_with_generated(&policy, &generated);
        assert_eq!(extended.filesystem.len(), 1);
        assert_eq!(extended.filesystem[0].access, Access::READ);
        assert_eq!(extended.filesystem[0].at, Some(PathBuf::from("/etc/hosts")));
        assert!(extended.read_only.contains(&PathBuf::from("/etc/hosts")));
    }

    #[test]
    fn seccomp_filter_builds() {
        assert!(build_seccomp_filter(false, &[]).is_ok());
        assert!(build_seccomp_filter(true, &[]).is_ok());
    }

    /// Constructs an ioctl request number the way the kernel macros do, so the
    /// test refuses the same encoding the filter matches on rather than a
    /// hand-copied constant.
    fn ioctl_nr(ty: u64, nr: u64, size: u64) -> libc::c_ulong {
        const DIR_WRITE: u64 = 1;
        ((DIR_WRITE << 30) | (size << 16) | (ty << 8) | nr) as libc::c_ulong
    }

    /// The escape is an ioctl Landlock never saw, so the proof is at the
    /// syscall boundary: with the real filter applied, a subvolume ioctl is
    /// stopped with EPERM before it reaches any filesystem, while an ordinary
    /// ioctl is left to the kernel. Run in a child because a filter cannot be
    /// lifted.
    #[test]
    fn the_filter_denies_subvolume_ioctls_and_spares_the_rest() {
        let filter: seccompiler::BpfProgram = build_seccomp_filter(false, &[]).unwrap();

        // btrfs SNAP_CREATE and SUBVOL_CREATE_V2, the pair the report used, and
        // bcachefs SUBVOLUME_CREATE, the same class on the other filesystem.
        let btrfs_snap_create = ioctl_nr(SUBVOL_IOCTL_TYPES[0].1, 1, 4096);
        let btrfs_subvol_create_v2 = ioctl_nr(SUBVOL_IOCTL_TYPES[0].1, 24, 4096);
        let bcachefs_subvol_create = ioctl_nr(SUBVOL_IOCTL_TYPES[1].1, 16, 4096);
        // FIONREAD: type 'T' (0x54), an everyday ioctl that must still reach the
        // kernel, which answers it on /dev/null with anything but the EPERM
        // seccomp would have returned.
        let fionread = libc::FIONREAD as libc::c_ulong;

        let pid = unsafe { libc::fork() };
        assert!(pid >= 0, "fork failed");
        if pid == 0 {
            seccompiler::apply_filter(&filter).unwrap();
            let fd = unsafe { libc::open(c"/dev/null".as_ptr(), libc::O_RDONLY) };
            let mut out: libc::c_int = 0;
            let mut errno_of = |req: libc::c_ulong| -> i32 {
                unsafe {
                    *libc::__errno_location() = 0;
                    // The request is `c_ulong` on glibc and `c_int` on musl,
                    // and an ioctl encoding fits in 32 bits either way.
                    libc::ioctl(fd, req as _, &mut out);
                    *libc::__errno_location()
                }
            };
            let denied = errno_of(btrfs_snap_create) == libc::EPERM
                && errno_of(btrfs_subvol_create_v2) == libc::EPERM
                && errno_of(bcachefs_subvol_create) == libc::EPERM;
            // The benign ioctl must not be the one seccomp refused.
            let benign_survived = errno_of(fionread) != libc::EPERM;
            let code = if denied && benign_survived { 0 } else { 1 };
            unsafe { libc::_exit(code) };
        }

        let mut status = 0;
        unsafe { libc::waitpid(pid, &mut status, 0) };
        let exited = libc::WIFEXITED(status) && libc::WEXITSTATUS(status) == 0;
        assert!(
            exited,
            "subvolume ioctls were not denied, or a benign ioctl was"
        );
    }

    #[test]
    fn a_deny_under_a_relocated_grant_is_concealed() {
        let mut policy = Policy::default();
        policy.filesystem.push(FsRule {
            path: PathBuf::from("/host/data"),
            access: Access::READ | Access::WRITE,
            at: Some(PathBuf::from("/workspace")),
        });
        // Written where the target sees it, which is the only path an operator
        // reading the policy could name.
        policy.denied.push(PathBuf::from("/workspace/secret"));

        assert_eq!(
            to_host_path(&policy, Path::new("/workspace/secret")),
            PathBuf::from("/host/data/secret")
        );
        // And back the other way, for an island that is remounted inside the
        // reconstructed root.
        assert_eq!(
            to_visible_path(&policy, Path::new("/host/data/logs")),
            PathBuf::from("/workspace/logs")
        );
        // A path under no relocation is left as it was written.
        assert_eq!(
            to_host_path(&policy, Path::new("/etc/passwd")),
            PathBuf::from("/etc/passwd")
        );
    }

    #[test]
    fn a_relocated_grant_follows_the_root_that_will_exist() {
        let mut policy = Policy::default();
        policy.filesystem.push(FsRule {
            path: PathBuf::from("/host/data"),
            access: Access::READ,
            at: Some(PathBuf::from("/host/secret")),
        });

        // With a reconstructed root the grant is named where it lands.
        let relocated = LandlockPlan::build(&policy, true, false);
        assert!(
            relocated
                .filesystem
                .iter()
                .any(|(path, _)| path == Path::new("/host/secret"))
        );

        // Without one there is no such path, and naming `at` would grant a
        // host path the policy never mentioned while withholding the one it
        // did.
        let plain = LandlockPlan::build(&policy, false, false);
        assert!(
            plain
                .filesystem
                .iter()
                .any(|(path, _)| path == Path::new("/host/data"))
        );
        assert!(
            !plain
                .filesystem
                .iter()
                .any(|(path, _)| path == Path::new("/host/secret"))
        );
    }

    #[test]
    fn terminal_injection_requests_are_named_whole() {
        // A family mask would take ordinary terminal requests with it, so
        // these two are matched as whole numbers.
        assert_eq!(
            TERMINAL_INJECTION_IOCTLS,
            [("TIOCSTI", 0x5412), ("TIOCLINUX", 0x541c)]
        );
        assert!(
            !TERMINAL_INJECTION_IOCTLS
                .iter()
                .any(|&(_, nr)| nr == 0x5401)
        );
    }

    #[test]
    fn descriptor_passing_and_rings_are_denied() {
        // A duplicated descriptor carries the access the opener had, and a
        // ring reaches ioctls without passing the ioctl rules below.
        let denied = denied_syscalls();
        for (name, nr) in [
            ("pidfd_getfd", libc::SYS_pidfd_getfd),
            ("io_uring_setup", libc::SYS_io_uring_setup),
            ("io_uring_enter", libc::SYS_io_uring_enter),
            ("io_uring_register", libc::SYS_io_uring_register),
            ("chroot", libc::SYS_chroot),
            ("quotactl", libc::SYS_quotactl),
            ("kcmp", libc::SYS_kcmp),
            ("process_madvise", libc::SYS_process_madvise),
            ("process_mrelease", libc::SYS_process_mrelease),
            ("mlockall", libc::SYS_mlockall),
        ] {
            assert!(
                denied.contains(&(name, nr)),
                "syscall {name} should be denied"
            );
        }
    }

    #[test]
    fn the_whole_mount_family_is_denied() {
        // The old mount(2) and its split successors reach the same power, so a
        // denylist that stops one but not the others stops nothing. The family
        // lives in `MOUNT_SYSCALLS` alone, which is the only thing `self_fuse`
        // lifts; the calls that would leave the namespace are denied outright
        // and never lifted.
        for &(_, nr) in MOUNT_SYSCALLS {
            assert!(
                !denied_syscalls().iter().any(|&(_, n)| n == nr),
                "syscall {nr} must sit in MOUNT_SYSCALLS alone, so self_fuse lifts it and nothing else"
            );
        }
        for (name, nr) in [
            ("pivot_root", libc::SYS_pivot_root),
            ("setns", libc::SYS_setns),
            ("unshare", libc::SYS_unshare),
        ] {
            assert!(
                denied_syscalls().contains(&(name, nr)),
                "syscall {name} must stay denied even with self_fuse"
            );
        }
    }
}

#[cfg(all(test, target_arch = "x86_64"))]
mod arch_guard_tests {
    use super::*;

    /// setns(-1, 0) through the i386 `int 0x80` entry (i386 nr 346). Returns
    /// eax: EBADF means the kernel ran it, EPERM means the filter refused it.
    unsafe fn setns_i386() -> i32 {
        let mut ret: i32 = 346;
        unsafe {
            core::arch::asm!(
                "xchg {tmp}, rbx",
                "int 0x80",
                "xchg {tmp}, rbx",
                tmp = in(reg) -1i64,
                inout("eax") ret,
                in("ecx") 0,
                in("edx") 0,
                options(nostack),
            );
        }
        ret
    }

    /// Runs a probe in a child under the real filter and returns its exit code.
    /// A code in 0..256 is the probe's own; 256 + signal means it was killed.
    fn under_filter(probe: fn()) -> i32 {
        let filter: seccompiler::BpfProgram = build_seccomp_filter(false, &[]).unwrap();
        let pid = unsafe { libc::fork() };
        assert!(pid >= 0);
        if pid == 0 {
            seccompiler::apply_filter(&filter).unwrap();
            probe();
            unsafe { libc::_exit(0) };
        }
        let mut status = 0;
        unsafe { libc::waitpid(pid, &mut status, 0) };
        if libc::WIFSIGNALED(status) {
            256 + libc::WTERMSIG(status)
        } else {
            libc::WEXITSTATUS(status)
        }
    }

    #[test]
    fn a_denied_syscall_is_refused_through_every_abi() {
        // Native x86_64 setns is denied by a rule: EPERM.
        let native = under_filter(|| {
            let e = unsafe {
                *libc::__errno_location() = 0;
                libc::syscall(libc::SYS_setns, -1, 0);
                *libc::__errno_location()
            };
            unsafe { libc::_exit(if e == libc::EPERM { 0 } else { 1 }) };
        });
        assert_eq!(native, 0, "native setns should be EPERM");

        // i386 setns must now be EPERM, not EBADF (executed) and not a signal.
        let i386 = under_filter(|| {
            let eax = unsafe { setns_i386() };
            unsafe { libc::_exit(if eax == -libc::EPERM { 0 } else { 1 }) };
        });
        assert_eq!(
            i386, 0,
            "i386 setns via int 0x80 must be refused with EPERM"
        );

        // x32 setns (native arch, nr | 0x40000000) must be EPERM too.
        let x32 = under_filter(|| {
            let e = unsafe {
                *libc::__errno_location() = 0;
                libc::syscall(libc::SYS_setns | 0x4000_0000, -1, 0);
                *libc::__errno_location()
            };
            unsafe { libc::_exit(if e == libc::EPERM { 0 } else { 1 }) };
        });
        assert_eq!(x32, 0, "x32 setns must be refused with EPERM");
    }

    #[test]
    fn a_native_allowed_syscall_still_works() {
        // getpid is denied by nothing and native: it must run, not be refused.
        let code = under_filter(|| {
            let pid = unsafe { libc::syscall(libc::SYS_getpid) };
            unsafe { libc::_exit(if pid > 0 { 0 } else { 1 }) };
        });
        assert_eq!(code, 0, "a native, undenied syscall must still run");
    }

    /// A number on its own does not say whether the target failed or was
    /// killed. The wait saw this one die, so the summary says so.
    #[test]
    fn a_signal_the_wait_saw_is_named_in_the_summary() {
        let killed = Exit::of(std::process::ExitStatus::from_raw(libc::SIGTERM));
        assert_eq!(killed.code, 128 + libc::SIGTERM);
        assert_eq!(killed.signal, Some(libc::SIGTERM));
        let said = killed.said().expect("a killed target is reported");
        assert!(said.contains("killed by SIGTERM (15)"), "{said}");
    }

    /// A shell exits with `128 + signal` for a program of its own that was
    /// killed. That code is named for what it means, not claimed as a signal
    /// the target died of.
    #[test]
    fn a_code_above_128_is_named_as_the_shell_code_it_is() {
        let reaped = Exit::of(std::process::ExitStatus::from_raw(143 << 8));
        assert_eq!(reaped.signal, None);
        let said = reaped.said().expect("a failure is reported");
        assert!(said.contains("exited with 143"), "{said}");
        assert!(said.contains("SIGTERM"), "{said}");
    }

    #[test]
    fn an_ordinary_exit_says_its_code_and_a_clean_one_says_nothing() {
        let failed = Exit::of(std::process::ExitStatus::from_raw(3 << 8));
        assert_eq!((failed.code, failed.signal), (3, None));
        let said = failed.said().expect("a failure is reported");
        assert!(said.contains("exited with 3"), "{said}");

        let clean = Exit::of(std::process::ExitStatus::from_raw(0));
        assert_eq!(clean.said(), None);
    }

    /// A caller parsing the JSON has to be able to tell the two apart too.
    #[test]
    fn the_json_carries_the_signal_beside_the_code() {
        let report = RunReport::default();
        let killed = report.to_json(Exit::of(std::process::ExitStatus::from_raw(libc::SIGTERM)));
        assert!(killed.contains("\"exit_code\":143"), "{killed}");
        assert!(killed.contains("\"signal\":15"), "{killed}");

        let exited = report.to_json(Exit::of(std::process::ExitStatus::from_raw(3 << 8)));
        assert!(exited.contains("\"exit_code\":3"), "{exited}");
        assert!(exited.contains("\"signal\":null"), "{exited}");
    }
}
