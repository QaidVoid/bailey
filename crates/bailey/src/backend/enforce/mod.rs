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
//! `seccomp.rs`, and a unit test holds the enforcement page of the documentation
//! to the union of those tables. A refusal written without a named table, one
//! in the hand-built prologue for instance, is invisible to that test and must
//! be documented by hand alongside it.

mod broker;
mod child;
mod handle;
mod limits;
mod notes;
mod plan;
mod ruleset;
mod seccomp;
mod staging;

pub use broker::confine_broker;
pub(crate) use child::{drop_capabilities, send_setup_error, set_no_core_dumps, set_no_new_privs};
pub use handle::{Exit, Outcome, Reach, RunHandle};
pub(crate) use handle::{describe_duration, reap, setup_failure};
pub(crate) use limits::{
    CgroupGuard, address_space_fallback, set_address_space_limit, set_file_size_limit,
    set_open_files_limit, set_process_limit, write_limits,
};
pub(crate) use plan::to_host_path;
pub(crate) use ruleset::{ABI_SOCKET_CONNECT, CONNECT_SKIP_REASON, LandlockPlan, restrict_fully};
pub(crate) use seccomp::{NATIVE_AUDIT_ARCH, build_seccomp_filter, environment_seccomp_program};
pub(crate) use staging::runtime_dir_host;

pub use crate::backend::report::RunReport;

use std::ffi::OsString;
use std::io;
use std::os::fd::{AsRawFd, RawFd};
use std::os::unix::net::UnixStream;
use std::path::PathBuf;
use std::process::Command;
use std::sync::Arc;
use std::time::{Duration, Instant};

use crate::backend::enforce::child::{close_on_exec_now, creates_guard};
use crate::backend::enforce::handle::{Setup, record_processes, start_isolated, start_plain};
use crate::backend::enforce::limits::limits_skip_reason;
use crate::backend::enforce::notes::{
    dns_destinations_report, egress_destinations_report, note_runtime_dir_grant,
    report_unenforceable_denials, report_widened_grants,
};
use crate::backend::enforce::plan::{
    build_isolation_plan, policy_with_ca_variables, policy_with_fuse, policy_with_generated,
    policy_with_relays,
};
use crate::backend::enforce::ruleset::fs_access_bits;
use crate::backend::enforce::staging::{StagingGuard, write_generated_files};
use crate::backend::network::{self, NetworkMode};
use crate::backend::world::{self, World};
use crate::backend::{
    Backend, BackendError, Target, audit_notify, forward, fuse, isolation, relay,
};
use crate::policy::{self, Egress, Policy, PortForward, ResourceLimits};
use crate::registry::{self, Claim};
use crate::{environment, workspace};

/// The environment marker a fallback audit arms for its target, so an inner
/// bailey can tell an inherited listener from plain filters and refuse to
/// stack a second one.
const AUDIT_LISTENER_MARKER: &str = "BAILEY_AUDIT_LISTENER";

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

#[cfg(test)]
mod tests {
    use super::*;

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
}
