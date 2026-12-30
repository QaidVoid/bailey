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
mod prepare;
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

use std::io;
use std::os::fd::{AsRawFd, RawFd};
use std::os::unix::net::UnixStream;
use std::path::PathBuf;
use std::process::Command;
use std::sync::Arc;
use std::time::{Duration, Instant};

use crate::backend::enforce::child::{AUDIT_LISTENER_MARKER, Child, creates_guard};
use crate::backend::enforce::handle::{
    Setup, receive_forwards, record_processes, start_isolated, start_plain,
};
use crate::backend::enforce::limits::Bounds;
use crate::backend::enforce::notes::{
    note_hidden_directory, note_replaceable_links, note_runtime_dir_grant, report_decision,
    report_layers, report_missing_isolation, report_unenforceable_denials, report_unplaced_grants,
    report_widened_grants,
};
use crate::backend::enforce::plan::{
    build_isolation_plan, own_config, policy_keeping_config, policy_with_ca_variables,
    policy_with_generated,
};
use crate::backend::enforce::prepare::Ground;
use crate::backend::enforce::ruleset::fs_access_bits;
use crate::backend::enforce::staging::{StagingGuard, write_generated_files};
use crate::backend::idmap::Range;
use crate::backend::meeting::Meeting;
use crate::backend::network::{self, NetworkMode};
use crate::backend::probe;
use crate::backend::terminal::{Opening, Relay, Users};
use crate::backend::world::{self, World};
use crate::backend::{Backend, BackendError, Target, fuse};
use crate::policy::{self, Policy};
use crate::registry::{self, Claim};
use crate::{engines, environment, workspace};

/// Deny-by-default enforcement backend.
#[derive(Debug, Default)]
pub struct EnforceBackend {
    /// Reconstruct the target's world with namespaces (defense in depth).
    pub isolate: bool,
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
    /// Where the process that executes the target meets the observer of the
    /// run, if one records it.
    pub(crate) meeting: Option<Meeting>,
    /// The hostnames the policy's egress rules name, with the addresses each
    /// resolved to on the host before the run.
    ///
    /// The generated `/etc/hosts` built from these is what pins the names a
    /// client resolves inside the sandbox to the addresses the netfilter
    /// rules admit. Empty when the policy names no hostname.
    pub(crate) pins: Vec<crate::launch::firewall::Pin>,
    /// The mounts the caller performs itself, which are placed like the ones
    /// the policy has this backend perform.
    pub(crate) mounted: Vec<fuse::Mounted>,
    /// The per-run directory holding the combined trust bundle, when the run
    /// intercepts. The isolation plan binds the bundle file inside it over
    /// the system bundle paths, and the run removes the directory at the end.
    pub ca_bundle: Option<PathBuf>,
    /// End the run once this long has passed since its target was executed.
    /// [`RunHandle::wait`] is what enforces it.
    pub timeout: Option<Duration>,
    /// Give an isolated target a terminal of its own where the caller's standard
    /// streams are one, and carry what is typed and printed between the two.
    ///
    /// The caller's terminal is raw while the target runs, and
    /// [`RunHandle::wait`] gives it back as it was. The target is given the
    /// caller's terminal itself without this. One run of a process can have this at
    /// a time, and another is refused meanwhile.
    pub own_terminal: bool,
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
        let mut report = RunReport::announcing(self.verbose);
        note_runtime_dir_grant(policy, &mut report);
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

        let ground = Ground::probe(self.guard_in_place);
        let Ground { userns, nested, .. } = ground;
        let mode = self
            .network
            .as_ref()
            .map_or_else(|| network::select(policy, userns), |decision| decision.mode);
        network::report(mode, policy, ground.inherited, &mut report);
        if network::bind_is_loopback_only(policy, mode) {
            report.note(
                "note: the bound ports are reachable only from inside the sandbox; \
                 this policy denies egress, which keeps it in a network namespace of its own",
            );
        }
        report_layers(policy, mode, ground, &mut report);
        if let Some(decision) = &self.network {
            report_decision(decision, policy, &self.pins, &mut report);
        }

        let isolated = self.isolate && userns;
        let (mut policy, project) = prepare::overlay(policy)?;
        let shared_home = policy.grant_real_home();
        let policy = policy_keeping_config(policy, isolated);
        if isolated {
            note_replaceable_links(&policy, &own_config(), &mut report);
        }
        let mut world = World::derive(&target.program, &policy, isolated);
        world.private_tmp |= environment.is_some();
        let terminal = match self.own_terminal && isolated && environment.is_none() {
            true => Users::find()
                .and_then(|users| {
                    users
                        .map(|users| Ok((users, UnixStream::pair()?)))
                        .transpose()
                })
                .map_err(BackendError::Io)?,
            false => None,
        };
        if terminal.is_some() {
            world.keep_terminal();
            report.applied("private terminal");
        } else if isolated && environment.is_none() && world.terminal.is_some() {
            report.skipped("private terminal", "the target has yours");
        }
        if let Some(exposure) = workspace::exposure(&policy, isolated, nested) {
            report.note(exposure);
        }
        let mut implicit_write = self.implicit_write.clone();
        implicit_write.extend(shared_home);
        let mut session = None;
        let mut mount = None;
        match (&project, environment) {
            (Some(project), Some(place)) => {
                mount = Some(prepare::environment_layer(&policy, project, place));
            }
            (Some(project), None) => {
                let host = workspace::Host {
                    isolate: self.isolate,
                    nested,
                    userns,
                };
                let begun =
                    prepare::begin_session(&policy, project, target, &world, host, &mut report)?;
                implicit_write.push(project.path.clone());
                mount = Some(begun.mount(&policy));
                session = Some(begun);
            }
            (None, _) => {}
        }
        world
            .prepare(nested, &mut report)
            .map_err(BackendError::Io)?;
        if isolated && !world.kept_invocation_dir {
            note_hidden_directory(&world, &mut report);
        }
        if policy.self_fuse && !isolated {
            return Err(BackendError::Command(
                "the policy allows self-serve fuse mounts, which need \
                 namespace isolation to stay inside the run; run without \
                 --no-isolate, or clear `self_fuse`"
                    .into(),
            ));
        }

        if !isolated || policy.self_fuse {
            let mediated = probe::landlock_abi().is_some_and(|abi| abi >= ABI_SOCKET_CONNECT);
            if let Some(reason) = engines::exposed(&policy, mediated) {
                return Err(BackendError::Command(reason));
            }
        }

        let (mut policy, fuse) = prepare::mount_fuse(policy, &self.mounted, isolated, &mut report)?;
        let caches = prepare::hold_caches(&mut policy, &world, isolated, nested, &mut report)?;
        let (policy, relays) = prepare::serve_relays(policy, isolated, &mut report)?;
        let forwards = prepare::forwards(&policy, mode)?;

        // Written before anything else reads the policy, so the Landlock plan
        // and the isolation plan both see the grants that place the files.
        let generated = if isolated && mode == NetworkMode::Private && self.network.is_some() {
            write_generated_files(&self.pins, policy.network.dns_allowed())
                .map_err(BackendError::Io)?
        } else {
            None
        };
        let mut staging = StagingGuard {
            dirs: Vec::new(),
            plain: generated
                .iter()
                .map(|(dir, _)| dir.clone())
                .chain(self.ca_bundle.clone())
                .collect(),
        };
        let mut policy = match &generated {
            Some((_, files)) => policy_with_generated(&policy, files),
            None => policy,
        };

        let mut landlock =
            LandlockPlan::build(&policy, isolated, mode != NetworkMode::LandlockOnly);
        landlock.add_world_grants(&world);
        landlock.add_cache_grants(&caches);
        if !isolated {
            report_unplaced_grants(&policy, &mut report);
        }
        if !keep_mount && environment.is_none() {
            landlock.report_gaps(&mut report);
        }

        let ca_bundle = self.ca_bundle.as_ref().map(|dir| dir.join("ca-bundle.pem"));
        let mut isolation = None;
        if isolated {
            report.applied("namespace isolation");
            if let Some(project) = &project {
                report.applied(&format!("workspace overlay on {}", project.path.display()));
            }
            let reserved: Vec<PathBuf> = registry::reserved()
                .into_iter()
                .chain(workspace::store::state_dir())
                .collect();
            let mut plan = build_isolation_plan(
                &policy,
                mode,
                &world,
                &implicit_write,
                mount,
                ca_bundle.as_deref(),
                &reserved,
            )?;
            if let Some(place) = environment {
                plan.read_only_binds = true;
                plan.tmp_dir = place.tmp.clone();
                if let Some(range) = Range::entered() {
                    environment::engine::plan(&mut plan, &policy, range)
                        .map_err(BackendError::Command)?;
                }
            }
            let shown = caches
                .iter()
                .map(|cache| (cache.files.clone(), cache.at.clone()));
            plan.caches = shown.collect();
            staging.dirs.push(plan.staging.clone());
            if let Some(dir) = &plan.tmp_dir {
                std::fs::create_dir_all(dir).map_err(BackendError::Io)?;
            }
            isolation = Some(plan);
        } else if self.isolate {
            report_missing_isolation(nested, &mut report);
        }
        if isolation.is_none() {
            if environment.is_some() {
                return Err(BackendError::Command(
                    "an environment needs unprivileged user namespaces, which this host does not \
                     provide"
                        .into(),
                ));
            }
            report_unenforceable_denials(&policy, nested, &mut report);
            report_widened_grants(&policy, &implicit_write, nested, &mut report);
        }

        // Under isolation an intercepted run sees the bundle at the system path
        // it covers, and without it at the path of the file itself.
        let ca_visible = match &isolation {
            Some(plan) => plan.ca_bundle_visible.clone(),
            None => ca_bundle,
        };
        if let Some(path) = &ca_visible {
            if let Some(bits) = fs_access_bits(policy::Access::READ) {
                landlock.filesystem.push((path.clone(), bits));
            }
            policy = policy_with_ca_variables(&policy, path);
        }

        let network_only = isolation.is_none() && mode == NetworkMode::Isolated;
        let own_userns = isolation.is_some() || network_only;
        report.detail(
            if own_userns || self.guard_in_place {
                "nested namespaces: refused (kernel limit, seccomp)"
            } else {
                "nested namespaces: refused (seccomp only)"
            }
            .to_owned(),
        );
        let times_by_cgroup = self.timeout.is_some() && isolation.is_none();
        let bounds = Bounds::set(
            &policy.resources,
            self.always_cgroup || times_by_cgroup,
            own_userns,
            &mut report,
        );

        let command = self.command(&policy, target, &world, nested, mode);
        let (errors, child_errors) = nix::unistd::pipe2(nix::fcntl::OFlag::O_CLOEXEC)
            .map_err(|err| BackendError::Io(io::Error::from_raw_os_error(err as i32)))?;
        let handoff = isolation
            .is_some()
            .then(UnixStream::pair)
            .transpose()
            .map_err(BackendError::Io)?;
        let opening = terminal
            .as_ref()
            .map(|(users, (_, childs))| users.opening(childs.as_raw_fd()));
        let handoff_fd = handoff.as_ref().map(|(_, childs)| childs.as_raw_fd());
        let held = environment.map(|place| (place.lock, place.entry));
        let announce = forwards
            .as_ref()
            .map(|forwards| (forwards.child_end.as_raw_fd(), forwards.ports.clone()));
        let namespaces = if environment.is_some() {
            environment::NAMESPACES
        } else {
            1
        };
        let child = Child {
            isolation,
            network_only,
            guard: creates_guard(self.guard_in_place).then_some(namespaces),
            held,
            procs: bounds.cgroup.procs_path(),
            file_bytes: policy.resources.file_bytes,
            pids: bounds.pids,
            open_files: policy.resources.open_files,
            address_space: bounds.address_space,
            landlock: (!keep_mount).then_some(landlock),
            keep_mount,
            seccomp,
            terminal: opening,
            meeting: self.meeting,
            target: target.clone(),
            env: command
                .get_envs()
                .filter_map(|(key, value)| Some((key.to_os_string(), value?.to_os_string())))
                .collect(),
            handoff: handoff_fd,
            errors: child_errors.as_raw_fd(),
            kept: self
                .keep_in_init
                .iter()
                .copied()
                .chain(held.into_iter().flat_map(|(lock, entry)| [lock, entry]))
                .chain([child_errors.as_raw_fd()])
                .chain(handoff_fd)
                .chain(self.meeting.map(Meeting::descriptor))
                .chain(opening.iter().flat_map(Opening::kept))
                .chain(session.as_ref().and_then(workspace::Session::lock))
                .chain(announce.as_ref().map(|(fd, _)| *fd))
                .chain(caches.iter().map(|cache| cache.lock.as_raw_fd()))
                .collect(),
            forwards: announce,
        };

        if self.summary == Summary::Established {
            report.print_established();
        }
        let hands_over = session
            .as_ref()
            .is_some_and(workspace::Session::is_in_memory);
        let started = match handoff {
            Some((ours, childs)) => {
                start_isolated(ours, childs, hands_over, move || child.confine())
                    .map_err(BackendError::Io)
            }
            None => start_plain(command, move || child.confine()),
        };
        drop(child_errors);
        let started = started.map_err(|error| setup_failure(errors, error))?;
        let terminal = terminal
            .map(|(users, (ours, childs))| {
                drop(childs);
                Relay::start(users, ours, Some(started.pid()))
            })
            .transpose()
            .map_err(BackendError::Io)?;
        let deadline = self
            .timeout
            .and_then(|timeout| Instant::now().checked_add(timeout));

        let forward = forwards.and_then(|forwards| receive_forwards(forwards, &mut report));
        let cgroup_kill = bounds.cgroup.kill_file();
        if let Some(claim) = &self.claim {
            let cgroup = match cgroup_kill {
                Ok(_) if started.init.is_none() => bounds.cgroup.id(),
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
            terminal,
            cgroup_kill,
            setup: Some(Setup {
                cgroup: bounds.cgroup,
                _staging: staging,
                _fuse: fuse,
                _relay: relays,
                _forward: forward,
            }),
            report,
            summary: self.summary,
            timeout: self.timeout,
            deadline,
            workspace: session,
            variables: policy.env,
            outcome: None,
        })
    }

    /// The command of a target, in an environment that is built rather than
    /// inherited, so a caller's credentials do not cross into the sandbox.
    ///
    /// The network it publishes is the one this run established or, inside a
    /// sandbox, the one it inherited: the outer run's network is not this one's
    /// to restate. The marker of a listener travels here because no kernel
    /// interface asks whether an inherited stack carries one.
    fn command(
        &self,
        policy: &Policy,
        target: &Target,
        world: &World,
        nested: bool,
        mode: NetworkMode,
    ) -> Command {
        let published_net = if nested {
            std::env::var("BAILEY_SANDBOX_NET").ok()
        } else {
            Some(network::Inherited::publish(mode).to_owned())
        };
        let mut command = Command::new(&target.program);
        command
            .args(&target.args)
            .env_clear()
            .envs(world::environment(policy, world, published_net.as_deref()));
        if let Some(cwd) = &target.cwd {
            command.current_dir(cwd);
        }
        if let Some(Meeting::Notified(_)) = self.meeting {
            command.env(AUDIT_LISTENER_MARKER, "1");
        }
        command
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::policy::{Egress, PortForward};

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
