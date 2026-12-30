//! Confining a process from a program that embeds bailey, such as a service
//! supervisor.
//!
//! This module, [`crate::policy`] and the [`RunHandle`] it returns are the part
//! of the crate a program may build on. Nothing outside them is promised to
//! stay.
//!
//! A [`Confinement`] says what a target may reach and a [`Target`] says what to
//! run and as whom. [`spawn`] starts the target as a child and returns once it
//! is executing. [`confine_in_place`] confines the calling process instead, for
//! a launcher that becomes the program it prepared. Neither reads a config
//! file, the trust store or the caller's environment, and neither writes to the
//! caller's standard output or error. What a caller should know is in the
//! [`RunReport`].
//!
//! Enforcement is strict: a restriction the host cannot enforce fails the
//! spawn, unless [`Confinement::allow_degraded`] names it. The target runs
//! without the namespace isolation of the CLI, so a policy that needs it is
//! refused.
//!
//! ```no_run
//! use bailey::embed::{Confinement, Restriction, Target, spawn};
//! use bailey::policy::{Access, FsRule, Policy};
//!
//! let read = |path: &str| FsRule {
//!     path: path.into(),
//!     access: Access::READ | Access::EXECUTE,
//!     at: None,
//! };
//! let confinement = Confinement {
//!     policy: Policy {
//!         filesystem: vec![read("/usr"), read("/lib"), read("/lib64")],
//!         ..Policy::default()
//!     },
//!     allow_degraded: vec![Restriction::LandlockScoping],
//!     ..Confinement::default()
//! };
//! let mut target = Target::new("/usr/bin/id");
//! target.env.push(("PATH".into(), "/usr/bin".into()));
//!
//! let mut run = spawn(&confinement, target)?;
//! for (restriction, reason) in run.report().degraded() {
//!     eprintln!("running without {restriction}: {reason}");
//! }
//! assert_eq!(run.wait()?.exit.code, 0);
//! # Ok::<(), Box<dyn std::error::Error>>(())
//! ```
//!
//! A launcher confines itself and then becomes the target, which keeps the
//! process id its supervisor started:
//!
//! ```no_run
//! use std::os::fd::AsFd;
//!
//! use bailey::embed::{Confinement, Identity, Target, confine_in_place};
//!
//! fn become_web(confinement: &Confinement) -> Result<(), Box<dyn std::error::Error>> {
//!     let mut target = Target::new("/usr/bin/web");
//!     target.identity = Some(Identity {
//!         user: 1001,
//!         group: 1001,
//!         groups: vec![50],
//!     });
//!     let log = std::io::stderr().as_fd().try_clone_to_owned()?;
//!     target.descriptors.push((2, log));
//!     let confined = confine_in_place(confinement, target)?;
//!     for note in confined.report().notes() {
//!         eprintln!("web: {note}");
//!     }
//!     Err(confined.exec().into())
//! }
//! ```

use std::ffi::{CString, OsStr, OsString};
use std::fs::File;
use std::io::{self, Read, Write};
use std::os::fd::{AsRawFd, OwnedFd, RawFd};
use std::os::unix::ffi::OsStrExt;
use std::path::{Component, Path, PathBuf};

use landlock::RulesetCreated;
use nix::sched::{CloneFlags, unshare};

use crate::backend::cgroup;
use crate::backend::enforce::{
    self, CONNECT_SKIP_REASON, CgroupGuard, LandlockPlan, address_space_fallback,
    set_address_space_limit, set_file_size_limit, set_no_core_dumps, set_no_new_privs,
    set_open_files_limit, write_limits,
};
use crate::backend::isolation::write_map;
use crate::backend::network::bring_loopback_up;
use crate::backend::pidfd::PidFd;
use crate::backend::privileges::{hold_only, trim_bounding_set};
use crate::backend::probe::landlock_abi;
use crate::backend::report::Layer;
use crate::backend::world::SANDBOX_MARKER;
use crate::policy::{Access, DnsSetting, Egress, NetworkMode, Policy, ResourceLimits};

pub use crate::backend::enforce::{Exit, Outcome, Reach, RunHandle};
pub use crate::backend::privileges::Capability;
pub use crate::backend::report::{Entry, Restriction, RunReport};

/// The capabilities that undo the confinement of whoever holds them.
const REFUSED: [Capability; 8] = [
    Capability::SysAdmin,
    Capability::SysModule,
    Capability::SysRawio,
    Capability::SysPtrace,
    Capability::Bpf,
    Capability::Setpcap,
    Capability::MacAdmin,
    Capability::MacOverride,
];

/// What a target may reach, and what its caller can do without.
#[derive(Debug, Clone, Default)]
pub struct Confinement {
    /// The files, devices, ports and resource limits of the target.
    ///
    /// [`Policy::env`] is not for a target started here, whose environment is
    /// [`Target::env`].
    pub policy: Policy,
    /// System calls to allow beyond those of an ordinary run.
    pub syscall_groups: Vec<SyscallGroup>,
    /// The directory of a cgroup that belongs to this target alone.
    ///
    /// The limits of the policy are written to it and the target joins it. It
    /// is neither created nor removed.
    pub cgroup: Option<PathBuf>,
    /// The restrictions the target may run without where the host cannot
    /// enforce them.
    pub allow_degraded: Vec<Restriction>,
}

/// A group of system calls the filter refuses unless it is named.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SyscallGroup {
    /// Files that exist only in memory: `memfd_create`.
    MemoryFiles,
}

impl SyscallGroup {
    pub(crate) fn syscalls(self) -> &'static [i64] {
        match self {
            Self::MemoryFiles => &[libc::SYS_memfd_create],
        }
    }
}

/// The ids a target runs with, as its real, effective and saved ones.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Identity {
    /// The user id.
    pub user: u32,
    /// The group id.
    pub group: u32,
    /// The supplementary groups, and no others.
    ///
    /// In a network namespace of its own, a target of a caller that is not
    /// root keeps these and sees them under the overflow id, since the caller
    /// may map one group alone.
    pub groups: Vec<u32>,
}

/// A program to run confined.
#[derive(Debug)]
pub struct Target {
    /// The path of the program. `PATH` is not searched.
    pub program: PathBuf,
    /// Its arguments, without the program itself.
    pub args: Vec<OsString>,
    /// The directory it starts in, or the caller's.
    pub cwd: Option<PathBuf>,
    /// Its whole environment, to which only the marker that tells a nested
    /// bailey about the sandbox is added.
    pub env: Vec<(OsString, OsString)>,
    /// Who it runs as, or the caller. A caller running as root has to say.
    pub identity: Option<Identity>,
    /// The capabilities it keeps. A program that carries file capabilities gets
    /// only those of them that are named here.
    pub capabilities: Vec<Capability>,
    /// The descriptors it starts with, by the number each has there.
    ///
    /// Standard input, output and error are `/dev/null` where they are not
    /// named, and nothing else the caller has open reaches the target. A
    /// descriptor keeps the access it was opened with.
    pub descriptors: Vec<(RawFd, OwnedFd)>,
}

impl Target {
    /// `program` without arguments, environment, capabilities or descriptors,
    /// running as the caller.
    pub fn new(program: impl Into<PathBuf>) -> Self {
        Self {
            program: program.into(),
            args: Vec::new(),
            cwd: None,
            env: Vec::new(),
            identity: None,
            capabilities: Vec::new(),
            descriptors: Vec::new(),
        }
    }
}

/// Why a target was not started.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// What was asked for is not offered, or not without saying more.
    #[error("{0}")]
    Refused(String),
    /// The host cannot enforce these restrictions, for these reasons, and
    /// [`Confinement::allow_degraded`] does not name them.
    #[error("the host cannot enforce {}", described(.0))]
    Degraded(Vec<(Restriction, String)>),
    /// A step on the way to the target failed.
    #[error("could not {step}: {source}")]
    Failed {
        /// What was being done.
        step: &'static str,
        /// Why it failed.
        source: io::Error,
    },
}

fn described(degraded: &[(Restriction, String)]) -> String {
    let described: Vec<String> = degraded
        .iter()
        .map(|(restriction, reason)| format!("{restriction} ({reason})"))
        .collect();
    described.join(", ")
}

/// Why the calling process was not confined, and what that left of it.
#[derive(Debug, thiserror::Error)]
pub enum InPlaceError {
    /// The process is as it was.
    #[error("{0}")]
    Unchanged(Error),
    /// The process is partly confined, and is good for nothing but exiting.
    #[error("the process was left partly confined: {0}")]
    Changed(Error),
}

/// Start `target` under `confinement` as a child of this process.
///
/// Returns once the target has been executed. The child is waited on through
/// the handle, so the process must not ignore `SIGCHLD` or reap children it did
/// not start. Every descriptor of the target is closed here.
///
/// The child allocates memory between the fork and the exec, so in a process
/// with more than one thread the global allocator has to work after a fork, as
/// those of glibc and musl do.
pub fn spawn(confinement: &Confinement, target: Target) -> Result<RunHandle, Error> {
    let failed = |step| move |source| Error::Failed { step, source };
    let mut plan = Plan::prepare(confinement, target)?;
    let (mut read, write) = io::pipe().map_err(failed("start the target"))?;
    let blocked = BlockedSignals::new();
    let pid = match unsafe { libc::fork() } {
        -1 => return Err(failed("start the target")(io::Error::last_os_error())),
        0 => {
            let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                plan.become_target(&write);
            }));
            unsafe { libc::_exit(127) }
        }
        pid => pid as u32,
    };
    drop(blocked);
    drop(write);
    let mut said = Vec::new();
    let handles = read
        .read_to_end(&mut said)
        .and_then(|_| Ok((PidFd::open(pid)?, PidFd::open(pid)?)));
    let mut ready = false;
    let mut failure = None;
    for bytes in said.as_chunks().0 {
        match Message::decode(bytes) {
            Message::Degraded(restriction, error) => plan.degraded.push((restriction, error)),
            Message::Failed(failed) => failure = Some(failed),
            Message::Ready => ready = true,
        }
    }
    match (handles, failure) {
        (Ok((target, child)), None) if ready => {
            let (cgroup, report) = plan.finish();
            Ok(RunHandle::embedded(target, child, pid, cgroup, report))
        }
        (handles, failure) => {
            unsafe { libc::kill(pid as libc::pid_t, libc::SIGKILL) };
            let _ = enforce::reap(pid);
            Err(match (failure, handles) {
                (Some(failure), _) => failure.into(),
                (None, Err(error)) => failed("hold the target")(error),
                (None, Ok(_)) => failed("start the target")(io::Error::other(
                    "the process ended before it could execute",
                )),
            })
        }
    }
}

/// Confine the calling process, which is then to become `target` through
/// [`InPlace::exec`].
///
/// Refused where the process has more than one thread, since the confinement
/// would reach only the calling one.
pub fn confine_in_place(
    confinement: &Confinement,
    target: Target,
) -> Result<InPlace, InPlaceError> {
    let threads = std::fs::read_dir("/proc/self/task").map(Iterator::count);
    if !matches!(threads, Ok(1)) {
        return Err(InPlaceError::Unchanged(Error::Refused(
            "a process with more than one thread cannot be confined in place, because its \
             other threads would stay unconfined"
                .into(),
        )));
    }
    let mut plan = Plan::prepare(confinement, target).map_err(InPlaceError::Unchanged)?;
    let mut degraded = Vec::new();
    plan.confine(&mut |restriction, error| degraded.push((restriction, error)))
        .map_err(|failure| InPlaceError::Changed(failure.into()))?;
    plan.degraded = degraded;
    let report = plan.settle_report();
    Ok(InPlace { plan, report })
}

/// The calling process, confined and about to become its target.
///
/// It already runs under the target's identity and filter. The limits on open
/// files and address space, which could leave no room for the exec, are set by
/// [`Self::exec`].
pub struct InPlace {
    plan: Plan,
    report: RunReport,
}

impl InPlace {
    /// What was enforced.
    pub fn report(&self) -> &RunReport {
        &self.report
    }

    /// Execute the target in this process, returning only when that fails.
    ///
    /// The target's descriptors take their places first, so standard output and
    /// error may no longer be the caller's when this returns.
    pub fn exec(mut self) -> io::Error {
        match self.plan.execute(|| Ok(())) {
            Ok(never) => match never {},
            Err(failure) => failure.error,
        }
    }
}

/// A step of confining a process that is not a restriction of its own.
#[derive(Debug, Clone, Copy)]
#[repr(u8)]
enum Step {
    Limits,
    Cgroup,
    Network,
    Identity,
    Directory,
    Capabilities,
    Descriptors,
    Execute,
}

impl Step {
    const ALL: [Self; 8] = [
        Self::Limits,
        Self::Cgroup,
        Self::Network,
        Self::Identity,
        Self::Directory,
        Self::Capabilities,
        Self::Descriptors,
        Self::Execute,
    ];

    fn name(self) -> &'static str {
        match self {
            Self::Limits => "set the target's limits",
            Self::Cgroup => "join the cgroup",
            Self::Network => "set up the empty network namespace",
            Self::Identity => "change to the target's identity",
            Self::Directory => "enter the target's directory",
            Self::Capabilities => "set the target's capabilities",
            Self::Descriptors => "place the target's descriptors",
            Self::Execute => "execute the target",
        }
    }

    fn failed(self) -> impl Fn(io::Error) -> Failure {
        move |error| Failure {
            cause: Cause::Step(self),
            error,
        }
    }
}

#[derive(Debug, Clone, Copy)]
enum Cause {
    Restriction(Restriction),
    Step(Step),
}

/// What stopped a process on its way to becoming the target.
#[derive(Debug)]
struct Failure {
    cause: Cause,
    error: io::Error,
}

impl From<Failure> for Error {
    fn from(failure: Failure) -> Self {
        match failure.cause {
            Cause::Restriction(restriction) => {
                Self::Degraded(vec![(restriction, failure.error.to_string())])
            }
            Cause::Step(step) => Self::Failed {
                step: step.name(),
                source: failure.error,
            },
        }
    }
}

/// What a forked child tells its parent before it executes the target.
///
/// The parent takes the end of the messages for an exec only after `Ready`,
/// since a child that dies ends them too.
enum Message {
    Ready,
    Degraded(Restriction, io::Error),
    Failed(Failure),
}

impl Message {
    const SIZE: usize = 6;

    fn encode(&self) -> [u8; Self::SIZE] {
        let (kind, code, error) = match self {
            Self::Ready => return [3, 0, 0, 0, 0, 0],
            Self::Degraded(restriction, error) => (0, *restriction as u8, error),
            Self::Failed(Failure { cause, error }) => match cause {
                Cause::Restriction(restriction) => (1, *restriction as u8, error),
                Cause::Step(step) => (2, *step as u8, error),
            },
        };
        let mut bytes = [kind, code, 0, 0, 0, 0];
        bytes[2..].copy_from_slice(&error.raw_os_error().unwrap_or(libc::EIO).to_ne_bytes());
        bytes
    }

    fn decode(bytes: &[u8; Self::SIZE]) -> Self {
        let code = usize::from(bytes[1]);
        let errno = i32::from_ne_bytes([bytes[2], bytes[3], bytes[4], bytes[5]]);
        let error = io::Error::from_raw_os_error(errno);
        match bytes[0] {
            0 => Self::Degraded(Restriction::ALL[code], error),
            1 => Self::Failed(Failure {
                cause: Cause::Restriction(Restriction::ALL[code]),
                error,
            }),
            2 => Self::Failed(Failure {
                cause: Cause::Step(Step::ALL[code]),
                error,
            }),
            _ => Self::Ready,
        }
    }
}

type Degrade<'a> = &'a mut dyn FnMut(Restriction, io::Error);

/// Everything a process needs to become the target, made ready while nothing
/// has changed yet.
struct Plan {
    program: CString,
    args: Vec<CString>,
    env: Vec<CString>,
    cwd: Option<CString>,
    identity: Option<Identity>,
    capabilities: Vec<Capability>,
    descriptors: Vec<(RawFd, OwnedFd)>,
    resources: ResourceLimits,
    cgroup: Option<CgroupGuard>,
    membership: Option<File>,
    memory_by_cgroup: bool,
    empty_network: bool,
    ruleset: Option<RulesetCreated>,
    limits_tcp: bool,
    filter: Option<seccompiler::BpfProgram>,
    allowed: Vec<Restriction>,
    pending: Vec<Restriction>,
    degraded: Vec<(Restriction, io::Error)>,
    report: RunReport,
}

impl Plan {
    fn prepare(confinement: &Confinement, target: Target) -> Result<Self, Error> {
        let policy = &confinement.policy;
        check(policy, &target)?;
        let mut report = RunReport::default();
        let mut missing = Vec::new();
        let mut pending = vec![Restriction::BoundingSet];

        let mut rules = policy.clone();
        let beneath = narrow_grants(&mut rules);
        if !beneath.is_empty() {
            missing.push((
                Restriction::BeneathGrant,
                format!(
                    "only a mount namespace can take {} back",
                    beneath.join(", ")
                ),
            ));
        }
        if rules.network.dns == DnsSetting::Auto {
            rules.network.dns = DnsSetting::Deny;
        }
        let rules = LandlockPlan::build(&rules, false, false);
        let abi = landlock_abi().unwrap_or(0);
        let ruleset = rules
            .ruleset(abi, &mut report)
            .map_err(|error| Error::Refused(error.to_string()))?;
        let without = |needed: u32| match abi {
            0 => "the kernel does not provide Landlock".to_owned(),
            abi => format!("it needs Landlock ABI {needed}, and the kernel has {abi}"),
        };
        let limits_network = rules.limits_network();
        let no_egress = match &policy.network.egress {
            Egress::DenyAll => true,
            Egress::Allow(rules) => rules.is_empty(),
            Egress::AllowAll => false,
        };
        let empty_network = no_egress && policy.network.bind_ports.is_empty();
        for (restriction, needed, wanted) in [
            (Restriction::LandlockFilesystem, 5, true),
            (Restriction::LandlockNetwork, 4, limits_network),
            (Restriction::LandlockScoping, 6, true),
        ] {
            let dispensable = restriction == Restriction::LandlockNetwork && empty_network;
            if wanted && abi >= needed {
                pending.push(restriction);
            } else if wanted && !dispensable {
                missing.push((restriction, without(needed)));
            }
        }
        if abi > 0 && abi < enforce::ABI_SOCKET_CONNECT {
            report.note(format!(
                "connecting to UNIX sockets is not restricted: {CONNECT_SKIP_REASON}"
            ));
        }
        if empty_network {
            pending.push(Restriction::OtherProtocols);
        } else if limits_network {
            missing.push((
                Restriction::OtherProtocols,
                "Landlock limits TCP alone".into(),
            ));
        }

        let filter = match enforce::build_seccomp_filter(false, &confinement.syscall_groups) {
            Ok(filter) => {
                pending.push(Restriction::Seccomp);
                Some(filter)
            }
            Err(error) => {
                missing.push((Restriction::Seccomp, error.to_string()));
                None
            }
        };

        let by_cgroup = ResourceLimits {
            memory_bytes: policy.resources.memory_bytes,
            pids_max: policy.resources.pids_max,
            cpu_percent: policy.resources.cpu_percent,
            ..ResourceLimits::default()
        };
        if by_cgroup != ResourceLimits::default() && confinement.cgroup.is_none() {
            missing.push((
                Restriction::ResourceLimits,
                "limits on memory, processes and processor time need a cgroup".into(),
            ));
        }
        refuse_missing(&missing, &confinement.allow_degraded)?;

        let mut membership = None;
        let mut cgroup = None;
        let mut memory_by_cgroup = false;
        if let Some(path) = &confinement.cgroup {
            let (guard, joining) = lend_cgroup(path)?;
            let memory = ResourceLimits {
                memory_bytes: by_cgroup.memory_bytes,
                ..ResourceLimits::default()
            };
            let others = ResourceLimits {
                memory_bytes: None,
                ..by_cgroup
            };
            let written = write_limits(guard.path(), &memory);
            memory_by_cgroup = written.is_ok();
            if let Err(error) = written.and_then(|()| write_limits(guard.path(), &others)) {
                missing.push((Restriction::ResourceLimits, error.to_string()));
                refuse_missing(&missing, &confinement.allow_degraded)?;
            }
            membership = Some(joining);
            cgroup = Some(guard);
        }
        let limited = ResourceLimits {
            address_space_bytes: None,
            ..policy.resources.clone()
        } != ResourceLimits::default();
        let unlimited = missing
            .iter()
            .any(|(restriction, _)| *restriction == Restriction::ResourceLimits);
        if limited && !unlimited {
            pending.push(Restriction::ResourceLimits);
        }

        for (restriction, reason) in missing {
            report.push(Entry::Degraded(Layer::Restriction(restriction), reason));
        }
        if target.identity.as_ref().is_some_and(|id| id.user == 0) {
            report.note("the target runs as root, and owns every root-owned file it can reach");
        }

        Ok(Self {
            program: c_string(target.program.as_os_str())?,
            args: std::iter::once(target.program.as_os_str())
                .chain(target.args.iter().map(OsString::as_os_str))
                .map(c_string)
                .collect::<Result<_, _>>()?,
            env: environment(&target.env)?,
            cwd: target
                .cwd
                .as_ref()
                .map(|cwd| c_string(cwd.as_os_str()))
                .transpose()?,
            descriptors: with_standard(target.descriptors)?,
            identity: target.identity.filter(|named| !named.is_current()),
            capabilities: target.capabilities,
            resources: policy.resources.clone(),
            cgroup,
            membership,
            memory_by_cgroup,
            empty_network,
            ruleset,
            limits_tcp: abi >= 4,
            filter,
            allowed: confinement.allow_degraded.clone(),
            pending,
            degraded: Vec::new(),
            report,
        })
    }

    /// Confine the calling process, all but for what is left to
    /// [`Self::execute`].
    ///
    /// The network namespace takes a capability no target keeps, and trimming
    /// the bounding set one the identity change takes away, so both come before
    /// it. The directory is entered with the capabilities the target keeps and
    /// no others. Landlock and the filter come last, since the steps before them need
    /// what they refuse.
    fn confine(&mut self, degrade: Degrade<'_>) -> Result<(), Failure> {
        let allowed = std::mem::take(&mut self.allowed);
        let mut lose = |restriction, error| {
            if !allowed.contains(&restriction) {
                return Err(Failure {
                    cause: Cause::Restriction(restriction),
                    error,
                });
            }
            degrade(restriction, error);
            Ok(())
        };

        set_no_core_dumps().map_err(Step::Limits.failed())?;
        if let Some(bytes) = self.resources.file_bytes {
            set_file_size_limit(bytes).map_err(Step::Limits.failed())?;
        }
        if let Some(mut membership) = self.membership.take() {
            membership.write_all(b"0").map_err(Step::Cgroup.failed())?;
        }
        if self.empty_network
            && let Err(error) = enter_empty_network().map_err(Step::Network.failed())?
        {
            lose(Restriction::OtherProtocols, error)?;
            if !self.limits_tcp {
                lose(
                    Restriction::LandlockNetwork,
                    io::Error::from_raw_os_error(libc::EOPNOTSUPP),
                )?;
            }
        }

        let trimmed = trim_bounding_set(&self.capabilities).map_err(Step::Capabilities.failed())?;
        if !trimmed {
            lose(
                Restriction::BoundingSet,
                io::Error::from_raw_os_error(libc::EPERM),
            )?;
        }
        if let Some(identity) = &self.identity {
            assume(identity).map_err(Step::Identity.failed())?;
        }
        hold_only(&self.capabilities, trimmed).map_err(Step::Capabilities.failed())?;
        if let Some(cwd) = &self.cwd
            && unsafe { libc::chdir(cwd.as_ptr()) } != 0
        {
            return Err(Step::Directory.failed()(io::Error::last_os_error()));
        }
        set_no_new_privs().map_err(Step::Capabilities.failed())?;

        if let Some(ruleset) = self.ruleset.take()
            && let Err(error) = enforce::restrict_fully(ruleset)
        {
            for restriction in [
                Restriction::LandlockFilesystem,
                Restriction::LandlockNetwork,
                Restriction::LandlockScoping,
            ] {
                if self.pending.contains(&restriction) {
                    let error = io::Error::from_raw_os_error(
                        error.raw_os_error().unwrap_or(libc::EOPNOTSUPP),
                    );
                    lose(restriction, error)?;
                }
            }
        }
        if let Some(filter) = &self.filter
            && let Err(error) = seccompiler::apply_filter(filter)
        {
            let error = match error {
                seccompiler::Error::Prctl(error) | seccompiler::Error::Seccomp(error) => error,
                other => io::Error::other(other.to_string()),
            };
            lose(Restriction::Seccomp, error)?;
        }
        Ok(())
    }

    /// Give the calling process the target's descriptors and remaining limits,
    /// and execute the target in it.
    ///
    /// `ready` is called when nothing but the exec is left, so a signal that
    /// was waiting ends the process before it. The arrays the exec takes are
    /// made before the limits, which could leave no room for them.
    fn execute(
        &mut self,
        ready: impl FnOnce() -> io::Result<()>,
    ) -> Result<std::convert::Infallible, Failure> {
        let pointers = |strings: &[CString]| -> Vec<*const libc::c_char> {
            strings
                .iter()
                .map(|string| string.as_ptr())
                .chain([std::ptr::null()])
                .collect()
        };
        let (args, env) = (pointers(&self.args), pointers(&self.env));
        place(&self.descriptors).map_err(Step::Descriptors.failed())?;
        if let Some(count) = self.resources.open_files {
            set_open_files_limit(count).map_err(Step::Limits.failed())?;
        }
        if let Some(bytes) = address_space_fallback(&self.resources, self.memory_by_cgroup) {
            set_address_space_limit(bytes).map_err(Step::Limits.failed())?;
        }
        unsafe {
            for signal in 1..=libc::SIGRTMAX() {
                libc::signal(signal, libc::SIG_DFL);
            }
            let mut none: libc::sigset_t = std::mem::zeroed();
            libc::sigemptyset(&mut none);
            libc::pthread_sigmask(libc::SIG_SETMASK, &none, std::ptr::null_mut());
        }
        ready().map_err(Step::Execute.failed())?;
        unsafe { libc::execve(self.program.as_ptr(), args.as_ptr(), env.as_ptr()) };
        Err(Step::Execute.failed()(io::Error::last_os_error()))
    }

    /// Become the target in a forked child, telling the parent through `status`
    /// what could not be enforced or what failed. An exec closes `status`.
    fn become_target(&mut self, mut status: &io::PipeWriter) {
        let copy = copy_above(status.as_raw_fd(), highest(&self.descriptors));
        let mut copy = match copy.map_err(Step::Descriptors.failed()) {
            Ok(copy) => File::from(copy),
            Err(failure) => {
                let _ = status.write_all(&Message::Failed(failure).encode());
                return;
            }
        };
        let ended = self
            .confine(&mut |restriction, error| {
                let _ = copy.write_all(&Message::Degraded(restriction, error).encode());
            })
            .and_then(|()| self.execute(|| copy.write_all(&Message::Ready.encode())));
        let Err(failure) = ended;
        let _ = copy.write_all(&Message::Failed(failure).encode());
    }

    /// Complete the report from what confining a process brought up.
    fn settle_report(&mut self) -> RunReport {
        let mut report = std::mem::take(&mut self.report);
        let degraded = std::mem::take(&mut self.degraded);
        for restriction in std::mem::take(&mut self.pending) {
            if !degraded.iter().any(|(lost, _)| *lost == restriction) {
                report.push(Entry::Enforced(Layer::Restriction(restriction)));
            }
        }
        let own_network = self.empty_network
            && !degraded
                .iter()
                .any(|(lost, _)| *lost == Restriction::OtherProtocols);
        for (restriction, error) in degraded {
            report.push(Entry::Degraded(
                Layer::Restriction(restriction),
                error.to_string(),
            ));
        }
        report.note(if own_network {
            "the target has a network of its own, with nothing in it"
        } else {
            "the target shares the host's network"
        });
        report
    }

    fn finish(mut self) -> (Option<CgroupGuard>, RunReport) {
        let report = self.settle_report();
        (self.cgroup, report)
    }
}

fn refuse_missing(missing: &[(Restriction, String)], allowed: &[Restriction]) -> Result<(), Error> {
    let refused: Vec<(Restriction, String)> = missing
        .iter()
        .filter(|(restriction, _)| !allowed.contains(restriction))
        .cloned()
        .collect();
    if refused.is_empty() {
        return Ok(());
    }
    Err(Error::Degraded(refused))
}

/// Refuse what the embedding surface does not offer, before anything is made.
fn check(policy: &Policy, target: &Target) -> Result<(), Error> {
    let refused = |reason: String| Err(Error::Refused(reason));
    let (own, _) = own_ids().map_err(|source| Error::Failed {
        step: "read the caller's identity",
        source,
    })?;
    match &target.identity {
        None if own.contains(&0) => {
            return refused(
                "a caller running as root has to name the identity the target runs as".into(),
            );
        }
        Some(Identity { user, group, .. }) if [user, group].contains(&&UNCHANGED) => {
            return refused(format!("{UNCHANGED} is not a user or group id"));
        }
        _ => {}
    }
    if let Some(capability) = target.capabilities.iter().find(|c| REFUSED.contains(c)) {
        return refused(format!(
            "the target cannot keep {capability}, which undoes its confinement"
        ));
    }
    if let Some(needing) = needs_isolation(policy) {
        return refused(format!(
            "isolation is not available to embedding callers, and {needing} need it"
        ));
    }
    let network = &policy.network;
    if matches!(&network.egress, Egress::Allow(rules) if rules.iter().any(|r| r.port.is_none())) {
        return refused(
            "Landlock allows connections by port, so a rule for outbound access has to name \
             one"
            .into(),
        );
    }
    let resources = &policy.resources;
    if resources.address_space_bytes.is_some() && resources.memory_bytes.is_none() {
        return refused(
            "a limit on address space stands in for one on memory, so the policy has to set \
             that too"
                .into(),
        );
    }
    if policy.env != Default::default() {
        return refused(
            "the environment of an embedded target is the one it names, so the policy cannot \
             pass or set variables"
                .into(),
        );
    }
    if !target.program.as_os_str().as_bytes().contains(&b'/') {
        return refused(format!(
            "`{}` is not a path, and `PATH` is not searched",
            target.program.display()
        ));
    }
    let mut numbers: Vec<RawFd> = target
        .descriptors
        .iter()
        .map(|(number, _)| *number)
        .collect();
    numbers.sort_unstable();
    if numbers.first().is_some_and(|number| *number < 0)
        || numbers.last() == Some(&RawFd::MAX)
        || numbers.windows(2).any(|pair| pair[0] == pair[1])
    {
        return refused(format!(
            "each descriptor needs a number of its own, from 0 and below {}",
            RawFd::MAX
        ));
    }
    Ok(())
}

/// What in `policy` only the CLI's namespace isolation can provide.
fn needs_isolation(policy: &Policy) -> Option<&'static str> {
    let resources = &policy.resources;
    let network = &policy.network;
    [
        (
            policy.filesystem.iter().any(|rule| rule.at.is_some()),
            "grants shown at another path",
        ),
        (
            policy.home.is_some()
                || resources.tmp_bytes.is_some()
                || resources.shm_bytes.is_some()
                || resources.tmp_dir.is_some(),
            "private directories",
        ),
        (
            policy.self_fuse || !policy.fuse.is_empty(),
            "mounts of the target's own",
        ),
        (!policy.sockets.is_empty(), "socket relays"),
        (!policy.caches.is_empty(), "shared caches"),
        (
            !policy.forwards.is_empty()
                || !network.publish_ports.is_empty()
                || network.broker.is_some()
                || network.mode != NetworkMode::Auto
                || network.dns == DnsSetting::Allow
                || network.needs_egress_namespace(),
            "rules for a private network",
        ),
        (policy.http != Default::default(), "rules on HTTP requests"),
        (
            policy.workspace.overlay.is_some() || resources.disk_bytes.is_some(),
            "a copy-on-write workspace",
        ),
    ]
    .into_iter()
    .find_map(|(asked, what)| asked.then_some(what))
}

/// Apply the denials and read-only paths of `policy` to its grants, as far as
/// grants can carry them. Returns the ones beneath a grant, which they cannot.
///
/// Paths are compared as they resolve, since Landlock's rules follow the file
/// and not its name. A path that leads through a link beneath a grant is
/// beneath it too, since the target could put something else in its place.
fn narrow_grants(policy: &mut Policy) -> Vec<String> {
    let covers = |paths: &[PathBuf]| paths.iter().map(|path| Cover::of(path)).collect::<Vec<_>>();
    let denied = covers(&policy.denied);
    let read_only = covers(&policy.read_only);
    let mut beneath = Vec::new();
    let mut narrow = |path: &Path, access: &mut Access| {
        let grant = Cover::of(path);
        if denied.iter().any(|cover| cover.holds(&grant)) {
            return false;
        }
        if read_only.iter().any(|cover| cover.holds(&grant)) {
            access.remove(Access::WRITE);
        }
        let writable = access.contains(Access::WRITE);
        beneath.extend(
            denied
                .iter()
                .chain(read_only.iter().filter(|_| writable))
                .filter(|cover| cover.is_reached_through(&grant))
                .map(|cover| format!("`{}`", cover.path.display())),
        );
        true
    };
    policy
        .filesystem
        .retain_mut(|rule| narrow(&rule.path, &mut rule.access));
    policy
        .devices
        .retain_mut(|rule| narrow(&rule.path, &mut rule.access));
    beneath.sort();
    beneath.dedup();
    beneath
}

/// A path of a policy, and how looking it up goes.
struct Cover {
    path: PathBuf,
    /// Every entry the lookup passes, links and what they lead to included.
    passed: Vec<PathBuf>,
    /// Where it ends.
    resolved: PathBuf,
}

impl Cover {
    fn of(path: &Path) -> Self {
        /// How many links the kernel follows in one lookup.
        const LINKS: usize = 40;

        let absolute = std::path::absolute(path).unwrap_or_else(|_| path.to_path_buf());
        let mut left = parts(&absolute);
        let mut links = 0;
        let mut passed = Vec::new();
        let mut resolved = PathBuf::from("/");
        while let Some(part) = left.pop() {
            if part == ".." {
                resolved.pop();
                continue;
            }
            let entry = resolved.join(&part);
            passed.push(entry.clone());
            match entry.read_link() {
                Ok(to) if links < LINKS => {
                    links += 1;
                    if to.is_absolute() {
                        resolved = PathBuf::from("/");
                    }
                    left.extend(parts(&to));
                }
                _ => resolved = entry,
            }
        }
        Self {
            path: path.to_path_buf(),
            passed,
            resolved,
        }
    }

    /// Whether `other` is this path or beneath it.
    fn holds(&self, other: &Self) -> bool {
        other.resolved.starts_with(&self.resolved)
    }

    /// Whether looking this path up passes an entry beneath `grant`.
    fn is_reached_through(&self, grant: &Self) -> bool {
        self.passed
            .iter()
            .any(|entry| entry.starts_with(&grant.resolved))
    }
}

/// The names in `path` and its steps up, last first.
fn parts(path: &Path) -> Vec<OsString> {
    path.components()
        .rev()
        .filter(|part| matches!(part, Component::Normal(_) | Component::ParentDir))
        .map(|part| part.as_os_str().to_owned())
        .collect()
}

/// Open the caller's cgroup, with the file its target joins it through.
///
/// One that could not be killed is refused, since a kill through the handle
/// promises to end all of it.
fn lend_cgroup(path: &Path) -> Result<(CgroupGuard, File), Error> {
    let failed = |source| Error::Failed {
        step: "use the cgroup",
        source,
    };
    let guard = CgroupGuard::lent(cgroup::open(path).map_err(failed)?);
    let open = |name| {
        File::options()
            .write(true)
            .open(guard.path().join(name))
            .map_err(failed)
    };
    open("cgroup.kill")?;
    let joining = open("cgroup.procs")?;
    Ok((guard, joining))
}

/// Enter a network namespace with nothing but a loopback in it.
///
/// The inner error is a namespace that could not be made, which leaves the
/// process as it was. A caller that is not root makes it in a user namespace of
/// its own, which it tries in another process first: a host can let it make
/// one and not set it up, as AppArmor does, and there is no way back out.
fn enter_empty_network() -> io::Result<io::Result<()>> {
    if unsafe { libc::geteuid() } == 0 {
        if let Err(errno) = unshare(CloneFlags::CLONE_NEWNET) {
            return Ok(Err(io::Error::from_raw_os_error(errno as i32)));
        }
        return bring_loopback_up().map(Ok);
    }
    if let Err(error) = in_another_process(enter_own_network)? {
        return Ok(Err(error));
    }
    enter_own_network().map(Ok)
}

/// Enter a network namespace in a user namespace made for it.
fn enter_own_network() -> io::Result<()> {
    let ids = unsafe { (libc::getuid(), libc::getgid()) };
    unshare(CloneFlags::CLONE_NEWUSER | CloneFlags::CLONE_NEWNET)
        .map_err(|errno| io::Error::from_raw_os_error(errno as i32))?;
    write_map(ids, ids)?;
    bring_loopback_up()
}

/// Run `body` in a forked child and return how it went. The answer comes
/// through a pipe, since a caller that ignores `SIGCHLD` gets no exit status.
fn in_another_process(body: fn() -> io::Result<()>) -> io::Result<io::Result<()>> {
    let (mut answer, mut tell) = io::pipe()?;
    let child = match unsafe { libc::fork() } {
        -1 => return Err(io::Error::last_os_error()),
        0 => {
            let code =
                body().map_or_else(|error| error.raw_os_error().unwrap_or(libc::EPERM), |()| 0);
            let _ = tell.write_all(&code.to_ne_bytes());
            unsafe { libc::_exit(0) }
        }
        child => child,
    };
    drop(tell);
    let mut code = [0; size_of::<i32>()];
    let answered = answer.read_exact(&mut code);
    while unsafe { libc::waitpid(child, std::ptr::null_mut(), 0) } < 0
        && io::Error::last_os_error().kind() == io::ErrorKind::Interrupted
    {}
    answered?;
    Ok(match i32::from_ne_bytes(code) {
        0 => Ok(()),
        code => Err(io::Error::from_raw_os_error(code)),
    })
}

/// The id that asks the kernel to leave one as it is.
const UNCHANGED: u32 = u32::MAX;

/// The real, effective and saved user ids of this process, and its group ids.
fn own_ids() -> io::Result<([u32; 3], [u32; 3])> {
    let (mut user, mut group) = ([0; 3], [0; 3]);
    let [r, e, s] = &mut user;
    let [rg, eg, sg] = &mut group;
    if unsafe { libc::getresuid(r, e, s) != 0 || libc::getresgid(rg, eg, sg) != 0 } {
        return Err(io::Error::last_os_error());
    }
    Ok((user, group))
}

impl Identity {
    /// Whether this process has the identity already, so that taking it on
    /// needs no privilege.
    fn is_current(&self) -> bool {
        let sorted = |mut groups: Vec<u32>| {
            groups.sort_unstable();
            groups.dedup();
            groups
        };
        let ids = own_ids().ok();
        let groups = nix::unistd::getgroups()
            .map(|groups| groups.into_iter().map(|group| group.as_raw()).collect());
        ids == Some(([self.user; 3], [self.group; 3]))
            && groups.is_ok_and(|own| sorted(own) == sorted(self.groups.clone()))
    }
}

/// Every signal held back from this thread for as long as this lives.
///
/// A handler of the caller would otherwise run in the forked child, where it
/// could write to what the two still share.
struct BlockedSignals(libc::sigset_t);

impl BlockedSignals {
    fn new() -> Self {
        unsafe {
            let (mut all, mut before) = (std::mem::zeroed(), std::mem::zeroed());
            libc::sigfillset(&mut all);
            libc::pthread_sigmask(libc::SIG_SETMASK, &all, &mut before);
            Self(before)
        }
    }
}

impl Drop for BlockedSignals {
    fn drop(&mut self) {
        unsafe { libc::pthread_sigmask(libc::SIG_SETMASK, &self.0, std::ptr::null_mut()) };
    }
}

/// Take on `identity`, keeping the permitted capabilities across the change.
fn assume(identity: &Identity) -> io::Result<()> {
    let done = |result: libc::c_int| match result {
        0 => Ok(()),
        _ => Err(io::Error::last_os_error()),
    };
    let Identity {
        user,
        group,
        groups,
    } = identity;
    unsafe {
        done(libc::prctl(libc::PR_SET_KEEPCAPS, 1, 0, 0, 0))?;
        done(libc::setgroups(groups.len(), groups.as_ptr()))?;
        done(libc::setresgid(*group, *group, *group))?;
        done(libc::setresuid(*user, *user, *user))
    }
}

fn c_string(text: &OsStr) -> Result<CString, Error> {
    CString::new(text.as_bytes()).map_err(|_| Error::Refused(format!("{text:?} holds a nul byte")))
}

/// The caller's variables, and the marker that tells a nested bailey about the
/// sandbox.
fn environment(named: &[(OsString, OsString)]) -> Result<Vec<CString>, Error> {
    let marker = (OsString::from(SANDBOX_MARKER), OsString::from("1"));
    named
        .iter()
        .filter(|(name, _)| *name != marker.0)
        .chain([&marker])
        .map(|(name, value)| {
            let mut entry = name.clone();
            entry.push("=");
            entry.push(value);
            c_string(&entry)
        })
        .collect()
}

/// `descriptors`, with `/dev/null` as each standard one it does not name.
fn with_standard(mut descriptors: Vec<(RawFd, OwnedFd)>) -> Result<Vec<(RawFd, OwnedFd)>, Error> {
    for number in 0..3 {
        if descriptors.iter().any(|(named, _)| *named == number) {
            continue;
        }
        let null = File::options()
            .read(true)
            .write(true)
            .open("/dev/null")
            .map_err(|source| Error::Failed {
                step: "open /dev/null",
                source,
            })?;
        descriptors.push((number, null.into()));
    }
    Ok(descriptors)
}

fn highest(descriptors: &[(RawFd, OwnedFd)]) -> RawFd {
    descriptors
        .iter()
        .map(|(number, _)| *number)
        .max()
        .unwrap_or(2)
}

/// Copy `fd` to a number above `floor`, closed at exec.
fn copy_above(fd: RawFd, floor: RawFd) -> io::Result<OwnedFd> {
    use std::os::fd::FromRawFd;

    let copy = unsafe { libc::fcntl(fd, libc::F_DUPFD_CLOEXEC, floor + 1) };
    if copy < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(unsafe { OwnedFd::from_raw_fd(copy) })
}

/// Have every descriptor from `first` on closed at exec.
pub(crate) fn close_from_at_exec(first: libc::c_uint) -> io::Result<()> {
    const CLOSE_RANGE_CLOEXEC: libc::c_uint = 4;

    let marked = unsafe {
        libc::syscall(
            libc::SYS_close_range,
            first,
            libc::c_uint::MAX,
            CLOSE_RANGE_CLOEXEC,
        )
    };
    if marked != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

/// Put each descriptor at its number and have every other one closed at exec.
///
/// All are copied above the highest number first, so that none is overwritten
/// before it is in place.
fn place(descriptors: &[(RawFd, OwnedFd)]) -> io::Result<()> {
    let floor = highest(descriptors);
    let copies = descriptors
        .iter()
        .map(|(number, fd)| Ok((*number, copy_above(fd.as_raw_fd(), floor)?)))
        .collect::<io::Result<Vec<_>>>()?;
    close_from_at_exec(0)?;
    for (number, copy) in &copies {
        if unsafe { libc::dup2(copy.as_raw_fd(), *number) } < 0 {
            return Err(io::Error::last_os_error());
        }
    }
    Ok(())
}
