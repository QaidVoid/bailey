//! What the forked child does to itself before the target is executed.

use std::ffi::OsString;
use std::io;
use std::os::fd::RawFd;
use std::path::PathBuf;

use crate::backend::enforce::limits::{
    set_address_space_limit, set_file_size_limit, set_open_files_limit, set_process_limit,
};
use crate::backend::enforce::ruleset::LandlockPlan;
use crate::backend::isolation::{self, IsolationPlan};
use crate::backend::privileges::{Capability, hold_only, trim_bounding_set};
use crate::backend::{Target, audit_notify, forward, network};
use crate::environment::holder;
use crate::policy::PortForward;

/// The forked process, and what it does to itself on the way to the target.
///
/// Everything is decided before the fork, so nothing here chooses. Under
/// isolation it becomes PID 1 of the sandbox and starts the target; without it,
/// it is the process that executes the target.
pub(super) struct Child {
    /// The root to enter, when the run reconstructs one.
    pub(super) isolation: Option<IsolationPlan>,
    /// Whether to enter an empty network namespace on its own, so a run without
    /// a root of its own still gets real egress denial.
    pub(super) network_only: bool,
    /// How many namespaces to allow beneath a guard this process creates, or
    /// `None` where one is in place.
    pub(super) guard: Option<u32>,
    /// The environment this process holds instead of starting a target: its
    /// lock, and the lock taken to leave it.
    pub(super) held: Option<(RawFd, RawFd)>,
    /// Trace the exec, so the kernel stops the target there.
    pub(super) stop_before_exec: bool,
    /// The cgroup's process list, which this process joins.
    pub(super) procs: Option<PathBuf>,
    pub(super) file_bytes: Option<u64>,
    pub(super) pids: Option<u64>,
    pub(super) open_files: Option<u64>,
    pub(super) address_space: Option<u64>,
    /// Where the listeners of the forwards are sent, and what they listen on.
    pub(super) forwards: Option<(RawFd, Vec<PortForward>)>,
    /// The Landlock ruleset, absent on a run that keeps the mount power: this
    /// kernel refuses a new filesystem to any process under a Landlock domain.
    /// Confinement then rests on the reconstructed root alone, which is why the
    /// config refuses the mount-backed restrictions the target could take down.
    pub(super) landlock: Option<LandlockPlan>,
    pub(super) keep_mount: bool,
    pub(super) seccomp: seccompiler::BpfProgram,
    /// Where the fallback observer's listener is handed over.
    pub(super) audit_listener: Option<RawFd>,
    pub(super) target: Target,
    pub(super) env: Vec<(OsString, OsString)>,
    /// Where PID 1 hands over what the parent waits on, under isolation.
    pub(super) handoff: Option<RawFd>,
    /// Where to say why the setup failed.
    pub(super) errors: RawFd,
    /// The close-on-exec descriptors an isolated run's own processes keep.
    pub(super) kept: Vec<RawFd>,
}

impl Child {
    /// Confine this process. Returns only when it is to execute the target, or
    /// when a step failed, which the parent has then been told.
    pub(super) fn confine(&self) -> io::Result<()> {
        let result = self.steps();
        if let Err(error) = &result {
            send_setup_error(self.errors, error);
        }
        if let (Ok(()), Some(handoff)) = (&result, self.handoff) {
            return isolation::run_as_init(
                &self.target.program,
                &self.target.args,
                &self.env,
                self.target.cwd.as_deref(),
                self.open_files,
                handoff,
            )
            .inspect_err(|error| send_error(self.errors, STARTING, error));
        }
        result
    }

    fn steps(&self) -> io::Result<()> {
        self.settle()?;
        self.enter()?;
        if let (Some(isolation), Some(handoff), Some((lock, entry))) =
            (&self.isolation, self.handoff, self.held)
        {
            let kept = holder::capabilities();
            hold_only(kept, trim_bounding_set(kept)?)?;
            return Err(holder::execute(&holder::Holding {
                staging: isolation.staging.clone(),
                handoff,
                errors: self.errors,
                lock,
                entry,
            }));
        }
        if let Some(isolation) = &self.isolation {
            isolation::switch_root(&isolation.staging, &isolation.cwd).map_err(entering)?;
        }
        self.restrict()?;
        if let Some(handover) = self.audit_listener {
            observe(handover)?;
        }
        Ok(())
    }

    /// What applies to this process whatever namespaces it goes on to enter.
    ///
    /// The file size limit comes this early because an rlimit is inherited, so
    /// every process the target starts carries it too, and a target has no
    /// privilege to raise it. The cgroup is joined while the host's cgroup
    /// filesystem is still reachable.
    ///
    /// The trace has the kernel stop this process at `execve`. Stopping any
    /// earlier would deadlock: the parent's spawn does not return until this
    /// process executes or fails.
    fn settle(&self) -> io::Result<()> {
        if self.isolation.is_some() {
            close_on_exec_now(&self.kept)?;
        }
        set_no_new_privs()?;
        if let Some(bytes) = self.file_bytes.filter(|_| self.held.is_none()) {
            set_file_size_limit(bytes)?;
        }
        set_no_core_dumps()?;
        if self.stop_before_exec {
            unsafe {
                libc::ptrace(
                    libc::PTRACE_TRACEME,
                    0,
                    std::ptr::null_mut::<libc::c_void>(),
                    std::ptr::null_mut::<libc::c_void>(),
                )
            };
        }
        if let Some(procs) = &self.procs {
            std::fs::write(procs, "0")?;
        }
        Ok(())
    }

    /// Enter the namespaces of the run, and do what needs them.
    ///
    /// The process limit waits for them because its count starts at this
    /// process there: set before them it would charge the fork isolation makes
    /// to reach PID 1 against the policy's number. The forward listeners have
    /// to bind the sandbox's own loopback, and to do it before Landlock.
    fn enter(&self) -> io::Result<()> {
        if let (Some(isolation), Some(handoff)) = (&self.isolation, self.handoff) {
            isolation::enter(isolation, self.guard, handoff).map_err(entering)?;
        } else if self.network_only {
            network::enter_isolated(self.guard.is_some())?;
        }
        if let Some(max) = self.pids.filter(|_| self.held.is_none()) {
            set_process_limit(max)?;
        }
        if let Some((announce, ports)) = &self.forwards {
            forward::arm(*announce, ports)?;
        }
        Ok(())
    }

    /// Take from this process what the target must not have.
    ///
    /// The rlimits follow every step that opens descriptors or maps memory, so
    /// the numbers bound the target's tree rather than bailey's own setup. The
    /// supervisor that starts the target under isolation comes after and is
    /// bounded too, save in the descriptors it needs to do that.
    ///
    /// The capabilities go last, so everything above still has what it needs.
    /// With none left, a user namespace a target reaches through `clone` maps
    /// nothing the target could not already name.
    fn restrict(&self) -> io::Result<()> {
        if let Some(landlock) = &self.landlock {
            landlock.apply()?;
        }
        if let Some(count) = self.open_files.filter(|_| self.handoff.is_none()) {
            set_open_files_limit(count)?;
        }
        if let Some(bytes) = self.address_space {
            set_address_space_limit(bytes)?;
        }
        seccompiler::apply_filter(&self.seccomp)
            .map_err(|err| io::Error::other(format!("seccomp: {err}")))?;
        drop_capabilities(self.keep_mount)
    }
}

/// The environment marker a fallback audit arms for its target, so an inner
/// bailey can tell an inherited listener from plain filters and refuse to stack
/// a second one.
pub(super) const AUDIT_LISTENER_MARKER: &str = "BAILEY_AUDIT_LISTENER";

/// Arm the fallback audit's observer and hand its listener over.
///
/// Armed last of all, so nothing bailey does in the child is notified except
/// the final exec. A stack holds exactly one listener. The marker refuses a
/// nested audit cleanly, and the errors are what mainstream kernels answer the
/// second install with, for a listener nobody marked.
fn observe(handover: RawFd) -> io::Result<()> {
    const NESTED: &str = "a seccomp listener already observes this process, and a \
                          fallback audit cannot run nested";
    if std::env::var_os(AUDIT_LISTENER_MARKER).is_some() {
        return Err(io::Error::other(NESTED));
    }
    audit_notify::arm(handover).map_err(|err| match err.raw_os_error() {
        Some(libc::EBUSY | libc::EINVAL) => io::Error::other(NESTED),
        _ => err,
    })
}

fn entering(error: io::Error) -> io::Error {
    io::Error::other(format!("enter: {error}"))
}

/// Whether a run that enters namespaces of its own creates a fresh guard user
/// namespace first.
///
/// The layout table in the change design decides: every run that builds its
/// namespaces from the host does, whatever layer follows. A proxied run is
/// already beneath the proxy namespace, which is the guard, and a second one
/// would spend the proxy namespace's only slot before the run's own namespace
/// asked for it.
pub(super) fn creates_guard(guard_in_place: bool) -> bool {
    !guard_in_place
}

/// Close every close-on-exec descriptor of this process but `kept`.
///
/// The waiter and PID 1 of an isolated run never execute, so they would hold
/// what an exec closes, and a target can open its PID 1's descriptors through
/// `/proc`.
pub(super) fn close_on_exec_now(kept: &[RawFd]) -> io::Result<()> {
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
    send_error(fd, SETTING_UP, error);
}

/// What an error number that is sent to the parent is about.
pub(super) const SETTING_UP: u8 = 0;
pub(super) const STARTING: u8 = 1;

fn send_error(fd: RawFd, step: u8, error: &io::Error) {
    let bytes = match error.raw_os_error() {
        Some(errno) => [&[step], errno.to_ne_bytes().as_slice()].concat(),
        None => error.to_string().into_bytes(),
    };
    unsafe { libc::write(fd, bytes.as_ptr().cast(), bytes.len()) };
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
///
/// A process may raise its soft limit as far as the hard one, so an unlimited
/// hard limit lets a target arrange its own core dump. Where that goes is the
/// host's `core_pattern`, which may be a program that runs outside the sandbox
/// with the target's memory.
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

#[cfg(test)]
mod tests {
    use super::*;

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
}
