//! A started run: its processes, how it is waited on, and what it ended with.

use crate::backend::enforce::child::{SETTING_UP, STARTING};
use std::io;
use std::os::fd::{AsFd, BorrowedFd, FromRawFd, OwnedFd};
use std::os::unix::net::UnixStream;
use std::os::unix::process::{CommandExt, ExitStatusExt};
use std::path::PathBuf;
use std::process::Command;
use std::time::{Duration, Instant, SystemTime};

use crate::backend::enforce::Summary;
use crate::backend::enforce::limits::CgroupGuard;
use crate::backend::enforce::prepare::Forwards;
use crate::backend::enforce::staging::StagingGuard;
use crate::backend::pidfd::PidFd;
use crate::backend::report::RunReport;
use crate::backend::{BackendError, fdpass, forward, fuse, isolation, relay, terminal};
use crate::event::Usage;
use crate::launch::signals;
use crate::registry::{self, Claim, Process, Running};
use crate::workspace::layer::size;
use crate::workspace::{self, Waited};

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
    pub(crate) fn said(&self) -> Option<String> {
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

/// The processes of a run whose target has been executed.
pub(super) struct Started {
    target: PidFd,
    pid: u32,
    /// The child whose exit is the run's exit: the waiter in front of PID 1
    /// under isolation, the target itself without it.
    child: PidFd,
    child_pid: u32,
    pub(super) init: Option<PidFd>,
    /// The root of the layer a workspace overlay writes into.
    layer: Option<OwnedFd>,
    /// Where PID 1 sends the target's status, under isolation.
    status: Option<UnixStream>,
}

impl Started {
    pub(super) fn pid(&self) -> u32 {
        self.pid
    }
}

/// Write a started run's processes into its record. A run that has already
/// ended has none to write.
pub(super) fn record_processes(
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
pub(super) fn start_isolated(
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
pub(super) fn start_plain(
    mut command: Command,
    confine: impl FnMut() -> io::Result<()> + Send + Sync + 'static,
) -> Result<Started, BackendError> {
    unsafe { command.pre_exec(confine) };
    isolation::execute_only(&mut command).map_err(BackendError::Io)?;
    let mut child = command.spawn().map_err(BackendError::starting)?;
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

/// Take the listeners the child bound, and carry what reaches them.
pub(super) fn receive_forwards(
    forwards: Forwards,
    report: &mut RunReport,
) -> Option<forward::ForwardGuard> {
    let Forwards {
        announce,
        child_end,
        ports,
    } = forwards;
    drop(child_end);
    match forward::ForwardGuard::receive(&announce, &ports) {
        Ok(guard) => {
            guard.serve(forward::PUMP_IDLE);
            for port in &ports {
                report.applied(&format!(
                    "forward 127.0.0.1:{} to host port {}",
                    port.port, port.host_port
                ));
            }
            Some(guard)
        }
        Err(error) => {
            report.skipped("forward", &error.to_string());
            None
        }
    }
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

/// The error a failed start reports: what the child sent, or `fallback` when
/// it sent nothing.
pub(crate) fn setup_failure(sent: OwnedFd, fallback: BackendError) -> BackendError {
    let mut bytes = Vec::new();
    let _ = io::Read::read_to_end(&mut std::fs::File::from(sent), &mut bytes);
    match bytes.as_slice() {
        [] => fallback,
        [step @ (SETTING_UP | STARTING), errno @ ..] => {
            let Ok(errno) = errno.try_into() else {
                return fallback;
            };
            let error = io::Error::from_raw_os_error(i32::from_ne_bytes(errno));
            if *step == STARTING {
                BackendError::starting(error)
            } else {
                BackendError::Io(error)
            }
        }
        message => BackendError::Command(String::from_utf8_lossy(message).into_owned()),
    }
}

/// What the supervising process set up for a run, released in this order once
/// the run has ended.
pub(super) struct Setup {
    pub(super) cgroup: CgroupGuard,
    pub(super) _staging: StagingGuard,
    pub(super) _fuse: fuse::FuseGuard,
    pub(super) _relay: Option<relay::RelayGuard>,
    pub(super) _forward: Option<forward::ForwardGuard>,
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
    pub(super) started: Started,
    /// Carries between the caller's terminal and the one of the target.
    pub(super) terminal: Option<terminal::Relay>,
    /// The `cgroup.kill` of the run's own cgroup, or why there is none.
    pub(super) cgroup_kill: Result<std::fs::File, String>,
    pub(super) setup: Option<Setup>,
    pub(super) report: RunReport,
    pub(super) summary: Summary,
    pub(super) timeout: Option<Duration>,
    pub(super) deadline: Option<Instant>,
    pub(super) workspace: Option<workspace::Session>,
    pub(super) variables: crate::policy::EnvPolicy,
    pub(super) outcome: Option<Outcome>,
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
            terminal: None,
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
        let target = self.started.target.try_clone()?;
        let _following = signals::follow(&target);
        let mut reach = None;
        let waited = match &self.workspace {
            _ if self.outcome.is_some() => Waited::Ended,
            Some(session) => session.wait(&self.started.target, self.deadline)?,
            None if self.started.target.wait_exit(self.deadline)? => Waited::Ended,
            None => Waited::Late,
        };
        if waited != Waited::Ended {
            match self.kill() {
                Ok(reached) => reach = (waited == Waited::Late).then_some(reached),
                Err(error) if error.raw_os_error() == Some(libc::ESRCH) => {}
                Err(error) => return Err(BackendError::Io(error)),
            }
        }
        if let (Waited::Full(used), Some(session)) = (waited, &self.workspace) {
            self.terminal = None;
            tell!(
                "bailey: ended the run: its layer holds {}, and may hold {}",
                size(used),
                size(session.cap)
            );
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
        self.terminal = None;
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
        if let Some(session) = self.workspace.take() {
            let layer = self.started.layer.take();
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
            unsettled: self.report.unsettled(),
        };
        Ok(self.outcome.insert(outcome).clone())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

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
