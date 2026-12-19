//! Process handles, and waits on a process that are bounded in time.
//!
//! A pidfd cannot come to refer to another process once it is open, which is
//! what makes it safe to signal through where a bare pid is not.

use std::io::{self, Read, Write};
use std::os::fd::{AsFd, AsRawFd, BorrowedFd, FromRawFd, OwnedFd, RawFd};
use std::process::{Child, ExitStatus};
use std::time::{Duration, Instant};

/// How long bailey waits on a helper it starts while setting a run up.
pub(crate) const SETUP_LIMIT: Duration = Duration::from_secs(10);

/// A handle to one process.
#[derive(Debug)]
pub(crate) struct PidFd(OwnedFd);

impl PidFd {
    /// Open a handle to the process `pid` names now.
    pub(crate) fn open(pid: u32) -> io::Result<Self> {
        let fd = unsafe { libc::syscall(libc::SYS_pidfd_open, pid as libc::pid_t, 0) };
        if fd < 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(Self(unsafe { OwnedFd::from_raw_fd(fd as RawFd) }))
    }

    /// Open a handle to `child`, killing and reaping it where none can be had.
    pub(crate) fn of_child(child: &mut Child) -> io::Result<Self> {
        Self::open(child.id()).inspect_err(|_| {
            let _ = child.kill();
            let _ = child.wait();
        })
    }

    /// Another handle to the same process.
    pub(crate) fn try_clone(&self) -> io::Result<Self> {
        self.0.try_clone().map(Self)
    }

    /// The process's id in this process's PID namespace.
    pub(crate) fn pid(&self) -> io::Result<u32> {
        let info = std::fs::read_to_string(format!("/proc/self/fdinfo/{}", self.0.as_raw_fd()))?;
        info.lines()
            .find_map(|line| line.strip_prefix("Pid:"))
            .and_then(|pid| pid.trim().parse().ok())
            .ok_or_else(|| io::Error::other("the process handle names no process here"))
    }

    /// Send `signal` to the process, failing with `ESRCH` once it is gone.
    pub(crate) fn signal(&self, signal: i32) -> io::Result<()> {
        let sent = unsafe {
            libc::syscall(
                libc::SYS_pidfd_send_signal,
                self.0.as_raw_fd(),
                signal,
                std::ptr::null::<libc::siginfo_t>(),
                0,
            )
        };
        if sent < 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    }

    /// Wait until the process has exited or `deadline` passes, saying whether
    /// it exited. A process that exited without being reaped counts as exited.
    pub(crate) fn wait_exit(&self, deadline: Option<Instant>) -> io::Result<bool> {
        let mut fds = [readable(self.0.as_fd())];
        poll(&mut fds, deadline)?;
        Ok(fds[0].revents != 0)
    }

    /// Whether the process has exited.
    pub(crate) fn has_exited(&self) -> io::Result<bool> {
        self.wait_exit(Some(Instant::now()))
    }

    /// Wait for `child`, the process this handle names, until `deadline`.
    ///
    /// A child still running then is killed and reaped, and the wait fails
    /// with [`io::ErrorKind::TimedOut`].
    pub(crate) fn reap_by(&self, child: &mut Child, deadline: Instant) -> io::Result<ExitStatus> {
        if self.wait_exit(Some(deadline))? {
            return child.wait();
        }
        child.kill()?;
        child.wait()?;
        Err(timed_out())
    }
}

impl From<OwnedFd> for PidFd {
    fn from(fd: OwnedFd) -> Self {
        Self(fd)
    }
}

impl AsFd for PidFd {
    fn as_fd(&self) -> BorrowedFd<'_> {
        self.0.as_fd()
    }
}

/// A pipe or socket shared with a process, read and written until a deadline.
///
/// Reading ends when the far end closes or the process exits with nothing left
/// to read, so a descendant holding the far end open cannot stretch the wait.
/// Passing the deadline fails with [`io::ErrorKind::TimedOut`].
pub(crate) struct Bounded<'a, T> {
    inner: T,
    process: &'a PidFd,
    deadline: Instant,
}

impl<'a, T: AsFd> Bounded<'a, T> {
    pub(crate) fn new(inner: T, process: &'a PidFd, deadline: Instant) -> io::Result<Self> {
        let fd = inner.as_fd().as_raw_fd();
        let flags = unsafe { libc::fcntl(fd, libc::F_GETFL) };
        if flags < 0 || unsafe { libc::fcntl(fd, libc::F_SETFL, flags | libc::O_NONBLOCK) } < 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(Self {
            inner,
            process,
            deadline,
        })
    }

    fn ready(&self, events: libc::c_short) -> io::Result<bool> {
        if Instant::now() >= self.deadline {
            return Err(timed_out());
        }
        let mut fds = [
            libc::pollfd {
                fd: self.inner.as_fd().as_raw_fd(),
                events,
                revents: 0,
            },
            readable(self.process.as_fd()),
        ];
        if poll(&mut fds, Some(self.deadline))? == 0 {
            return Err(timed_out());
        }
        Ok(fds[0].revents != 0)
    }
}

impl<T: AsFd + Read> Read for Bounded<'_, T> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if !self.ready(libc::POLLIN)? {
            return Ok(0);
        }
        self.inner.read(buf)
    }
}

impl<T: AsFd + Write> Write for Bounded<'_, T> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        if !self.ready(libc::POLLOUT)? {
            return Err(io::ErrorKind::BrokenPipe.into());
        }
        self.inner.write(buf)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.inner.flush()
    }
}

/// Wait until `fd` has something to read, `process` exits or `deadline`
/// passes. An exit with nothing to read fails, as does the deadline.
pub(crate) fn wait_readable(
    fd: BorrowedFd<'_>,
    process: &PidFd,
    deadline: Instant,
) -> io::Result<()> {
    let mut fds = [readable(fd), readable(process.as_fd())];
    if poll(&mut fds, Some(deadline))? == 0 {
        return Err(timed_out());
    }
    if fds[0].revents == 0 {
        return Err(io::ErrorKind::UnexpectedEof.into());
    }
    Ok(())
}

fn timed_out() -> io::Error {
    io::Error::new(
        io::ErrorKind::TimedOut,
        format!("no answer within {} seconds", SETUP_LIMIT.as_secs()),
    )
}

fn readable(fd: BorrowedFd<'_>) -> libc::pollfd {
    libc::pollfd {
        fd: fd.as_raw_fd(),
        events: libc::POLLIN,
        revents: 0,
    }
}

fn poll(fds: &mut [libc::pollfd], deadline: Option<Instant>) -> io::Result<usize> {
    loop {
        let left = deadline.map(|deadline| deadline.saturating_duration_since(Instant::now()));
        let timeout = left.map_or(-1, |left| {
            i32::try_from(left.as_nanos().div_ceil(1_000_000)).unwrap_or(i32::MAX)
        });
        let ready = unsafe { libc::poll(fds.as_mut_ptr(), fds.len() as libc::nfds_t, timeout) };
        if ready > 0 {
            return Ok(ready as usize);
        }
        if ready == 0 {
            if left.is_some_and(|left| left.as_millis() < i32::MAX as u128) {
                return Ok(0);
            }
            continue;
        }
        let error = io::Error::last_os_error();
        if error.kind() != io::ErrorKind::Interrupted {
            return Err(error);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::process::{Command, Stdio};

    fn soon() -> Instant {
        Instant::now() + Duration::from_millis(200)
    }

    #[test]
    fn a_handle_names_its_process_and_sees_it_exit() {
        let mut child = Command::new("sleep").arg("60").spawn().unwrap();
        let handle = PidFd::open(child.id()).unwrap();
        assert_eq!(handle.pid().unwrap(), child.id());
        assert!(!handle.has_exited().unwrap());
        handle.signal(libc::SIGKILL).unwrap();
        assert!(handle.wait_exit(None).unwrap());
        child.wait().unwrap();
        assert_eq!(
            handle.signal(libc::SIGKILL).unwrap_err().raw_os_error(),
            Some(libc::ESRCH)
        );
    }

    #[test]
    fn a_child_past_its_deadline_is_killed_and_reaped() {
        let mut child = Command::new("sleep").arg("60").spawn().unwrap();
        let handle = PidFd::open(child.id()).unwrap();
        let error = handle.reap_by(&mut child, soon()).unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::TimedOut);
        assert!(!std::path::Path::new(&format!("/proc/{}", child.id())).exists());
    }

    #[test]
    fn a_silent_process_times_the_read_out() {
        let mut child = Command::new("sleep")
            .arg("60")
            .stdout(Stdio::piped())
            .spawn()
            .unwrap();
        let handle = PidFd::open(child.id()).unwrap();
        let mut out = Bounded::new(child.stdout.take().unwrap(), &handle, soon()).unwrap();
        let error = out.read(&mut [0; 8]).unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::TimedOut);
        child.kill().unwrap();
        child.wait().unwrap();
    }

    #[test]
    fn a_process_that_never_stops_talking_times_the_read_out() {
        let mut child = Command::new("yes").stdout(Stdio::piped()).spawn().unwrap();
        let handle = PidFd::open(child.id()).unwrap();
        let mut out = Bounded::new(child.stdout.take().unwrap(), &handle, soon()).unwrap();
        let error = io::copy(&mut out, &mut io::sink()).unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::TimedOut);
        child.kill().unwrap();
        child.wait().unwrap();
    }

    #[test]
    fn a_descendant_holding_the_pipe_does_not_stretch_the_read() {
        let mut child = Command::new("sh")
            .args(["-c", "echo said; sleep 5 & exit 0"])
            .stdout(Stdio::piped())
            .spawn()
            .unwrap();
        let handle = PidFd::open(child.id()).unwrap();
        let deadline = Instant::now() + Duration::from_secs(4);
        let mut text = String::new();
        Bounded::new(child.stdout.take().unwrap(), &handle, deadline)
            .unwrap()
            .read_to_string(&mut text)
            .unwrap();
        assert_eq!(text, "said\n");
        child.wait().unwrap();
    }
}
