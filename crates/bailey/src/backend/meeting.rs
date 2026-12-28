//! How the process that is to execute a target meets the observer of the run.

use std::io::{self, Read, Write};
use std::os::fd::RawFd;
use std::os::unix::fs::MetadataExt;
use std::os::unix::net::UnixStream;
use std::path::Path;

use bailey_common::NO_CGROUP;

use crate::backend::audit_notify;

/// The descriptors of a meeting, as the forked child has them.
#[derive(Debug, Clone, Copy)]
pub(crate) enum Meeting {
    /// The child says what to watch, and waits until the observer does. It has
    /// a copy of the observer's end too, which would keep it from seeing that
    /// the observer is gone.
    Held { ours: RawFd, observers: RawFd },
    /// The child hands over the listener of its own system calls.
    Notified(RawFd),
}

/// What an observer is to watch.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Scope {
    /// The first process of the run.
    pub pid: u32,
    /// The cgroup of the run, or [`NO_CGROUP`].
    pub cgroup: u64,
}

impl Meeting {
    /// The descriptor the child needs until it executes the target.
    pub(crate) fn descriptor(self) -> RawFd {
        match self {
            Self::Held { ours, .. } | Self::Notified(ours) => ours,
        }
    }

    /// Say what to watch, while this process has its number on the host. `procs`
    /// is the process list of the cgroup it is in.
    pub(crate) fn announce(self, procs: Option<&Path>) -> io::Result<()> {
        let Self::Held { ours, observers } = self else {
            return Ok(());
        };
        unsafe { libc::close(observers) };
        let cgroup = match procs.and_then(Path::parent) {
            Some(dir) => dir.metadata()?.ino(),
            None => NO_CGROUP,
        };
        let pid = std::process::id().to_ne_bytes();
        send(ours, &[&pid[..], &cgroup.to_ne_bytes()].concat())
    }

    /// Meet the observer. Nothing but the execution of the target may follow,
    /// since everything else would be taken for the target's doing.
    pub(crate) fn keep(self) -> io::Result<()> {
        match self {
            Self::Notified(handover) => audit_notify::arm(handover),
            Self::Held { ours, .. } => {
                send(ours, &[READY])?;
                let mut answer = [0];
                match unsafe { libc::read(ours, answer.as_mut_ptr().cast(), 1) } {
                    1 => Ok(()),
                    _ => Err(io::Error::from_raw_os_error(libc::ECANCELED)),
                }
            }
        }
    }
}

const READY: u8 = 1;

/// Wait at the observer's end until a target is about to be executed. Returns
/// what to watch, or `None` when the run ended before it got there.
pub(crate) fn expect(target: &mut UnixStream) -> Option<Scope> {
    let mut said = [0; 13];
    target.read_exact(&mut said).ok()?;
    let (pid, cgroup) = said[..12].split_at(4);
    Some(Scope {
        pid: u32::from_ne_bytes(pid.try_into().ok()?),
        cgroup: u64::from_ne_bytes(cgroup.try_into().ok()?),
    })
}

/// Let the target that [`expect`] waited for execute.
pub(crate) fn let_go(target: &mut UnixStream) -> io::Result<()> {
    target.write_all(&[READY])
}

fn send(fd: RawFd, bytes: &[u8]) -> io::Result<()> {
    let sent = unsafe { libc::send(fd, bytes.as_ptr().cast(), bytes.len(), libc::MSG_NOSIGNAL) };
    match usize::try_from(sent) {
        Ok(sent) if sent == bytes.len() => Ok(()),
        Ok(_) => Err(io::ErrorKind::WriteZero.into()),
        Err(_) => Err(io::Error::last_os_error()),
    }
}
