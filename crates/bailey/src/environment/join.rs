//! Joining the namespaces of a running environment.

use std::io;
use std::os::fd::AsFd;

use nix::sched::{CloneFlags, setns};

use crate::backend::pidfd::PidFd;

/// Enter every namespace of the environment whose init is `init`.
///
/// The user namespaces of an environment belong to the user who started it, so
/// the kernel lets a process of that user in, from the user namespace the
/// outermost of them was made in.
///
/// The calling process must have one thread. Its children, and not itself, are
/// in the PID namespace afterwards.
pub(super) fn join(init: &PidFd) -> io::Result<()> {
    let every = CloneFlags::CLONE_NEWUSER
        | CloneFlags::CLONE_NEWNS
        | CloneFlags::CLONE_NEWPID
        | CloneFlags::CLONE_NEWUTS
        | CloneFlags::CLONE_NEWIPC
        | CloneFlags::CLONE_NEWNET;
    Ok(setns(init.as_fd(), every)?)
}
