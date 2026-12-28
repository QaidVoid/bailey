//! What the forked child does to itself before the target is executed.

use std::io;
use std::os::fd::RawFd;

use crate::backend::privileges::{Capability, hold_only, trim_bounding_set};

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
    let bytes = match error.raw_os_error() {
        Some(errno) => [&[0], errno.to_ne_bytes().as_slice()].concat(),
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
