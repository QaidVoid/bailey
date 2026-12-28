//! The signals that end a run, which are for its target to act on.
//!
//! bailey outlives them, so that what a run was set up with is undone and its
//! hooks run however it ends.

use std::io;
use std::marker::PhantomData;
use std::os::fd::{AsFd, AsRawFd};
use std::process::{Command, ExitStatus};
use std::sync::atomic::{AtomicI32, Ordering};

use crate::backend::pidfd::PidFd;

/// A handle to the process signals are passed on to, or -1.
static FOLLOWED: AtomicI32 = AtomicI32::new(-1);

/// A signal that arrived before there was such a process, or 0.
static EARLY: AtomicI32 = AtomicI32::new(0);

/// The last signal that arrived since they are held, or 0.
static LAST: AtomicI32 = AtomicI32::new(0);

/// The process group that has a terminal of its own, or 0.
static JOB: AtomicI32 = AtomicI32::new(0);

/// Have the signals of a key reach the job that `leader` leads, whose terminal
/// is not the one the key was pressed in. There is none when it is 0.
pub(crate) fn follow_job(leader: u32) {
    JOB.store(leader as i32, Ordering::SeqCst);
}

/// Send `signal` to that job, if there is one.
pub(crate) fn tell_job(signal: libc::c_int) {
    let job = JOB.load(Ordering::SeqCst);
    if job > 0 {
        unsafe { libc::kill(-job, signal) };
    }
}

/// Pass `signal` on, unless a terminal sent it to every process at once.
pub(crate) extern "C" fn arrived(
    signal: libc::c_int,
    info: *mut libc::siginfo_t,
    _context: *mut libc::c_void,
) {
    LAST.store(signal, Ordering::SeqCst);
    let typed = matches!(signal, libc::SIGINT | libc::SIGQUIT | libc::SIGTSTP)
        && !info.is_null()
        && unsafe { (*info).si_code } > 0;
    if typed && JOB.load(Ordering::SeqCst) > 0 {
        let errno = nix::errno::Errno::last_raw();
        tell_job(signal);
        nix::errno::Errno::set_raw(errno);
        return;
    }
    if typed && FOLLOWED.load(Ordering::SeqCst) >= 0 {
        return;
    }
    EARLY.store(signal, Ordering::SeqCst);
    let errno = nix::errno::Errno::last_raw();
    pass_on();
    nix::errno::Errno::set_raw(errno);
}

fn pass_on() {
    let process = FOLLOWED.load(Ordering::SeqCst);
    if process < 0 {
        return;
    }
    match EARLY.swap(0, Ordering::SeqCst) {
        0 => {}
        signal => unsafe {
            libc::syscall(
                libc::SYS_pidfd_send_signal,
                process,
                signal,
                std::ptr::null::<libc::siginfo_t>(),
                0,
            );
        },
    }
}

/// Put bailey in the foreground of its terminal, if the group that was there is
/// gone. An interactive shell leaves its own there when it exits.
pub(crate) fn reclaim_terminal() {
    use nix::sys::signal::{SigSet, Signal};

    let front = unsafe { libc::tcgetpgrp(0) };
    let gone = || {
        let answered = unsafe { libc::kill(-front, 0) } == 0;
        !answered && io::Error::last_os_error().raw_os_error() == Some(libc::ESRCH)
    };
    if front <= 0 || !gone() {
        return;
    }
    let mut stops = SigSet::empty();
    stops.add(Signal::SIGTTOU);
    if let Ok(before) = stops.thread_swap_mask(nix::sys::signal::SigmaskHow::SIG_BLOCK) {
        unsafe { libc::tcsetpgrp(0, libc::getpgrp()) };
        let _ = before.thread_set_mask();
    }
}

/// The process signals are passed on to, until this is dropped. The terminal is
/// taken back then.
pub(crate) struct Following<'a>(PhantomData<&'a PidFd>);

/// Pass signals on to `process` from now on, and the one that came before.
#[must_use]
pub(crate) fn follow(process: &PidFd) -> Following<'_> {
    FOLLOWED.store(process.as_fd().as_raw_fd(), Ordering::SeqCst);
    pass_on();
    Following(PhantomData)
}

impl Drop for Following<'_> {
    fn drop(&mut self) {
        FOLLOWED.store(-1, Ordering::SeqCst);
        reclaim_terminal();
    }
}

/// Pass on none of the signals that arrived until now.
pub(crate) fn forget() {
    EARLY.store(0, Ordering::SeqCst);
}

/// Refuse to go on if a signal arrived since they are held.
pub(crate) fn none_arrived() -> anyhow::Result<()> {
    use nix::sys::signal::Signal;

    match LAST.load(Ordering::SeqCst) {
        0 => Ok(()),
        signal => {
            let name = Signal::try_from(signal).map_or("a signal", Signal::as_str);
            anyhow::bail!("{name} ended the run before its program was started")
        }
    }
}

/// Run `command` to its end, passing signals on to it meanwhile.
pub(crate) fn finish(command: &mut Command) -> io::Result<ExitStatus> {
    let mut child = command.spawn()?;
    let process = PidFd::of_child(&mut child)?;
    let _following = follow(&process);
    child.wait()
}

/// What this process did with the signals that end a run, before it left them
/// to the target.
#[derive(Clone)]
pub(crate) struct Signals(Vec<(libc::c_int, libc::sigaction)>);

impl Signals {
    /// Leave the signals to the process that is followed. One the caller
    /// chose to ignore stays ignored, for the target as well.
    pub(crate) fn hold() -> io::Result<Self> {
        LAST.store(0, Ordering::SeqCst);
        let mut before = Self(Vec::new());
        for signal in [libc::SIGINT, libc::SIGQUIT, libc::SIGTERM, libc::SIGHUP] {
            let mut old: libc::sigaction = unsafe { std::mem::zeroed() };
            if unsafe { libc::sigaction(signal, std::ptr::null(), &mut old) } != 0 {
                return Err(io::Error::last_os_error());
            }
            if old.sa_sigaction == libc::SIG_IGN {
                continue;
            }
            let mut action: libc::sigaction = unsafe { std::mem::zeroed() };
            action.sa_sigaction = arrived as *const () as usize;
            action.sa_flags = libc::SA_RESTART | libc::SA_SIGINFO;
            if unsafe { libc::sigaction(signal, &action, std::ptr::null_mut()) } != 0 {
                return Err(io::Error::last_os_error());
            }
            before.0.push((signal, old));
        }
        Ok(before)
    }

    pub(crate) fn restore(&self) {
        for (signal, action) in &self.0 {
            unsafe { libc::sigaction(*signal, action, std::ptr::null_mut()) };
        }
    }
}
