//! The first process of an environment, which every session joins through.
//!
//! It is bailey, executed afresh with an empty environment, so it holds nothing
//! of its caller. Its memory belongs to the environment's own user namespace,
//! where no session has a capability, which lets it close itself to all of them
//! and still be joined by the user outside.

use std::ffi::OsString;
use std::fs::{self, File};
use std::io;
use std::os::fd::{FromRawFd, OwnedFd, RawFd};
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::Duration;

use nix::sys::signal::SigmaskHow::SIG_BLOCK;
use nix::sys::signal::{SigSet, Signal};

use super::mapping;
use crate::backend::enforce::{drop_capabilities, environment_seccomp_program, send_setup_error};
use crate::backend::idmap::{Ids, Range};
use crate::backend::isolation;
use crate::backend::privileges::Capability;
use crate::registry::try_flock;

/// The argument that makes bailey the holder of an environment.
const ARGUMENT: &str = "--hold-environment";

/// How long the holder may take to see that it is alone, when no session told
/// it with a `SIGCHLD`.
const RECOUNT: Duration = Duration::from_secs(1);

/// What a holder is given.
pub(crate) struct Holding {
    /// The root to enter, which the holder is executed in: its arguments can be
    /// read by every session.
    pub staging: PathBuf,
    /// Where to send the handles sessions are joined through.
    pub handoff: RawFd,
    /// Where to say why the setup failed.
    pub errors: RawFd,
    /// The environment's lock, kept open for as long as the holder lives.
    pub lock: RawFd,
    /// What is locked to leave.
    pub entry: RawFd,
}

/// What the holder needs to begin with: mounting its root, and writing maps in an
/// environment for containers.
pub(crate) fn capabilities() -> &'static [Capability] {
    match Range::entered() {
        Some(_) => &[Capability::SysAdmin, Capability::Setuid, Capability::Setgid],
        None => &[Capability::SysAdmin],
    }
}

/// Become the holder. Returns only when bailey could not be executed again.
pub(crate) fn execute(holding: &Holding) -> io::Error {
    let passed = [holding.handoff, holding.errors, holding.lock, holding.entry];
    for fd in passed {
        if unsafe { libc::fcntl(fd, libc::F_SETFD, 0) } != 0 {
            return io::Error::last_os_error();
        }
    }
    Command::new("/proc/self/exe")
        .arg0("bailey")
        .arg(ARGUMENT)
        .current_dir(&holding.staging)
        .args(passed.map(|fd| fd.to_string()))
        .args(Range::entered().into_iter().flat_map(numbers))
        .env_clear()
        .exec()
}

fn numbers(range: Range) -> [String; 4] {
    let Range { uids, gids } = range;
    [uids.first, uids.count, gids.first, gids.count].map(|number| number.to_string())
}

/// Run as the holder if this process was executed to be one.
pub(crate) fn run_if_asked() {
    let mut arguments = std::env::args_os().skip(1);
    if arguments.next().is_none_or(|first| first != ARGUMENT) {
        return;
    }
    let Some((holding, range)) = parse(arguments) else {
        eprintln!("bailey: {ARGUMENT} is not for use from outside bailey");
        std::process::exit(2);
    };
    let Err(error) = hold(&holding, range);
    send_setup_error(holding.errors, &error);
    std::process::exit(1);
}

fn parse(mut arguments: impl Iterator<Item = OsString>) -> Option<(Holding, Option<Range>)> {
    let mut fd = || arguments.next()?.to_str()?.parse::<RawFd>().ok();
    let holding = Holding {
        staging: ".".into(),
        handoff: fd()?,
        errors: fd()?,
        lock: fd()?,
        entry: fd()?,
    };
    let numbers = arguments.map(|word| word.to_str()?.parse().ok());
    let range = match numbers.collect::<Option<Vec<u32>>>()?.as_slice() {
        [] => None,
        &[uid, uids, gid, gids] => Some(Range {
            uids: Ids {
                first: uid,
                count: uids,
            },
            gids: Ids {
                first: gid,
                count: gids,
            },
        }),
        _ => return None,
    };
    (unsafe { libc::getpid() } == 1).then_some((holding, range))
}

fn hold(holding: &Holding, range: Option<Range>) -> io::Result<std::convert::Infallible> {
    if unsafe { libc::prctl(libc::PR_SET_DUMPABLE, 0, 0, 0, 0) } != 0 {
        return Err(io::Error::last_os_error());
    }
    let step = |what: &'static str| move |error| io::Error::other(format!("{what}: {error}"));
    super::silence()?;
    isolation::switch_root(&holding.staging, Path::new("/")).map_err(step("entering the root"))?;
    isolation::close_root().map_err(step("closing the root"))?;
    let filter = environment_seccomp_program().map_err(io::Error::other)?;
    seccompiler::apply_filter(&filter).map_err(io::Error::other)?;
    let mut service = range
        .map(mapping::start)
        .transpose()
        .map_err(step("mapping ids for containers"))?;
    drop_capabilities(false)?;

    let mut ended = SigSet::empty();
    ended.add(Signal::SIGCHLD);
    ended.thread_swap_mask(SIG_BLOCK)?;
    let handoff = unsafe { OwnedFd::from_raw_fd(holding.handoff) };
    isolation::hand_over(handoff, std::process::id())?;
    drop(unsafe { OwnedFd::from_raw_fd(holding.errors) });
    let entry = unsafe { File::from_raw_fd(holding.entry) };
    loop {
        wait_for(&ended, RECOUNT);
        loop {
            let ended = unsafe { libc::waitpid(-1, std::ptr::null_mut(), libc::WNOHANG) };
            if ended <= 0 {
                break;
            }
            service = service.filter(|service| *service != ended);
        }
        if !alone(service) || !try_flock(&entry, libc::LOCK_EX)? {
            continue;
        }
        if alone(service) {
            std::process::exit(0);
        }
        try_flock(&entry, libc::LOCK_UN)?;
    }
}

/// Wait until one of `signals` arrives or `limit` is over.
fn wait_for(signals: &SigSet, limit: Duration) {
    let limit = libc::timespec {
        tv_sec: limit.as_secs() as libc::time_t,
        tv_nsec: 0,
    };
    unsafe { libc::sigtimedwait(signals.as_ref(), std::ptr::null_mut(), &limit) };
}

/// Whether this is the only process of its namespace, but for the `service` that
/// maps ids.
fn alone(service: Option<libc::pid_t>) -> bool {
    let Ok(entries) = fs::read_dir("/proc") else {
        return false;
    };
    let is_process = |name: &OsString| {
        let name = name.as_encoded_bytes();
        name.iter().all(u8::is_ascii_digit)
    };
    entries
        .filter(|entry| match entry {
            Ok(entry) => is_process(&entry.file_name()),
            Err(_) => true,
        })
        .count()
        == 1 + usize::from(service.is_some())
}
