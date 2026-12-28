//! Client for the privileged audit helper.
//!
//! The main tool stays unprivileged: it runs the target itself, under the
//! enforcement backend, and drives the `bailey-bpf-helper` process, which is the
//! only component that needs `CAP_BPF` and `CAP_PERFMON`.
//!
//! The order of the handshake is what makes the trace complete. The target is
//! spawned stopped, its PID is handed to the helper, and only once the helper
//! acknowledges that observation is in place is the target allowed to run. A
//! target released before then would do its most interesting work, loading its
//! libraries, unobserved.
//!
//! The helper is accepted only from the fixed paths in
//! [`crate::backend::probe::HELPER_PATHS`], root-owned and not group or world
//! writable. `PATH`, the binary's directory, and the environment are never
//! consulted.

use std::ffi::OsStr;
use std::io::{self, BufReader, Read, Write};
use std::mem::size_of;
use std::net::{Ipv4Addr, Ipv6Addr};
use std::os::fd::AsRawFd;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Child, ChildStdout, Command, Stdio};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use bailey_common::{
    ACK, AccessRecord, FAMILY_INET, FAMILY_INET6, FRAME_RECORD, FRAME_SUMMARY, HELLO, KIND_BIND,
    KIND_CONNECT, KIND_EXECUTE, NO_CGROUP, PROTOCOL_VERSION,
};

use crate::backend::enforce::{Exit, Outcome, Reach, RunHandle, describe_duration};
use crate::backend::pidfd::{Bounded, PidFd};
use crate::backend::probe::{HELPER_INSTALL_PATH, HelperCandidate};
use crate::backend::{BackendError, Target};
use crate::event::{AccessEvent, AccessKind, Resolution, Resource, Trace, Usage};
use crate::launch::signals;

/// Maximum number of events retained, to bound memory for chatty targets.
pub(crate) const MAX_EVENTS: usize = 200_000;

/// How long to wait for the target to stop before exec, for the helper to
/// acknowledge the scope, and for it to hand over the rest of the trace.
const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);

/// Name of the helper binary.
const HELPER_BIN: &str = "bailey-bpf-helper";

/// A running helper, ready to be told which process to observe.
pub struct Recorder {
    process: Child,
    handle: PidFd,
    stdin: Option<std::process::ChildStdin>,
    stdout: Option<ChildStdout>,
    reader: Option<JoinHandle<(Trace, bool)>>,
}

impl Drop for Recorder {
    fn drop(&mut self) {
        let _ = self.process.kill();
        let _ = self.process.wait();
    }
}

impl Recorder {
    /// Start the helper and wait for it to report its programs attached.
    pub fn start() -> Result<Self, BackendError> {
        let helper_path = locate_helper()?;

        let mut process = Command::new(&helper_path)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            // What a terminal sends the target is not for the observer, which
            // ends when its input does.
            .process_group(0)
            .spawn()
            .map_err(|err| {
                BackendError::Unsupported(format!(
                    "could not start audit helper `{}`: {err}",
                    helper_path.display()
                ))
            })?;

        let handle = PidFd::of_child(&mut process).map_err(BackendError::Io)?;
        let stdin = process.stdin.take();
        let stdout = process.stdout.take().expect("piped stdout");
        let mut recorder = Self {
            process,
            handle,
            stdin,
            stdout: Some(stdout),
            reader: None,
        };

        let mut hello = [0u8; 2];
        let deadline = Instant::now() + HANDSHAKE_TIMEOUT;
        if let Err(error) = recorder.read_by(&mut hello, deadline) {
            if error.kind() == io::ErrorKind::TimedOut {
                return Err(BackendError::Unsupported(format!(
                    "audit helper did not start: {error}"
                )));
            }
            let _ = recorder.handle.wait_exit(Some(deadline));
            return Err(BackendError::Unsupported(
                "audit helper did not start; it needs CAP_BPF and CAP_PERFMON \
                 (grant them with `setcap cap_bpf,cap_perfmon+ep`, or run under a \
                 privileged shell). Its own error is above."
                    .into(),
            ));
        }
        if hello[0] != HELLO {
            return Err(BackendError::Unsupported(
                "audit helper sent an unrecognised greeting".into(),
            ));
        }
        if hello[1] != PROTOCOL_VERSION {
            return Err(BackendError::Unsupported(format!(
                "audit helper speaks protocol version {}, this build speaks {}; \
                 rebuild the helper",
                hello[1], PROTOCOL_VERSION
            )));
        }

        Ok(recorder)
    }

    fn read_by(&mut self, buf: &mut [u8], deadline: Instant) -> io::Result<()> {
        let stdout = self.stdout.as_mut().expect("nothing reads the trace yet");
        Bounded::new(stdout, &self.handle, deadline)?.read_exact(buf)
    }

    /// Take the trace off the helper's hands from now on, since it stops
    /// observing while what it sends has no room.
    fn read_trace(&mut self) {
        let Some(mut stdout) = self.stdout.take() else {
            return;
        };
        self.reader = Some(std::thread::spawn(move || {
            set_blocking(&stdout);
            read_frames(&mut BufReader::new(&mut stdout))
        }));
    }

    /// Tell the helper what to observe, and wait for it to confirm.
    ///
    /// A cgroup id scopes observation exactly, since membership is inherited at
    /// fork; without one the helper follows the process tree, which cannot see a
    /// process that is born and reaped between two passes.
    pub fn observe(&mut self, pid: u32, cgroup: u64) -> Result<(), BackendError> {
        let mut scope = [0u8; 12];
        scope[..4].copy_from_slice(&pid.to_le_bytes());
        scope[4..].copy_from_slice(&cgroup.to_le_bytes());
        let stdin = self.stdin.as_mut().expect("the helper is not stopped yet");
        stdin.write_all(&scope).map_err(BackendError::Io)?;
        stdin.flush().map_err(BackendError::Io)?;

        let mut ack = [0u8; 1];
        let deadline = Instant::now() + HANDSHAKE_TIMEOUT;
        self.read_by(&mut ack, deadline).map_err(|error| {
            BackendError::Unsupported(format!(
                "audit helper did not confirm the observation scope: {error}"
            ))
        })?;
        if ack[0] != ACK {
            return Err(BackendError::Unsupported(
                "audit helper sent an unrecognised acknowledgement".into(),
            ));
        }
        self.read_trace();
        Ok(())
    }

    /// Stop recording and collect the trace. A helper that does not hand it all
    /// over in time is killed, and the trace says that its end is missing.
    pub fn finish(mut self) -> Trace {
        // Closing stdin is the stop signal; the helper drains, writes its
        // summary, and exits.
        drop(self.stdin.take());
        self.read_trace();
        let deadline = Instant::now() + HANDSHAKE_TIMEOUT;
        let ended = self.handle.reap_by(&mut self.process, deadline);
        let read = self.reader.take().and_then(|reader| reader.join().ok());
        let (mut trace, complete) = read.unwrap_or_else(|| (Trace::new(Vec::new(), 0), false));
        if !complete || ended.is_err() {
            lose(
                &mut trace,
                "the audit helper did not hand over the end of the trace".into(),
            );
        }
        trace
    }
}

/// Run a held target under observation, returning how it ended with the trace.
///
/// The target arrives stopped before exec. It is released only after the helper
/// confirms it is watching. The trace carries the run's peaks and says when a
/// timeout cut it short.
pub fn record(mut recorder: Recorder, mut run: RunHandle) -> Result<(Exit, Trace), BackendError> {
    let pid = run.pid();
    let cgroup = run.cgroup_id().unwrap_or(NO_CGROUP);
    if cgroup == NO_CGROUP {
        eprintln!(
            "bailey: warning: no cgroup for this run, so observation follows the \
             process tree; a process that is born and reaped between passes can \
             be missed. Run `bailey doctor` for why."
        );
    }
    let released = wait_for_stop(pid)
        .and_then(|()| recorder.observe(pid, cgroup))
        .and_then(|()| resume(pid));
    if let Err(error) = released {
        let _ = run.kill();
        let _ = run.wait();
        return Err(error);
    }
    let outcome = run.wait()?;
    let mut trace = recorder.finish();
    note_timeout(&mut trace, &outcome);
    trace.usage = Some(outcome.usage);
    Ok((outcome.exit, trace))
}

/// Record a timeout as a loss of the trace, beside any the observer reported.
pub(crate) fn note_timeout(trace: &mut Trace, outcome: &Outcome) {
    let Some(timeout) = outcome.exit.timed_out else {
        return;
    };
    let mut cut = format!(
        "the run was ended by its timeout of {}, so nothing after that was recorded",
        describe_duration(timeout)
    );
    if let Some(Reach::Target(reason)) = &outcome.timeout_reach {
        cut.push_str(&format!(
            "; the timeout reached the target process only, so processes it started may \
             survive: {reason}"
        ));
    }
    lose(trace, cut);
}

/// Add `what` to what the trace says it is missing.
fn lose(trace: &mut Trace, what: String) {
    trace.loss = Some(match trace.loss.take() {
        Some(loss) => format!("{loss}; {what}"),
        None => what,
    });
}

/// Wait for the target to reach its pre-exec stop.
fn wait_for_stop(pid: u32) -> Result<(), BackendError> {
    let deadline = Instant::now() + HANDSHAKE_TIMEOUT;
    loop {
        let mut status: libc::c_int = 0;
        let result = unsafe {
            libc::waitpid(
                pid as libc::pid_t,
                &mut status,
                libc::WUNTRACED | libc::WNOHANG,
            )
        };
        if result > 0 && libc::WIFSTOPPED(status) {
            return Ok(());
        }
        if result > 0 {
            return Err(BackendError::Unsupported(
                "the target exited before it could be observed".into(),
            ));
        }
        if Instant::now() > deadline {
            let _ = unsafe { libc::kill(pid as libc::pid_t, libc::SIGKILL) };
            return Err(BackendError::Unsupported(
                "the target did not stop for observation within the timeout".into(),
            ));
        }
        std::thread::sleep(Duration::from_millis(1));
    }
}

/// Release the target, and stop tracing it.
///
/// The target was stopped by the exec trap of its own `PTRACE_TRACEME`, so
/// detaching is what lets it run; it then executes with no tracer attached.
fn resume(pid: u32) -> Result<(), BackendError> {
    let result = unsafe {
        libc::ptrace(
            libc::PTRACE_DETACH,
            pid as libc::pid_t,
            std::ptr::null_mut::<libc::c_void>(),
            std::ptr::null_mut::<libc::c_void>(),
        )
    };
    if result != 0 {
        return Err(BackendError::Io(std::io::Error::last_os_error()));
    }
    Ok(())
}

/// Have reads from `stream` wait again, after a bounded one.
fn set_blocking(stream: &ChildStdout) {
    let fd = stream.as_raw_fd();
    unsafe {
        let flags = libc::fcntl(fd, libc::F_GETFL);
        libc::fcntl(fd, libc::F_SETFL, flags & !libc::O_NONBLOCK);
    }
}

/// Read the helper's framed stream into a trace, and say whether it reached the
/// summary the helper ends with.
fn read_frames(stream: &mut impl Read) -> (Trace, bool) {
    let mut complete = false;
    let mut events = Vec::new();
    let mut dropped = 0u64;
    let mut record_buf = vec![0u8; size_of::<AccessRecord>()];
    let mut tag = [0u8; 1];

    while stream.read_exact(&mut tag).is_ok() {
        match tag[0] {
            FRAME_RECORD => {
                if stream.read_exact(&mut record_buf).is_err() {
                    break;
                }
                if events.len() >= MAX_EVENTS {
                    dropped += 1;
                    continue;
                }
                // Read rather than cast: the buffer is a `Vec<u8>`, whose
                // alignment is one, and casting asserts the record's own.
                let record: AccessRecord = bytemuck::pod_read_unaligned(&record_buf);
                match usize::from(record.path_len) + 1 >= record.path.len() {
                    true => dropped += 1,
                    false => events.extend(to_events(&record)),
                }
            }
            FRAME_SUMMARY => {
                let mut lost = [0u8; 8];
                if stream.read_exact(&mut lost).is_err() {
                    break;
                }
                dropped += u64::from_le_bytes(lost);
                complete = true;
            }
            _ => break,
        }
    }

    (Trace::new(events, dropped), complete)
}

fn locate_helper() -> Result<PathBuf, BackendError> {
    crate::backend::probe::locate_helper().ok_or_else(|| {
        BackendError::Unsupported(no_helper_error(&crate::backend::probe::helper_candidates()))
    })
}

/// Why no helper was accepted, naming each fixed path and its refusal.
pub(crate) fn no_helper_error(candidates: &[HelperCandidate]) -> String {
    let refusals = candidates
        .iter()
        .filter_map(|candidate| {
            let reason = candidate.check.reason()?;
            Some(format!("{} {reason}", candidate.path.display()))
        })
        .collect::<Vec<_>>()
        .join(", ");
    format!(
        "no trusted `{HELPER_BIN}`: {refusals}. Build it with `cargo build --release \
         -p bailey-bpf-helper`, install it as root with `install -m 0755 \
         target/release/bailey-bpf-helper {HELPER_INSTALL_PATH}`, then grant it \
         capabilities with `setcap cap_bpf,cap_perfmon+ep {HELPER_INSTALL_PATH}`"
    )
}

fn to_events(record: &AccessRecord) -> Vec<AccessEvent> {
    let kinds = match record.kind {
        KIND_EXECUTE => vec![AccessKind::Execute],
        KIND_CONNECT => vec![AccessKind::Connect],
        KIND_BIND => vec![AccessKind::Bind],
        _ => AccessKind::of_open(record.flags as i32),
    };

    let (resource, resolution) = match record.kind {
        KIND_CONNECT | KIND_BIND => {
            let host = match record.family {
                FAMILY_INET => {
                    let mut octets = [0u8; 4];
                    octets.copy_from_slice(&record.addr[..4]);
                    Some(Ipv4Addr::from(octets).to_string())
                }
                FAMILY_INET6 => Some(Ipv6Addr::from(record.addr).to_string()),
                _ => None,
            };
            (
                Resource::Net {
                    host,
                    port: record.port,
                },
                Resolution::NotApplicable,
            )
        }
        _ => {
            let len = (record.path_len as usize).min(record.path.len());
            let path = PathBuf::from(OsStr::from_bytes(&record.path[..len]));
            if path.is_absolute() {
                (Resource::Path(path), Resolution::Absolute)
            } else {
                match resolve_relative(record.pid, record.dirfd, &path) {
                    Some(absolute) => (Resource::Path(absolute), Resolution::Userspace),
                    None => (Resource::Path(path), Resolution::Unresolved),
                }
            }
        }
    };

    kinds
        .into_iter()
        .map(|kind| AccessEvent {
            kind,
            resource: resource.clone(),
            pid: record.pid,
            timestamp_ns: record.timestamp_ns,
            resolution,
        })
        .collect()
}

/// Resolve a relative path against the accessing process's directory.
///
/// This is racy by nature: the process may have moved on, or exited, before the
/// link can be read. An event that cannot be resolved says so rather than being
/// compared against policy paths as though it were absolute.
fn resolve_relative(pid: u32, dirfd: i32, path: &Path) -> Option<PathBuf> {
    let base = if dirfd == bailey_common::AT_FDCWD {
        PathBuf::from(format!("/proc/{pid}/cwd"))
    } else {
        PathBuf::from(format!("/proc/{pid}/fd/{dirfd}"))
    };
    let base = std::fs::read_link(base).ok()?;
    Some(base.join(path))
}

/// Run `target` under observation via the privileged helper, without
/// confinement. Kept for callers that explicitly opt out of the audit envelope.
pub fn run_unconfined(target: &Target) -> Result<(Exit, Trace), BackendError> {
    let mut recorder = Recorder::start()?;

    let mut command = Command::new(&target.program);
    command.args(&target.args);
    if let Some(cwd) = &target.cwd {
        command.current_dir(cwd);
    }
    // Safety: single-threaded at this point, and the closure only raises a
    // signal on itself.
    unsafe {
        command.pre_exec(|| {
            libc::ptrace(
                libc::PTRACE_TRACEME,
                0,
                std::ptr::null_mut::<libc::c_void>(),
                std::ptr::null_mut::<libc::c_void>(),
            );
            Ok(())
        });
    }

    let mut child = command.spawn().map_err(BackendError::starting)?;
    let handle = PidFd::of_child(&mut child).map_err(BackendError::Io)?;
    let pid = child.id();
    // An unconfined run has no cgroup of its own to scope to.
    let released = wait_for_stop(pid)
        .and_then(|()| recorder.observe(pid, NO_CGROUP))
        .and_then(|()| resume(pid));
    if let Err(error) = released {
        let _ = handle.signal(libc::SIGKILL);
        let _ = child.wait();
        return Err(error);
    }
    let status = {
        let _following = signals::follow(&handle);
        child.wait().map_err(BackendError::Io)?
    };
    let mut trace = recorder.finish();
    // An unconfined run has no cgroup of its own, so there are no peaks to
    // read, and the trace says so rather than leaving them absent silently.
    trace.usage = Some(Usage {
        memory_peak_bytes: None,
        tasks_peak: None,
        unmeasured: vec![
            "memory: unconfined run, no cgroup".to_owned(),
            "tasks: unconfined run, no cgroup".to_owned(),
        ],
    });
    Ok((Exit::of(status), trace))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::backend::enforce::EnforceBackend;
    use crate::backend::probe::{HELPER_PATHS, HelperCheck};

    /// A recorder whose helper is a shell script.
    fn recorder(script: &str) -> Recorder {
        let mut process = Command::new("sh")
            .args(["-c", script])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .unwrap();
        Recorder {
            handle: PidFd::of_child(&mut process).unwrap(),
            stdin: process.stdin.take(),
            stdout: process.stdout.take(),
            reader: None,
            process,
        }
    }

    #[test]
    fn a_target_whose_observer_fails_is_ended() {
        let backend = EnforceBackend {
            stop_before_exec: true,
            summary: crate::backend::enforce::Summary::Quiet,
            ..EnforceBackend::default()
        };
        let target = Target {
            program: "/bin/sleep".into(),
            args: vec!["60".into()],
            cwd: None,
        };
        let mut policy = crate::policy::Policy::default();
        for dir in ["/usr", "/bin", "/lib", "/lib64"] {
            policy.filesystem.push(crate::policy::FsRule {
                path: dir.into(),
                access: crate::policy::Access::READ | crate::policy::Access::EXECUTE,
                at: None,
            });
        }
        let run = backend.spawn(&policy, &target).unwrap();
        let pid = run.pid();
        assert!(record(recorder("printf wrong"), run).is_err());
        assert!(!Path::new(&format!("/proc/{pid}")).exists());
    }

    /// The kernel cuts a path that does not fit its record, and a cut path names
    /// another file.
    #[test]
    fn a_path_cut_short_counts_as_dropped() {
        let record = |length: usize| {
            let mut record = AccessRecord::empty();
            record.path[..length].fill(b'/');
            record.path_len = length as u16;
            record.flags = libc::O_RDWR as u32;
            let mut frame = vec![FRAME_RECORD];
            frame.extend(bytemuck::bytes_of(&record));
            frame
        };
        let mut stream = [record(9), record(bailey_common::PATH_LEN - 1)].concat();
        stream.push(FRAME_SUMMARY);
        stream.extend(0u64.to_le_bytes());
        let (trace, complete) = read_frames(&mut stream.as_slice());
        assert!(complete);
        assert_eq!(trace.dropped, 1);
        let kinds: Vec<_> = trace.events.iter().map(|event| event.kind).collect();
        assert_eq!(kinds, [AccessKind::Read, AccessKind::Write]);
    }

    /// A pipe holds a small part of a busy trace, and a helper that waits for
    /// room in it observes nothing.
    #[test]
    fn a_trace_is_read_while_the_target_runs() {
        let dir = tempfile::tempdir().unwrap();
        let sent = dir.path().join("sent");
        let frame = 1 + size_of::<AccessRecord>();
        let script = format!(
            "head -c 12 > /dev/null; printf '\\{ACK:03o}'; \
             head -c {} /dev/zero | tr '\\0' '\\{FRAME_RECORD:03o}'; : > {}; cat",
            2000 * frame,
            sent.display()
        );
        let mut recorder = recorder(&script);
        recorder.observe(1, NO_CGROUP).unwrap();
        let deadline = Instant::now() + HANDSHAKE_TIMEOUT;
        while !sent.exists() {
            assert!(Instant::now() < deadline, "the helper waits for a reader");
            std::thread::sleep(Duration::from_millis(5));
        }
        let trace = recorder.finish();
        assert_eq!(trace.events.len() as u64 + trace.dropped, 2000);
    }

    #[test]
    fn a_recorder_that_hangs_at_the_end_is_ended_and_the_loss_noted() {
        let started = Instant::now();
        let trace = recorder("exec sleep 60").finish();
        assert!(started.elapsed() < HANDSHAKE_TIMEOUT * 2);
        assert!(trace.loss.unwrap().contains("end of the trace"));
    }

    #[test]
    fn a_recorder_that_dies_before_its_summary_leaves_a_noted_loss() {
        let cut = recorder("exit 17").finish();
        assert!(cut.loss.unwrap().contains("end of the trace"));
        let whole = recorder(&format!(
            "printf '\\{FRAME_SUMMARY:03o}\\0\\0\\0\\0\\0\\0\\0\\0'"
        ));
        assert_eq!(whole.finish().loss, None);
    }

    #[test]
    fn the_no_helper_error_names_both_paths_and_why() {
        let candidates = [
            HelperCandidate {
                path: PathBuf::from(HELPER_PATHS[0]),
                check: HelperCheck::Absent,
            },
            HelperCandidate {
                path: PathBuf::from(HELPER_PATHS[1]),
                check: HelperCheck::Refused("is group or world writable".into()),
            },
        ];
        let message = no_helper_error(&candidates);
        assert!(
            message.contains("/usr/local/bin/bailey-bpf-helper does not exist"),
            "{message}"
        );
        assert!(
            message.contains("/usr/bin/bailey-bpf-helper is group or world writable"),
            "{message}"
        );
    }
}
