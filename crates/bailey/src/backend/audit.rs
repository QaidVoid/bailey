//! Audit backend.
//!
//! Runs the target while recording its filesystem and network access, producing
//! a [`Trace`] for reconciliation. The recording is done by the privileged
//! [`crate::backend::audit_helper`], so the main tool stays unprivileged.
//!
//! The target runs confined. Audit is the mode people reach for when they do not
//! yet know what a program does, which makes it exactly the wrong mode to run
//! unknown code with full authority. The policy is widened to an envelope that
//! lets a well-behaved program work, and the envelope is reported before the run
//! so it is inspectable rather than implicit.

use std::os::fd::AsRawFd;
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, SystemTime};

use crate::backend::audit_helper::{self, Recorder};
use crate::backend::audit_notify::Supervisor;
use crate::backend::enforce::{self, EnforceBackend, Exit, Outcome, RunHandle};
use crate::backend::meeting::Meeting;
use crate::backend::report::RunReport;
use crate::backend::{BackendError, Target};
use crate::event::{Observer, Trace};
use crate::policy::{Access, FsRule, Policy};
use crate::registry::Claim;

/// Which observer records an audit's trace.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, clap::ValueEnum)]
pub enum ObserverChoice {
    /// Start the eBPF helper; when it cannot run, record with the seccomp
    /// fallback and say so.
    #[default]
    Auto,
    /// The eBPF helper only. The audit fails when it cannot run.
    Ebpf,
    /// The seccomp notification fallback only. The helper is never started.
    Seccomp,
}

impl std::fmt::Display for ObserverChoice {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let name = match self {
            ObserverChoice::Auto => "auto",
            ObserverChoice::Ebpf => "ebpf",
            ObserverChoice::Seccomp => "seccomp",
        };
        f.write_str(name)
    }
}

/// Permissive-but-recording audit backend.
#[derive(Debug, Default)]
pub struct AuditBackend {
    /// Run the target with no confinement at all. An explicit opt-out for
    /// software the user already trusts.
    pub unconfined: bool,
    /// Which observer records the trace.
    pub observer: ObserverChoice,
    /// End the target once this long has passed since it was executed.
    pub timeout: Option<Duration>,
    /// The run's hold on its name in the registry.
    pub claim: Option<Arc<Claim>>,
}

impl AuditBackend {
    /// Run `target` while recording its access, returning how it ended and
    /// the recorded trace.
    pub fn run_and_record(
        &self,
        policy: &Policy,
        target: &Target,
    ) -> Result<(Exit, Trace), BackendError> {
        if self.unconfined {
            if self.observer == ObserverChoice::Seccomp {
                return Err(BackendError::Command(
                    "`--unconfined` needs the eBPF observer: the fallback \
                     records only the syscalls its own filter sees, and an \
                     unconfined run installs no filter"
                        .into(),
                ));
            }
            if self.timeout.is_some() {
                return Err(BackendError::Command(
                    "an unconfined audit takes no timeout, since nothing bounds \
                     what it would have to end"
                        .into(),
                ));
            }
            eprintln!(
                "bailey: warning: auditing without confinement; the target runs \
                 with your full authority"
            );
            return audit_helper::run_unconfined(target);
        }

        let envelope = envelope(policy, target);
        report_envelope(&envelope, policy);

        let backend = EnforceBackend {
            // The audit output is the point of the run; a layer summary on top
            // of it would bury the findings.
            summary: enforce::Summary::Quiet,
            timeout: self.timeout,
            claim: self.claim.clone(),
            ..EnforceBackend::default()
        };
        let warn = |error: &BackendError| {
            eprintln!(
                "bailey: warning: {error}; recording with the seccomp fallback observer \
                 instead. It is less complete than eBPF, and each observed open, exec and \
                 connect waits for bailey."
            );
        };
        let recorded = record(self.observer, backend, &envelope, target, warn)?;
        Ok((recorded.outcome.exit, recorded.trace))
    }
}

/// A run that has ended, and what it accessed.
pub(crate) struct Recorded {
    pub outcome: Outcome,
    pub report: RunReport,
    pub trace: Trace,
}

/// Run `target` in `backend` and record what it accesses.
///
/// Where the choice is left open and the eBPF helper cannot run, `falling_back`
/// is told why before the fallback records.
pub(crate) fn record(
    observer: ObserverChoice,
    backend: EnforceBackend,
    policy: &Policy,
    target: &Target,
    falling_back: impl FnOnce(&BackendError),
) -> Result<Recorded, BackendError> {
    let began = SystemTime::now();
    let mut recorded = observe(observer, backend, policy, target, falling_back)?;
    recorded.trace.began = Some(began);
    Ok(recorded)
}

fn observe(
    observer: ObserverChoice,
    mut backend: EnforceBackend,
    policy: &Policy,
    target: &Target,
    falling_back: impl FnOnce(&BackendError),
) -> Result<Recorded, BackendError> {
    // Watching a cgroup misses nothing, so a run gets one whether or not the
    // policy sets limits.
    backend.always_cgroup = true;
    let helper_error = match observer {
        ObserverChoice::Seccomp => None,
        ObserverChoice::Ebpf | ObserverChoice::Auto => match Recorder::start() {
            Ok(recorder) => return record_ebpf(recorder, backend, policy, target),
            Err(error) if observer == ObserverChoice::Ebpf => return Err(error),
            Err(error) => {
                falling_back(&error);
                Some(error)
            }
        },
    };
    record_seccomp(backend, policy, target).map_err(|error| match helper_error {
        _ if matches!(error, BackendError::NotExecuted(_)) => error,
        Some(helper_error) => BackendError::Command(format!(
            "both audit observers failed. The eBPF helper: {helper_error}. The seccomp \
             fallback: {error}"
        )),
        None => error,
    })
}

/// Have the helper watch the run from the execution of its target on.
fn record_ebpf(
    recorder: Recorder,
    mut backend: EnforceBackend,
    policy: &Policy,
    target: &Target,
) -> Result<Recorded, BackendError> {
    let (mut run, recorder) = recorder.watch(|meeting| {
        backend.meeting = Some(meeting);
        backend.spawn(policy, target)
    })?;
    if run.cgroup_id().is_none() {
        eprintln!(
            "bailey: warning: no cgroup for this run, so observation follows the \
             process tree; a process that is born and reaped between passes can \
             be missed. Run `bailey doctor` for why."
        );
    }
    let outcome = run.wait()?;
    Ok(finished(recorder.finish(), outcome, &run))
}

/// Have a supervisor thread answer the notifications of the target, whose
/// execution is the first of them.
fn record_seccomp(
    mut backend: EnforceBackend,
    policy: &Policy,
    target: &Target,
) -> Result<Recorded, BackendError> {
    let (ours, childs) = UnixStream::pair().map_err(BackendError::Io)?;
    let supervisor = Supervisor::start(ours);
    backend.meeting = Some(Meeting::Notified(childs.as_raw_fd()));
    let spawned = backend.spawn(policy, target);
    // The end of this connection is what ends the supervisor of a run that never
    // handed over its listener.
    drop(childs);
    let mut run = match spawned {
        Ok(run) => run,
        // A failure the supervisor recorded, such as an unreadable target under
        // a hardened ptrace policy, is the run's own verdict.
        Err(error) => {
            return Err(match supervisor.finish().failure {
                Some(failure) => BackendError::Command(failure),
                None => nested_or(error),
            });
        }
    };
    let outcome = run.wait()?;
    let observed = supervisor.finish();
    let mut trace = Trace::new(observed.events, observed.dropped);
    trace.observer = Observer::Seccomp;
    trace.loss = observed.loss;
    Ok(finished(trace, outcome, &run))
}

/// Add to `trace` the peaks of the run, and that a timeout cut it short.
fn finished(mut trace: Trace, outcome: Outcome, run: &RunHandle) -> Recorded {
    audit_helper::note_timeout(&mut trace, &outcome);
    trace.usage = Some(outcome.usage.clone());
    Recorded {
        report: run.report().clone(),
        outcome,
        trace,
    }
}

/// A spawn failure with `EBUSY` or `EINVAL` on the fallback path is the
/// nested audit: the inherited filter stack already carries a listener, and
/// the kernel answered the second install, or the exec that followed it,
/// with that errno. Both name the same cause to the user.
fn nested_or(error: BackendError) -> BackendError {
    match error {
        BackendError::Io(err) | BackendError::NotExecuted(err)
            if err
                .raw_os_error()
                .is_some_and(|errno| errno == libc::EBUSY || errno == libc::EINVAL) =>
        {
            BackendError::Command(
                "a seccomp listener already observes this process, and a \
                 fallback audit cannot run nested"
                    .into(),
            )
        }
        other => other,
    }
}

/// Widen `policy` enough for a target to run while being observed.
///
/// The widening is deliberately narrow: read access to the target's own
/// directory, which is what a program most often needs and most often lacks
/// before its profile exists. Network policy is untouched, so a target audited
/// under the default policy still cannot reach the network, and the attempt is
/// recorded rather than served.
fn envelope(policy: &Policy, target: &Target) -> Policy {
    let mut envelope = policy.clone();
    if let Some(dir) = target_dir(target) {
        envelope.filesystem.push(FsRule {
            path: dir,
            access: Access::READ,
            at: None,
        });
    }
    envelope
}

fn target_dir(target: &Target) -> Option<PathBuf> {
    std::path::absolute(&target.program)
        .ok()?
        .parent()
        .map(Path::to_path_buf)
}

fn report_envelope(envelope: &Policy, policy: &Policy) {
    if envelope.filesystem.len() > policy.filesystem.len() {
        eprintln!("bailey: audit envelope: policy plus read on the target's own directory");
    } else {
        eprintln!("bailey: audit envelope: the resolved policy, unchanged");
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::event::{AccessKind, Resource};
    use crate::test_support::skip;

    /// A trivial target that exits at once.
    fn target() -> Target {
        Target {
            program: PathBuf::from("/bin/true"),
            args: Vec::new(),
            cwd: None,
        }
    }

    /// The floor the CLI always layers under a target, from the `untrusted`
    /// profile: the system paths a dynamically linked binary resolves and
    /// loads through. Without them the exec itself is the first denial, not
    /// the run the audit observes.
    fn system_floor() -> Policy {
        let mut policy = Policy::default();
        for dir in ["/usr", "/lib", "/lib64", "/bin", "/sbin"] {
            policy.filesystem.push(FsRule {
                path: PathBuf::from(dir),
                access: Access::READ | Access::EXECUTE,
                at: None,
            });
        }
        policy
    }

    /// Install one allow-everything seccomp filter on this process, the way
    /// a service manager's `SystemCallFilter` entries and Flatpak leave
    /// several on a service. None of them is a listener.
    fn install_plain_filter() {
        unsafe {
            assert_eq!(
                libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0),
                0,
                "no_new_privs: {}",
                std::io::Error::last_os_error()
            );
            let instruction = libc::sock_filter {
                code: 0x06,
                jt: 0,
                jf: 0,
                k: 0x7fff_0000,
            };
            let program = libc::sock_fprog {
                len: 1,
                filter: &instruction as *const libc::sock_filter as *mut libc::sock_filter,
            };
            assert_eq!(
                libc::prctl(libc::PR_SET_SECCOMP, libc::SECCOMP_MODE_FILTER, &program),
                0,
                "seccomp filter: {}",
                std::io::Error::last_os_error()
            );
        }
    }

    /// A service may carry several plain seccomp filters before bailey is
    /// ever asked to audit it: systemd's `SystemCallFilter` and Flatpak
    /// leave them on a process, and none of them is a listener. None of
    /// that refuses a fallback audit; only an inherited listener does.
    #[test]
    fn a_fallback_audit_runs_over_inherited_plain_filters() {
        let _env = crate::test_support::env_lock();
        if !matches!(
            crate::backend::probe::fallback_status(),
            crate::backend::probe::FallbackStatus::Available
        ) {
            skip("the fallback observer is unavailable on this host");
            return;
        }
        // The installs only take on a fresh task: a filter installed in a
        // libtest worker thread does not reach `/proc/self/status` on every
        // kernel, and the target would inherit nothing. The fork makes the
        // inherited stack real.
        //
        // The child runs far more than a call or two, so no other thread may hold
        // the environment when it is made: the child would wait for it forever.
        let pid = unsafe { libc::fork() };
        assert!(pid >= 0, "fork failed: {}", std::io::Error::last_os_error());
        if pid == 0 {
            install_plain_filter();
            install_plain_filter();
            let policy = system_floor();
            let outcome = AuditBackend {
                unconfined: false,
                observer: ObserverChoice::Seccomp,
                timeout: None,
                claim: None,
            }
            .run_and_record(&policy, &target());
            match outcome {
                Ok((Exit { code: 0, .. }, _trace)) => unsafe { libc::_exit(0) },
                Ok((status, _)) => {
                    eprintln!("the audited target exited {}", status.code);
                    unsafe { libc::_exit(1) }
                }
                Err(err) => {
                    eprintln!("the fallback audit failed over the inherited stack: {err}");
                    unsafe { libc::_exit(2) }
                }
            }
        }
        let mut status = 0;
        let waited = unsafe { libc::waitpid(pid, &mut status, 0) };
        assert_eq!(
            waited,
            pid,
            "waitpid failed: {}",
            std::io::Error::last_os_error()
        );
        assert!(libc::WIFEXITED(status), "the forked child did not exit");
        match libc::WEXITSTATUS(status) {
            0 => {}
            1 => panic!("the audited target did not exit cleanly over plain inherited filters"),
            2 => panic!("the fallback audit was refused over plain inherited filters"),
            other => panic!("the forked child exited with unexpected code {other}"),
        }
    }

    /// The process that executes the target of an isolated run is a grandchild,
    /// in namespaces of its own.
    #[test]
    fn a_run_with_isolation_is_recorded() {
        let _env = crate::test_support::env_lock();
        let _window = crate::backend::audit_notify::SUPERVISE_LOCK.lock();
        let fallback = crate::backend::probe::fallback_status();
        if !matches!(fallback, crate::backend::probe::FallbackStatus::Available)
            || !crate::backend::isolation::available()
        {
            skip("needs the fallback observer and user namespaces");
            return;
        }
        let backend = EnforceBackend {
            isolate: true,
            summary: enforce::Summary::Quiet,
            ..EnforceBackend::default()
        };
        let target = Target {
            program: PathBuf::from("/bin/sh"),
            args: vec!["-c".into(), "exec /bin/cat /etc/no-such-file".into()],
            cwd: None,
        };
        let home = tempfile::tempdir().unwrap();
        let mut policy = system_floor();
        policy.home = Some(home.path().into());
        let recorded = record(ObserverChoice::Seccomp, backend, &policy, &target, |_| {});
        let recorded = recorded.unwrap();
        assert_eq!(recorded.outcome.exit.code, 1);
        assert_eq!((recorded.trace.dropped, &recorded.trace.loss), (0, &None));
        let accessed = |kind, path: &str| {
            let events = &recorded.trace.events;
            events.iter().any(|event| {
                event.kind == kind && event.resource == Resource::Path(PathBuf::from(path))
            })
        };
        assert_eq!(recorded.trace.events[0].kind, AccessKind::Execute);
        assert!(accessed(AccessKind::Execute, "/bin/sh"));
        assert!(accessed(AccessKind::Execute, "/bin/cat"));
        assert!(accessed(AccessKind::Read, "/etc/no-such-file"));
    }

    /// Every observer path through `run_and_record` returns a trace whose
    /// usage is `Some`, measured or explained. A second observer added later
    /// (the unprivileged fallback's seccomp notification) must go through the
    /// same funnel, or this fails.
    #[test]
    fn every_observer_path_records_a_usage() {
        if !matches!(
            crate::backend::probe::probe(true).helper,
            crate::backend::probe::HelperStatus::Ready(_)
        ) {
            skip("no audit helper configured");
            return;
        }

        let policy = system_floor();
        let (unconfined, trace) = AuditBackend {
            unconfined: true,
            observer: ObserverChoice::Auto,
            timeout: None,
            claim: None,
        }
        .run_and_record(&policy, &target())
        .expect("an unconfined run of /bin/true");
        assert_eq!(unconfined.code, 0);
        let usage = trace.usage.expect("the unconfined path records a usage");
        assert_eq!(usage.memory_peak_bytes, None);
        assert!(
            usage
                .unmeasured
                .iter()
                .all(|reason| reason.contains("unconfined run, no cgroup"))
        );

        let (_, trace) = AuditBackend::default()
            .run_and_record(&policy, &target())
            .expect("a confined run of /bin/true");
        let usage = trace
            .usage
            .expect("the confined observer path records a usage");
        // Measured where the cgroup carried the peaks, explained where it did
        // not; never absent.
        assert!(
            usage.memory_peak_bytes.is_some() || !usage.unmeasured.is_empty(),
            "each peak is either measured or explained: {usage:?}"
        );
    }
}
