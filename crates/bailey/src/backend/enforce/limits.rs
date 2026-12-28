//! Resource limits, by cgroup where there is one and by rlimit where there is not.

use std::io;
use std::os::fd::{AsRawFd, OwnedFd};
use std::path::{Path, PathBuf};
use std::time::Duration;

use crate::backend::report::RunReport;
use crate::backend::{cgroup, random_suffix};
use crate::event::Usage;
use crate::policy::ResourceLimits;

/// Lower the caller's own rlimit to the policy's ceiling, never raise it.
///
/// An unprivileged process cannot raise a hard limit, so a policy asking for
/// more than the caller has would fail in the child and refuse the run for
/// nothing. Taking the minimum of the two means the target is always bounded
/// by at most the policy's number, and never granted anything the caller
/// could not already do. The soft limit stays where it was when that was
/// already lower, rather than being lifted to the policy's number, which
/// keeps programs using `select()` from being handed descriptors above 1024
/// they never asked for.
macro_rules! lower_rlimit {
    ($resource:expr, $ceiling:expr) => {{
        let ceiling = $ceiling as libc::rlim_t;
        let mut current = libc::rlimit {
            rlim_cur: 0,
            rlim_max: 0,
        };
        if unsafe { libc::getrlimit($resource, &mut current) } != 0 {
            return Err(io::Error::last_os_error());
        }
        let limit = libc::rlimit {
            rlim_cur: current.rlim_cur.min(ceiling),
            rlim_max: current.rlim_max.min(ceiling),
        };
        if unsafe { libc::setrlimit($resource, &limit) } != 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    }};
}

/// Bound the number of processes with `RLIMIT_NPROC`, standing in for the
/// cgroup's `pids.max` where no cgroup was delegated.
///
/// The count behind this limit is kept per user within a user namespace, so it
/// only means the policy's number on a run that made one: there the count
/// begins at the target, and every process it goes on to start is charged to
/// it. On a run that stayed in the caller's namespace the same number would
/// count every process the caller already owns, which is why this is not set
/// there at all.
///
/// The soft and hard limit are both set, since a process may raise its own
/// soft limit as far as the hard one.
pub(crate) fn set_process_limit(max: u64) -> io::Result<()> {
    lower_rlimit!(libc::RLIMIT_NPROC, max)
}

/// Caps the size of any single file the target writes.
///
/// Both the soft and hard limit are set. Leaving the hard limit alone would
/// leave the soft one advisory, since a process may raise its own soft limit
/// up to the hard one, and the target is exactly the party being restrained.
///
/// Exceeding it raises SIGXFSZ, and a write past the limit fails with EFBIG
/// for a process that handles or ignores the signal.
pub(crate) fn set_file_size_limit(bytes: u64) -> io::Result<()> {
    lower_rlimit!(libc::RLIMIT_FSIZE, bytes)
}

/// `RLIMIT_NOFILE`: the largest descriptor number a process may newly open.
/// Inherited descriptors above it stay open, which is how the kernel defines
/// the limit, not something bailey chooses.
pub(crate) fn set_open_files_limit(count: u64) -> io::Result<()> {
    lower_rlimit!(libc::RLIMIT_NOFILE, count)
}

/// `RLIMIT_AS`: what a process may map, which is not what it may keep
/// resident. Applied only as the opt-in stand-in for a memory limit no cgroup
/// could carry, and reported as exactly that.
pub(crate) fn set_address_space_limit(bytes: u64) -> io::Result<()> {
    lower_rlimit!(libc::RLIMIT_AS, bytes)
}

/// The per-process address-space fallback is a stand-in for `memory` where no
/// cgroup could carry it, so it applies only when a memory limit is set and
/// the run got no cgroup. A cgroup's `memory.max` is the sound answer where
/// one exists, and layering an address-space bound on top would only add the
/// large-reservation breakage.
pub(crate) fn address_space_fallback(resources: &ResourceLimits, cgroup: bool) -> Option<u64> {
    resources
        .address_space_bytes
        .filter(|_| resources.memory_bytes.is_some() && !cgroup)
}

/// Applies cgroup v2 resource limits for the duration of a run and removes the
/// cgroup when dropped. All operations are best-effort: on a system without a
/// writable delegated cgroup the limits are skipped with a warning rather than
/// failing the run.
///
/// The cgroup is created before the target is spawned; the target joins it
/// itself from `pre_exec`, so membership is inherited by everything it forks.
pub(crate) struct CgroupGuard {
    /// The directory of a cgroup that belongs to the caller, which is left in
    /// place. `dir` then names it through this descriptor.
    lent: Option<OwnedFd>,
    dir: Option<PathBuf>,
    pub(super) failure: Option<String>,
    /// The user-manager scope the run's cgroup came from, when one was asked
    /// for and granted.
    pub(super) scope: Option<String>,
    /// Why the scope request failed after it was sent, when it was. A gate
    /// that stopped the request leaves this unset: the run's reason stays
    /// what it was before scope requests existed.
    pub(super) scope_failure: Option<String>,
}

impl CgroupGuard {
    /// Use the cgroup `held` is the directory of, without owning it.
    pub(crate) fn lent(held: OwnedFd) -> Self {
        let dir = PathBuf::from(format!("/proc/self/fd/{}", held.as_raw_fd()));
        Self {
            lent: Some(held),
            dir: Some(dir),
            failure: None,
            scope: None,
            scope_failure: None,
        }
    }

    pub(super) fn none() -> Self {
        Self {
            lent: None,
            dir: None,
            failure: None,
            scope: None,
            scope_failure: None,
        }
    }

    /// The directory of the cgroup, which a [`Self::lent`] one always has.
    pub(crate) fn path(&self) -> &Path {
        self.dir.as_deref().unwrap_or(Path::new(""))
    }

    pub(super) fn create(limits: &ResourceLimits, even_without_limits: bool) -> Self {
        if !even_without_limits
            && limits.memory_bytes.is_none()
            && limits.pids_max.is_none()
            && limits.cpu_percent.is_none()
        {
            return Self {
                lent: None,
                dir: None,
                failure: None,
                scope: None,
                scope_failure: None,
            };
        }
        let needed = cgroup::needed_controllers(limits);
        // A run asked for a cgroup without limits is also asked for the
        // measuring controllers, so the peaks can be read from it. Falling
        // back to the limits' controllers alone is today's request: a host
        // that delegates only those keeps the scoping and loses the peaks.
        let wanted = if even_without_limits {
            cgroup::measuring_controllers(&needed)
        } else {
            needed.clone()
        };
        let mut base = None;
        for controllers in cgroup::controller_searches(even_without_limits, &wanted, &needed) {
            if let Some(root) = cgroup::usable_root(&controllers) {
                base = Some(root);
                break;
            }
        }
        let mut scope = None;
        let mut scope_failure = None;
        if base.is_none() {
            match cgroup::request_user_scope() {
                cgroup::UserScope::Granted(unit) => {
                    // The scope holds bailey now, so the same walk as before
                    // finds it as the nearest usable ancestor.
                    base = cgroup::usable_root(&wanted);
                    scope = Some(unit);
                }
                cgroup::UserScope::Refused(reason) => scope_failure = Some(reason),
                cgroup::UserScope::Unavailable(_) => {}
            }
        }
        // Not reported here: the run summary carries it, so a single fact
        // does not appear twice.
        match base
            .ok_or_else(|| {
                io::Error::other(
                    "no cgroup this user may create runs in; a delegated subtree is \
                     needed, or name one with BAILEY_CGROUP_ROOT",
                )
            })
            .and_then(|base| create_run_cgroup(base, limits))
        {
            Ok(dir) => Self {
                lent: None,
                dir: Some(dir),
                failure: None,
                scope,
                scope_failure: None,
            },
            Err(err) => Self {
                lent: None,
                dir: None,
                failure: Some(err.to_string()),
                scope: None,
                scope_failure,
            },
        }
    }

    /// The `cgroup.procs` path the target writes itself into before exec.
    pub(super) fn procs_path(&self) -> Option<PathBuf> {
        self.dir.as_ref().map(|dir| dir.join("cgroup.procs"))
    }

    /// The run's resource peaks, read from the cgroup before it is removed.
    /// A run with no cgroup reports both peaks as unmeasured, with the reason.
    pub(super) fn peaks(&self) -> Usage {
        match &self.dir {
            Some(dir) => cgroup::read_peaks(dir),
            None => Self::unmeasured(),
        }
    }

    pub(super) fn unmeasured() -> Usage {
        Usage {
            memory_peak_bytes: None,
            tasks_peak: None,
            unmeasured: vec![
                "memory: no cgroup for this run".to_owned(),
                "tasks: no cgroup for this run".to_owned(),
            ],
        }
    }

    /// Open the cgroup's `cgroup.kill`, or say why the run has none.
    pub(super) fn kill_file(&self) -> Result<std::fs::File, String> {
        let Some(dir) = &self.dir else {
            return Err(limits_skip_reason(
                self.failure
                    .as_deref()
                    .or(Some("the run has no cgroup of its own")),
                self.scope_failure.as_deref(),
            ));
        };
        std::fs::OpenOptions::new()
            .write(true)
            .open(dir.join("cgroup.kill"))
            .map_err(|error| format!("the kernel cannot kill a cgroup (needs Linux 5.14): {error}"))
    }

    /// Wait briefly for a killed cgroup's last members to exit, since it cannot
    /// be removed before.
    pub(super) fn wait_empty(&self) {
        let Some(events) = self.dir.as_ref().map(|dir| dir.join("cgroup.events")) else {
            return;
        };
        for _ in 0..50 {
            match std::fs::read_to_string(&events) {
                Ok(text) if text.contains("populated 1") => {
                    std::thread::sleep(Duration::from_millis(2));
                }
                _ => return,
            }
        }
    }

    /// The kernel's id for this cgroup, which is what a BPF program comparing
    /// `bpf_get_current_cgroup_id()` sees. On cgroup v2 it is the directory's
    /// inode number.
    pub(super) fn id(&self) -> Option<u64> {
        use std::os::unix::fs::MetadataExt;
        let dir = self.dir.as_ref()?;
        std::fs::metadata(dir).ok().map(|meta| meta.ino())
    }
}

impl Drop for CgroupGuard {
    fn drop(&mut self) {
        if let (Some(dir), None) = (&self.dir, &self.lent) {
            let _ = std::fs::remove_dir(dir);
        }
    }
}

/// Create the run's own cgroup under an already-found `base`, with the
/// policy's limits written into it.
///
/// The pid alone would not name it, since one process may have several runs and
/// a pid is reused.
fn create_run_cgroup(base: PathBuf, limits: &ResourceLimits) -> io::Result<PathBuf> {
    sweep_run_cgroups(&base);
    let dir = base.join(format!("bailey.{}.{}", std::process::id(), random_suffix()));
    std::fs::create_dir(&dir)?;
    if let Err(error) = write_limits(&dir, limits) {
        let _ = std::fs::remove_dir(&dir);
        return Err(error);
    }
    Ok(dir)
}

/// Remove the cgroups of runs whose supervisor is gone. One that still holds a
/// process outlives this, since the kernel removes an empty cgroup alone.
fn sweep_run_cgroups(base: &Path) {
    let Ok(entries) = std::fs::read_dir(base) else {
        return;
    };
    for entry in entries.flatten() {
        let name = entry.file_name();
        let owner = name
            .to_str()
            .and_then(|name| name.strip_prefix("bailey."))
            .and_then(|rest| rest.split_once('.'))
            .and_then(|(pid, _)| pid.parse::<u32>().ok());
        if owner.is_some_and(|pid| !Path::new("/proc").join(pid.to_string()).exists()) {
            let _ = std::fs::remove_dir(entry.path());
        }
    }
}

pub(crate) fn write_limits(dir: &Path, limits: &ResourceLimits) -> io::Result<()> {
    if let Some(memory) = limits.memory_bytes {
        std::fs::write(dir.join("memory.max"), memory.to_string())?;
    }
    if let Some(pids) = limits.pids_max {
        std::fs::write(dir.join("pids.max"), pids.to_string())?;
    }
    if let Some(cpu) = limits.cpu_percent {
        let quota = u64::from(cpu) * 1000;
        std::fs::write(dir.join("cpu.max"), format!("{quota} 100000"))?;
    }

    Ok(())
}

/// The skipped reason for resource limits: the failure that stopped the
/// cgroup, with the user manager's refusal appended when one was received. A
/// request that no gate let through leaves the reason unchanged.
pub(super) fn limits_skip_reason(failure: Option<&str>, scope_failure: Option<&str>) -> String {
    let reason = failure.unwrap_or("no writable delegated cgroup");
    match scope_failure {
        Some(refusal) => format!("{reason}; systemd user scope: {refusal}"),
        None => reason.to_owned(),
    }
}

/// The limits a run is held to, and what holds it to each.
pub(super) struct Bounds {
    pub(super) cgroup: CgroupGuard,
    /// The process limit, where an rlimit answers for it.
    pub(super) pids: Option<u64>,
    /// The address-space limit, where the policy sets one or no cgroup could
    /// carry its memory limit.
    pub(super) address_space: Option<u64>,
}

impl Bounds {
    /// Create the cgroup of a run, and divide its limits between that and the
    /// rlimits.
    ///
    /// The cgroup exists before the fork so the target can join it before it
    /// executes, which is what makes the limits cover every process it goes on
    /// to create. `own_userns` says whether the run makes a user namespace.
    pub(super) fn set(
        resources: &ResourceLimits,
        always_cgroup: bool,
        own_userns: bool,
        report: &mut RunReport,
    ) -> Self {
        let cgroup = CgroupGuard::create(resources, always_cgroup);
        let procs = cgroup.procs_path();
        // Where no cgroup bounds the process count, `RLIMIT_NPROC` can, but
        // only on a run that makes a user namespace of its own: the count is
        // per user within a namespace, so in the caller's it is the caller's
        // own processes and the policy's number would refuse the first fork.
        let pids = resources.pids_max.filter(|_| procs.is_none() && own_userns);
        // The file size limit is an rlimit rather than a cgroup control, so it
        // holds with or without a delegated cgroup and is reported on its own.
        // Folding it in here would report it skipped on a host with no cgroup,
        // when it is the one limit that still applied. A process limit met by
        // the rlimit above is taken out for the same reason, as are the other
        // two rlimits: the open-file limit holds on every host, and the
        // address-space fallback is what answers a memory limit no cgroup
        // could carry.
        let mut via_cgroup = ResourceLimits {
            disk_bytes: None,
            file_bytes: None,
            open_files: None,
            address_space_bytes: None,
            ..resources.clone()
        };
        if pids.is_some() {
            via_cgroup.pids_max = None;
        }
        if via_cgroup == ResourceLimits::default() {
            // The policy asked for none, so there is nothing to report.
        } else if procs.is_some() {
            report.applied("resource limits");
            if cgroup.scope.is_some() {
                report.applied("systemd user scope");
            }
        } else {
            report.skipped(
                "resource limits",
                &limits_skip_reason(cgroup.failure.as_deref(), cgroup.scope_failure.as_deref()),
            );
        }
        if resources.file_bytes.is_some() {
            report.applied("file size limit");
        }
        if pids.is_some() {
            report.applied("process limit");
        }
        if resources.open_files.is_some() {
            report.applied("open file limit");
        }
        let address_space = address_space_fallback(resources, procs.is_some());
        if address_space.is_some() {
            report.applied("per-process address space");
        }
        Self {
            cgroup,
            pids,
            address_space,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A run that never got a cgroup reports both peaks as unmeasured with
    /// the reason, which is what an audit on such a host writes to its trace.
    #[test]
    fn a_run_without_a_cgroup_reports_its_peaks_unmeasured() {
        let guard = CgroupGuard::create(&ResourceLimits::default(), false);
        assert!(guard.dir.is_none());
        let usage = guard.peaks();
        assert_eq!(usage.memory_peak_bytes, None);
        assert_eq!(usage.tasks_peak, None);
        assert_eq!(
            usage.unmeasured,
            vec![
                "memory: no cgroup for this run",
                "tasks: no cgroup for this run",
            ]
        );
    }

    /// The skipped reason for limits must stay byte-identical on a host where
    /// no request was ever sent, and name the manager's refusal when one was.
    #[test]
    fn the_limits_skip_reason_carries_the_scope_refusal() {
        assert_eq!(
            limits_skip_reason(
                Some(
                    "no cgroup this user may create runs in; a delegated subtree is \
                      needed, or name one with BAILEY_CGROUP_ROOT"
                ),
                None,
            ),
            "no cgroup this user may create runs in; a delegated subtree is \
             needed, or name one with BAILEY_CGROUP_ROOT"
        );
        assert_eq!(
            limits_skip_reason(
                None,
                Some("org.freedesktop.systemd1.ScopeNotRunning: refused")
            ),
            "no writable delegated cgroup; systemd user scope: \
             org.freedesktop.systemd1.ScopeNotRunning: refused"
        );
    }

    /// The fallback is opt-in twice over: it needs both `address_space` set
    /// and `memory` set, and a run that got a cgroup never layers it on. If
    /// this ever applies without those, an opt-in has become a default.
    #[test]
    fn the_address_space_fallback_applies_only_where_it_was_asked_for() {
        let resources = ResourceLimits {
            memory_bytes: Some(2_000_000_000),
            address_space_bytes: Some(8_000_000_000),
            ..ResourceLimits::default()
        };
        assert_eq!(
            address_space_fallback(&resources, false),
            Some(8_000_000_000),
            "a cgroup-less run with both keys set applies the fallback"
        );
        assert_eq!(
            address_space_fallback(&resources, true),
            None,
            "a cgroup carries the memory limit, so the fallback must stay off"
        );
        let memory_only = ResourceLimits {
            memory_bytes: Some(2_000_000_000),
            ..ResourceLimits::default()
        };
        assert_eq!(
            address_space_fallback(&memory_only, false),
            None,
            "memory alone must not imply the fallback"
        );
        let fallback_only = ResourceLimits {
            address_space_bytes: Some(8_000_000_000),
            ..ResourceLimits::default()
        };
        assert_eq!(
            address_space_fallback(&fallback_only, false),
            None,
            "resolution refuses a fallback without memory, and the decision \
             must agree with it"
        );
    }
}
