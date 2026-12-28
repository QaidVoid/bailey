//! The access event schema shared between the audit backend and reconciliation.
//!
//! The audit backend records one [`AccessEvent`] per observed access, wrapped in
//! a [`Trace`] that carries what the run knows about its own completeness. A
//! trace that lost events says so, because a profile generated from a trace with
//! holes in it grants less than the program needs and looks no different.

use std::path::PathBuf;
use std::time::SystemTime;

use serde::{Deserialize, Serialize};

/// Version of the saved trace format.
pub const TRACE_VERSION: u32 = 1;

/// The kind of access an event describes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AccessKind {
    /// A filesystem read.
    Read,
    /// A filesystem write.
    Write,
    /// A filesystem execute.
    Execute,
    /// An outbound connection.
    Connect,
    /// A socket bind.
    Bind,
}

impl AccessKind {
    /// What opening a file with `flags` does to it. Creating a file or emptying
    /// it is a write, whatever it is opened for.
    pub(crate) fn of_open(flags: i32) -> Vec<Self> {
        let mode = flags & libc::O_ACCMODE;
        let changes = flags & (libc::O_CREAT | libc::O_TRUNC) != 0;
        let mut kinds = Vec::with_capacity(2);
        if mode != libc::O_WRONLY {
            kinds.push(Self::Read);
        }
        if mode != libc::O_RDONLY || changes {
            kinds.push(Self::Write);
        }
        kinds
    }
}

/// How an event's path was arrived at.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Resolution {
    /// The program named an absolute path.
    Absolute,
    /// A relative path, resolved by the audit backend against the accessing
    /// process's working directory or directory descriptor.
    Userspace,
    /// A relative path that could not be resolved, usually because the process
    /// was gone before it could be read.
    Unresolved,
    /// Not a path.
    NotApplicable,
}

/// The resource an access targeted.
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Resource {
    /// A filesystem path.
    Path(PathBuf),
    /// A network destination.
    Net {
        /// Destination host, if known (an address or hostname).
        host: Option<String>,
        /// Destination or bound port.
        port: u16,
    },
}

/// A single observed access.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AccessEvent {
    /// The kind of access.
    pub kind: AccessKind,
    /// The resource accessed.
    pub resource: Resource,
    /// PID of the accessing process.
    pub pid: u32,
    /// Monotonic timestamp of the access, in nanoseconds.
    pub timestamp_ns: u64,
    /// How the path was resolved.
    #[serde(default = "not_applicable")]
    pub resolution: Resolution,
}

fn not_applicable() -> Resolution {
    Resolution::NotApplicable
}

/// The resource peaks a run reported, where its cgroup carried the accounting.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Usage {
    /// Highest resident memory the run reached, in bytes, from `memory.peak`.
    pub memory_peak_bytes: Option<u64>,
    /// Highest number of tasks the run held at once, from `pids.peak`.
    pub tasks_peak: Option<u64>,
    /// Why each missing peak is missing, one short sentence per peak.
    pub unmeasured: Vec<String>,
}

/// Which observer recorded a trace.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Observer {
    /// The privileged eBPF helper. The complete observer.
    #[default]
    Ebpf,
    /// The seccomp notification fallback, used where the helper cannot run.
    /// It records less, and every observed syscall waits for bailey.
    Seccomp,
}

/// A recorded session, with what the backend knows about its completeness.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Trace {
    /// Format version, so an older or newer file is rejected rather than
    /// misread.
    pub version: u32,
    /// Number of accesses the backend could not record.
    pub dropped: u64,
    /// The recorded accesses.
    pub events: Vec<AccessEvent>,
    /// The run's resource peaks. `None` means the trace was written before
    /// traces carried measurement, and `profile generate` says so rather than
    /// suggesting limits from nothing.
    #[serde(default)]
    pub usage: Option<Usage>,
    /// The observer that recorded the trace. Absent on traces written before
    /// traces named their observer, which are eBPF traces.
    #[serde(default)]
    pub observer: Observer,
    /// What this trace knows it lost beyond the counted events, when it
    /// knows why. The fallback observer sets this when memory reads stopped
    /// entirely.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub loss: Option<String>,
    /// When the run began, which tells the files it made from those it found.
    /// `None` on traces written before traces carried it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub began: Option<SystemTime>,
}

impl Trace {
    /// A complete trace of `events`, with no usage recorded yet. The backend
    /// fills `usage` in from the run's cgroup where one carried it. A path that
    /// is not UTF-8 text can be neither saved nor granted, and counts as
    /// dropped.
    pub fn new(mut events: Vec<AccessEvent>, dropped: u64) -> Self {
        let recorded = events.len();
        events.retain(|event| match &event.resource {
            Resource::Path(path) => path.to_str().is_some(),
            Resource::Net { .. } => true,
        });
        Self {
            version: TRACE_VERSION,
            dropped: dropped + (recorded - events.len()) as u64,
            events,
            usage: None,
            observer: Observer::Ebpf,
            loss: None,
            began: None,
        }
    }

    /// Whether the trace is known to be missing events.
    pub fn is_truncated(&self) -> bool {
        self.dropped > 0
    }

    /// Check that a loaded trace is a format this build understands.
    pub fn check_version(&self) -> Result<(), String> {
        if self.version == TRACE_VERSION {
            return Ok(());
        }
        Err(format!(
            "trace format version {} is not supported by this build, which reads version {}",
            self.version, TRACE_VERSION
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A trace written before traces carried peaks has no `usage` key, and
    /// must still load and generate.
    #[test]
    fn a_version_1_trace_without_usage_loads() {
        let text = r#"{"version":1,"dropped":0,"events":[]}"#;
        let trace: Trace = serde_json::from_str(text).expect("an old trace still loads");
        assert!(trace.usage.is_none());
        assert_eq!(trace.observer, Observer::Ebpf);
        assert!(trace.check_version().is_ok());
    }

    /// A fallback trace names its observer when saved and round-trips.
    #[test]
    fn a_seccomp_trace_round_trips_and_an_absent_one_is_ebpf() {
        let mut trace = Trace::new(Vec::new(), 2);
        trace.observer = Observer::Seccomp;
        trace.loss = Some("memory reads stopped after 4 stalled reads".into());
        let text = serde_json::to_string(&trace).expect("a trace always serializes");
        assert!(text.contains("\"observer\":\"seccomp\""), "{text}");
        let loaded: Trace = serde_json::from_str(&text).expect("and reads back");
        assert_eq!(loaded.observer, Observer::Seccomp);
        assert_eq!(
            loaded.loss.as_deref(),
            Some("memory reads stopped after 4 stalled reads")
        );

        let bare: Trace =
            serde_json::from_str(r#"{"version":1,"dropped":0,"events":[],"observer":"seccomp"}"#)
                .expect("a trace with only the observer loads");
        assert_eq!(bare.observer, Observer::Seccomp);
        assert!(bare.loss.is_none());
    }

    /// A trace with peaks round-trips through the format.
    #[test]
    fn a_trace_with_usage_round_trips() {
        let usage = Usage {
            memory_peak_bytes: Some(314_572_800),
            tasks_peak: Some(40),
            unmeasured: vec!["tasks: this kernel does not report pids.peak".into()],
        };
        let mut trace = Trace::new(Vec::new(), 0);
        trace.usage = Some(usage.clone());
        let text = serde_json::to_string(&trace).expect("a trace always serializes");
        let loaded: Trace = serde_json::from_str(&text).expect("and reads back");
        assert_eq!(loaded.usage, Some(usage));
    }

    #[test]
    fn an_open_reads_writes_or_does_both() {
        use AccessKind::{Read, Write};
        for (flags, kinds) in [
            (libc::O_RDONLY | libc::O_CLOEXEC, vec![Read]),
            (libc::O_RDONLY | libc::O_CREAT, vec![Read, Write]),
            (libc::O_RDONLY | libc::O_TRUNC, vec![Read, Write]),
            (libc::O_WRONLY | libc::O_CREAT, vec![Write]),
            (libc::O_RDWR, vec![Read, Write]),
        ] {
            assert_eq!(AccessKind::of_open(flags), kinds, "{flags:o}");
        }
    }

    /// One name that is not text costs its own event and not the whole trace.
    #[test]
    fn a_path_that_is_not_text_counts_as_dropped() {
        use std::os::unix::ffi::OsStrExt;
        let event = |path: &[u8]| AccessEvent {
            kind: AccessKind::Read,
            resource: Resource::Path(std::ffi::OsStr::from_bytes(path).into()),
            pid: 1,
            timestamp_ns: 0,
            resolution: Resolution::Absolute,
        };
        let trace = Trace::new(vec![event(b"/srv/caf\xe9"), event(b"/srv/cafe")], 1);
        assert_eq!(trace.dropped, 2);
        assert_eq!(trace.events.len(), 1);
        assert!(serde_json::to_string(&trace).is_ok());
    }

    /// Forward-compatibility guard, on purpose: `Trace` has no
    /// `deny_unknown_fields`, so a build older than a trace field ignores
    /// what it does not know instead of refusing the file. If someone adds
    /// `deny_unknown_fields` this breaks old builds reading new traces; this
    /// test is the reminder to think about the version instead.
    #[test]
    fn a_trace_with_an_unknown_top_level_key_still_loads() {
        let text = r#"{"version":1,"dropped":0,"events":[],"net_peaks":{}}"#;
        let trace: Trace = serde_json::from_str(text).expect("an unknown key is ignored");
        assert!(trace.check_version().is_ok());
    }
}
