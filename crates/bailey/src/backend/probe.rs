//! Runtime kernel capability detection.
//!
//! The probe reports which sandboxing features the running kernel offers, and
//! what each missing one costs, so a user can find out what a run will actually
//! enforce before running anything rather than after a program mysteriously
//! fails.

use std::ffi::CString;
use std::io;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::Duration;

use crate::backend::audit_notify;
use crate::backend::cgroup;
use crate::backend::fdpass;
use crate::backend::isolation;

/// `landlock_create_ruleset`, which reports the supported ABI when asked for the
/// version. The number is the same across the architectures bailey supports;
/// libc only exposes the constant for Android targets.
const SYS_LANDLOCK_CREATE_RULESET: libc::c_long = 444;
const LANDLOCK_CREATE_RULESET_VERSION: u32 = 1 << 0;

/// Landlock ABI level at which network rules became available.
const ABI_NETWORK: u32 = 4;
/// Landlock ABI level at which scoping became available.
const ABI_SCOPE: u32 = 6;

/// Name of the privileged helper binary.
pub const HELPER_BIN: &str = "bailey-bpf-helper";

/// Where the install instructions put the audit helper.
pub const HELPER_INSTALL_PATH: &str = "/usr/local/bin/bailey-bpf-helper";

/// The only paths the audit helper is accepted from, in lookup order.
///
/// The helper runs with `CAP_BPF` and `CAP_PERFMON`, and bailey starts it with
/// the caller's authority. A lookup through `PATH`, the binary's directory, or
/// an environment variable would let anything that can write the caller's files
/// choose what runs, so none is consulted.
pub const HELPER_PATHS: [&str; 2] = [HELPER_INSTALL_PATH, "/usr/bin/bailey-bpf-helper"];

/// Whether the privileged audit helper is usable.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HelperStatus {
    /// The helper answered with this build's protocol, so audit will work.
    Ready(PathBuf),
    /// A trusted helper could not be started or sent no complete greeting,
    /// almost always missing capabilities.
    NotPermitted(PathBuf),
    /// A trusted helper greeted with another protocol. The two bytes are the
    /// greeting it sent.
    Incompatible(PathBuf, [u8; 2]),
    /// No fixed path holds a trusted helper.
    Missing,
}

/// Sandboxing-relevant features detected on the running kernel.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Capabilities {
    /// Landlock ABI level the kernel supports, or `None` when Landlock is
    /// unavailable.
    pub landlock_abi: Option<u32>,
    /// Whether unprivileged user namespaces can actually be created here.
    pub unprivileged_userns: bool,
    /// Whether a copy-on-write workspace works, or what stands in its way.
    pub workspace_overlay: Result<(), String>,
    /// Whether kernel BTF is available, which the audit programs need.
    pub btf: bool,
    /// The controllers a cgroup for a run would carry, which resource limits
    /// need. Empty when no cgroup can host a run.
    pub cgroup_delegated: Vec<&'static str>,
    /// Whether the audit helper is present and permitted.
    pub helper: HelperStatus,
}

impl Capabilities {
    /// Whether Landlock can enforce network policy.
    pub fn landlock_network(&self) -> bool {
        self.landlock_abi.is_some_and(|abi| abi >= ABI_NETWORK)
    }

    /// Whether Landlock can scope the target away from abstract sockets and
    /// signals.
    pub fn landlock_scope(&self) -> bool {
        self.landlock_abi.is_some_and(|abi| abi >= ABI_SCOPE)
    }
}

/// Whether this host can hold an environment, or the step that failed.
///
/// Its storage is what the environment variables of this process name.
pub fn environments() -> Result<(), String> {
    crate::environment::probe()
}

/// Probe the running kernel for sandboxing-relevant features.
///
/// `deep` also starts the audit helper to find out whether it can really load
/// its programs, which costs a process spawn and is only worth it when the
/// caller is reporting to a person.
pub fn probe(deep: bool) -> Capabilities {
    Capabilities {
        landlock_abi: landlock_abi(),
        unprivileged_userns: isolation::available(),
        workspace_overlay: isolation::probe_overlay(),
        btf: Path::new("/sys/kernel/btf/vmlinux").exists(),
        cgroup_delegated: cgroup_delegated(),
        helper: if deep {
            helper_status()
        } else {
            HelperStatus::Missing
        },
    }
}

/// Ask the kernel which Landlock ABI it implements.
pub fn landlock_abi() -> Option<u32> {
    let version = unsafe {
        libc::syscall(
            SYS_LANDLOCK_CREATE_RULESET,
            std::ptr::null::<libc::c_void>(),
            0usize,
            LANDLOCK_CREATE_RULESET_VERSION,
        )
    };
    (version > 0).then_some(version as u32)
}

/// The uid an unmapped host uid reads as inside a user namespace.
///
/// Inside a user namespace a file owned by host root has no id here and reads
/// as the overflow uid. An owner this namespace cannot name is one nothing in
/// it could have written, which is the property that matters when deciding
/// whether a program may be run with the caller's authority.
pub fn overflow_uid() -> u32 {
    std::fs::read_to_string("/proc/sys/kernel/overflowuid")
        .ok()
        .and_then(|value| value.trim().parse().ok())
        .unwrap_or(65534)
}

/// Whether a file is one the caller may run with its own authority.
///
/// Owned by root, by the caller, or by a host id this namespace cannot name,
/// and with no group or other write bit: one only the system or the caller
/// could have put there. Anything else is refused by name rather than run.
pub fn runnable_as_caller(meta: &std::fs::Metadata) -> bool {
    use std::os::unix::fs::MetadataExt;
    use std::os::unix::fs::PermissionsExt;

    let caller = unsafe { libc::geteuid() };
    let owner_ok = meta.uid() == 0 || meta.uid() == caller || meta.uid() == overflow_uid();
    owner_ok && meta.permissions().mode() & 0o022 == 0
}

/// The controllers a run could be given limits through.
///
/// Asked exactly the way the run asks it, per controller, because a host that
/// delegates one controller serves a policy that needs only that one. Each
/// controller goes through [`cgroup::usable_root`], which answers the
/// override variable and the search alike, so the answer is the set a run
/// asking for all three would actually get, join permission included: a root
/// the target could not join must not read as delegated.
pub(crate) fn cgroup_delegated() -> Vec<&'static str> {
    CONTROLLERS
        .into_iter()
        .filter(|controller| cgroup::usable_root(&[*controller]).is_some())
        .collect()
}

/// The controllers a run may be given limits through.
const CONTROLLERS: [&str; 3] = ["memory", "pids", "cpu"];

/// Start the audit helper and see whether it can load its programs.
fn helper_status() -> HelperStatus {
    match locate_helper() {
        Some(path) => helper_status_at(&path),
        None => HelperStatus::Missing,
    }
}

/// Start the helper at `path` and judge its greeting.
pub(crate) fn helper_status_at(path: &Path) -> HelperStatus {
    let Ok(mut child) = Command::new(path)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
    else {
        return HelperStatus::NotPermitted(path.to_path_buf());
    };

    let mut hello = [0u8; 2];
    let greeted = child
        .stdout
        .as_mut()
        .is_some_and(|out| std::io::Read::read_exact(out, &mut hello).is_ok());

    // Closing stdin ends the helper, which is still waiting for a target.
    drop(child.stdin.take());
    let _ = child.wait();

    if !greeted {
        HelperStatus::NotPermitted(path.to_path_buf())
    } else if helper_speaks_our_protocol(hello) {
        HelperStatus::Ready(path.to_path_buf())
    } else {
        HelperStatus::Incompatible(path.to_path_buf(), hello)
    }
}

/// Whether a helper's greeting is this build's magic byte and version.
pub(crate) fn helper_speaks_our_protocol(hello: [u8; 2]) -> bool {
    hello == [bailey_common::HELLO, bailey_common::PROTOCOL_VERSION]
}

/// The `doctor` lines for a helper at a trusted path, or `None` when there is
/// no such helper.
pub(crate) fn helper_line(status: &HelperStatus) -> Option<String> {
    Some(match status {
        HelperStatus::Ready(path) => format!("  helper: ready ({})", path.display()),
        HelperStatus::NotPermitted(path) => format!(
            "  helper: found but cannot load ({path})\n    grant it capabilities: setcap cap_bpf,cap_perfmon+ep {path}",
            path = path.display()
        ),
        HelperStatus::Incompatible(path, [magic, version]) if *magic == bailey_common::HELLO => {
            format!(
                "  helper: wrong protocol ({}): speaks {version}, this build speaks {}",
                path.display(),
                bailey_common::PROTOCOL_VERSION
            )
        }
        HelperStatus::Incompatible(path, [magic, _]) => format!(
            "  helper: unrecognised helper ({}): greeting 0x{magic:02x}",
            path.display()
        ),
        HelperStatus::Missing => return None,
    })
}

/// Find the audit helper: the first of [`HELPER_PATHS`] that is trusted.
///
/// Both the probe and the audit backend resolve it through here, so `doctor`
/// and a run cannot disagree about which helper is used.
pub fn locate_helper() -> Option<PathBuf> {
    helper_candidates()
        .into_iter()
        .find(|candidate| candidate.check == HelperCheck::Trusted)
        .map(|candidate| candidate.path)
}

/// One fixed helper path and what [`check_helper`] made of it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct HelperCandidate {
    /// The fixed path.
    pub path: PathBuf,
    /// Whether the file there may be run.
    pub check: HelperCheck,
}

/// Each of [`HELPER_PATHS`], checked, in lookup order.
pub(crate) fn helper_candidates() -> [HelperCandidate; 2] {
    HELPER_PATHS.map(|path| HelperCandidate {
        path: PathBuf::from(path),
        check: check_helper(Path::new(path)),
    })
}

/// The verdict on one helper path.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum HelperCheck {
    /// The file may be run as the helper.
    Trusted,
    /// Nothing is at the path.
    Absent,
    /// Something is there and is not run. The reason names the failed check.
    Refused(String),
}

impl HelperCheck {
    /// The reason as `doctor` and the audit error print it.
    pub(crate) fn reason(&self) -> Option<&str> {
        match self {
            Self::Trusted => None,
            Self::Absent => Some("does not exist"),
            Self::Refused(reason) => Some(reason),
        }
    }
}

/// Why a helper file or directory with this owner and mode is refused, or
/// `None` when one of `trusted` owns it and it is not group or world writable.
fn ownership_refusal(uid: u32, mode: u32, trusted: &[u32]) -> Option<String> {
    if !trusted.contains(&uid) {
        Some(format!(
            "is owned by uid {uid}, which does not stand for host root"
        ))
    } else if mode & 0o022 != 0 {
        Some("is group or world writable".to_owned())
    } else {
        None
    }
}

/// The owners that stand for host root in this user namespace. An
/// unreadable `/proc/self/uid_map` trusts no one.
fn trusted_owners() -> Vec<u32> {
    match std::fs::read_to_string("/proc/self/uid_map") {
        Ok(map) => trusted_owners_in(&map, overflow_uid()),
        Err(_) => Vec::new(),
    }
}

/// The owners that stand for host root under `map`.
///
/// Uid 0 counts only when it maps to host root. In a rootless container uid 0
/// is the caller. The overflow uid counts only outside the initial namespace,
/// where it stands for host ids nothing here could have written. In the
/// initial namespace it is a real account, `nobody`.
fn trusted_owners_in(map: &str, overflow: u32) -> Vec<u32> {
    let mut owners = Vec::new();
    if host_uid_of_root(map) == Some(0) {
        owners.push(0);
    }
    if !map.split_whitespace().eq(["0", "0", "4294967295"]) {
        owners.push(overflow);
    }
    owners
}

/// Who uid 0 stands for outside this user namespace, read from a `uid_map`.
///
/// A line is `<inside> <outside> <count>`. The entry whose range covers 0
/// answers with the outside uid; `None` when nothing covers 0.
pub(crate) fn host_uid_of_root(map: &str) -> Option<u32> {
    for line in map.lines() {
        let mut parts = line.split_whitespace();
        let inside: u32 = parts.next()?.parse().ok()?;
        let outside: u32 = parts.next()?.parse().ok()?;
        let count: u32 = parts.next()?.parse().ok()?;
        if inside == 0 && count >= 1 {
            return Some(outside);
        }
    }
    None
}

/// Apply the helper file rules to `candidate`.
///
/// The file must be a regular file, not a symlink. It and every directory
/// above it must pass [`ownership_refusal`], and no directory may be a symlink,
/// so no one but root can swap any component of the path.
pub(crate) fn check_helper(candidate: &Path) -> HelperCheck {
    use std::os::unix::fs::MetadataExt;

    let file = match std::fs::symlink_metadata(candidate) {
        Ok(meta) => meta,
        Err(err) if err.kind() == io::ErrorKind::NotFound => return HelperCheck::Absent,
        Err(err) => return HelperCheck::Refused(format!("cannot be read ({err})")),
    };
    if file.file_type().is_symlink() {
        return HelperCheck::Refused("is a symlink".to_owned());
    }
    if !file.is_file() {
        return HelperCheck::Refused("is not a regular file".to_owned());
    }
    let trusted = trusted_owners();
    if let Some(reason) = ownership_refusal(file.uid(), file.mode(), &trusted) {
        return HelperCheck::Refused(reason);
    }
    let ancestors = candidate.ancestors().skip(1);
    match ancestors
        .filter(|dir| !dir.as_os_str().is_empty())
        .find_map(|dir| directory_refusal(dir, &trusted))
    {
        Some(reason) => HelperCheck::Refused(reason),
        None => HelperCheck::Trusted,
    }
}

/// Why a directory above a helper is refused: it is a symlink, or fails
/// [`ownership_refusal`]. The reason names the directory.
fn directory_refusal(dir: &Path, trusted: &[u32]) -> Option<String> {
    use std::os::unix::fs::MetadataExt;

    let reason = match std::fs::symlink_metadata(dir) {
        Err(err) => format!("cannot be read ({err})"),
        Ok(meta) if meta.file_type().is_symlink() => "is a symlink".to_owned(),
        Ok(meta) => ownership_refusal(meta.uid(), meta.mode(), trusted)?,
    };
    Some(format!("{} {reason}", dir.display()))
}

/// Whether the seccomp notification fallback observer can run on this host.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FallbackStatus {
    /// The whole mechanism works: the listener arms, hands over, and the
    /// supervisor can read the target's memory.
    Available,
    /// A listener already watches this process, so a second cannot exist.
    /// A fallback audit nested inside one, or any sandbox that installed its
    /// own listener, lands here.
    Busy,
    /// The kernel has no user notification, so it is older than 5.0.
    NoUserNotif,
    /// The kernel has no `CONTINUE`, so it is older than 5.5.
    NoContinue,
    /// The supervisor cannot read target memory, usually a hardened Yama
    /// `ptrace_scope`.
    MemoryRead(String),
    /// Some other reason, carried in the text.
    Unavailable(String),
}

impl FallbackStatus {
    /// Why the fallback is unavailable, when it is.
    pub fn reason(&self) -> Option<String> {
        match self {
            FallbackStatus::Available => None,
            FallbackStatus::Busy => Some(
                "a seccomp listener already observes this process, and a \
                 fallback audit cannot run nested"
                    .to_owned(),
            ),
            FallbackStatus::NoUserNotif => {
                Some("this kernel has no seccomp user notification (needs Linux 5.5)".to_owned())
            }
            FallbackStatus::NoContinue => {
                Some("this kernel cannot continue a notified syscall (needs Linux 5.5)".to_owned())
            }
            FallbackStatus::MemoryRead(reason) => Some(reason.clone()),
            FallbackStatus::Unavailable(reason) => Some(reason.clone()),
        }
    }

    /// Whether the fallback observer can record.
    pub fn is_available(&self) -> bool {
        matches!(self, FallbackStatus::Available)
    }
}

/// Run the fallback mechanism for real, in a throwaway child, and report
/// what happened.
///
/// The child arms a listener over `openat` through the same install and
/// handover the audit uses, then opens `/`. The parent plays the supervisor
/// once: it reads the path from the child's memory and continues the
/// syscall. The probe informs `doctor`; `auto` selection asks the helper
/// directly instead, so this never gates a run.
pub fn fallback_status() -> FallbackStatus {
    let (parent_end, child_end) = match UnixStream::pair() {
        Ok(ends) => ends,
        Err(err) => return FallbackStatus::Unavailable(format!("no socketpair: {err}")),
    };
    // The handover must not wait forever: a kernel that accepts the install
    // but never delivers the listener would hang the caller.
    if let Err(err) = parent_end.set_read_timeout(Some(Duration::from_secs(2))) {
        return FallbackStatus::Unavailable(format!("no socket timeout: {err}"));
    }
    let handover = child_end.as_raw_fd();
    let pid = unsafe { libc::fork() };
    if pid < 0 {
        return FallbackStatus::Unavailable(format!("no fork: {}", io::Error::last_os_error()));
    }
    if pid == 0 {
        // In the probe child. Exit codes distinguish the install failures:
        // 4 for EBUSY, 5 for EINVAL, 3 for anything else.
        drop(parent_end);
        // Installing a filter needs either this or CAP_SYS_ADMIN, exactly as
        // it does in the audit's own pre-exec.
        let nnp = unsafe { libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) };
        let status = if nnp != 0 {
            3
        } else {
            match audit_notify::arm(handover) {
                Ok(()) => 0,
                Err(err) => match err.raw_os_error() {
                    Some(libc::EBUSY) => 4,
                    Some(libc::EINVAL) => 5,
                    _ => 3,
                },
            }
        };
        if status == 0 {
            let path = CString::new("/").expect("a path without NUL");
            unsafe {
                libc::openat(libc::AT_FDCWD, path.as_ptr(), libc::O_PATH);
            }
        }
        unsafe { libc::_exit(status) };
    }
    drop(child_end);
    let outcome = probe_from_parent(parent_end, pid as u32);
    let mut status: libc::c_int = 0;
    unsafe { libc::waitpid(pid, &mut status, 0) };
    outcome
}

/// The parent half of the probe: serve one notification like the supervisor
/// would, and classify whatever goes wrong.
fn probe_from_parent(parent_end: UnixStream, pid: u32) -> FallbackStatus {
    let listener = match fdpass::recv_fds(&parent_end, 1, "probe listener") {
        Ok(fds) => unsafe { OwnedFd::from_raw_fd(fds[0]) },
        Err(_) => {
            return match wait_status(pid) {
                4 => FallbackStatus::Busy,
                5 => FallbackStatus::NoUserNotif,
                code => FallbackStatus::Unavailable(format!(
                    "the probe child could not arm a listener (exit {code})"
                )),
            };
        }
    };
    let (notif_size, resp_size) = match audit_notify::notif_sizes() {
        Ok(sizes) => sizes,
        Err(err) => return unavailable_after(pid, listener, err),
    };
    let mut notif = vec![0u8; notif_size];
    let mut resp = vec![0u8; resp_size];
    // The notification sits on the listener until it is read or the child
    // dies; bound the wait so the probe can never hang.
    let mut pollfd = libc::pollfd {
        fd: listener.as_raw_fd(),
        events: libc::POLLIN,
        revents: 0,
    };
    let ready = unsafe { libc::poll(&mut pollfd, 1, 2000) };
    if ready <= 0 {
        return unavailable_after(
            pid,
            listener,
            io::Error::other("the probe notification never arrived"),
        );
    }
    loop {
        match audit_notify::recv_notification(listener.as_raw_fd(), &mut notif) {
            Ok(()) => break,
            Err(err) if err.raw_os_error() == Some(libc::ENOENT) => continue,
            Err(err) => return unavailable_after(pid, listener, err),
        }
    }
    let notification: libc::seccomp_notif =
        unsafe { std::ptr::read_unaligned(notif.as_ptr().cast()) };
    let path_pointer = notification.data.args[1];
    if let Err(err) = audit_notify::read_memory_now(pid, path_pointer, 2) {
        return FallbackStatus::MemoryRead(format!(
            "target memory could not be read ({err}); check the Yama ptrace_scope policy"
        ));
    }
    if let Err(err) = audit_notify::reply_continue(listener.as_raw_fd(), notification.id, &mut resp)
    {
        return match err.raw_os_error() {
            Some(libc::EINVAL) => FallbackStatus::NoContinue,
            _ => unavailable_after(pid, listener, err),
        };
    }
    FallbackStatus::Available
}

/// Close the listener so the held probe syscall fails, then say why.
fn unavailable_after(pid: u32, listener: OwnedFd, err: io::Error) -> FallbackStatus {
    drop(listener);
    let _ = wait_status(pid);
    FallbackStatus::Unavailable(format!("the probe run failed: {err}"))
}

/// The probe child's exit code, 0 when it cannot be read.
fn wait_status(pid: u32) -> i32 {
    let mut status: libc::c_int = 0;
    unsafe { libc::waitpid(pid as libc::pid_t, &mut status, 0) };
    if libc::WIFEXITED(status) {
        libc::WEXITSTATUS(status)
    } else {
        0
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn probe_does_not_panic() {
        let _ = probe(false);
    }

    #[test]
    fn only_a_trusted_owner_passes() {
        assert_eq!(ownership_refusal(0, 0o755, &[0]), None);
        assert_eq!(ownership_refusal(65534, 0o755, &[0, 65534]), None);
        let reason = ownership_refusal(1000, 0o755, &[0, 65534]).unwrap();
        assert!(reason.contains("uid 1000, which does not"), "{reason}");
    }

    #[test]
    fn the_trusted_owners_follow_the_uid_map() {
        let initial = "         0          0 4294967295\n";
        assert_eq!(trusted_owners_in(initial, 65534), [0]);
        let sandbox = "      1000       1000          1\n";
        assert_eq!(trusted_owners_in(sandbox, 65534), [65534]);
        let rootless = "         0       1000          1\n";
        assert_eq!(trusted_owners_in(rootless, 65534), [65534]);
        let partial = "         0          0       1000\n";
        assert_eq!(trusted_owners_in(partial, 65534), [0, 65534]);
    }

    /// Where uid 0 is the caller, or the overflow id is `nobody`, neither
    /// stands for host root.
    #[test]
    fn an_owner_outside_the_trusted_set_is_refused() {
        assert!(ownership_refusal(0, 0o755, &[65534]).is_some());
        assert!(ownership_refusal(65534, 0o755, &[0]).is_some());
    }

    #[test]
    fn a_group_or_other_write_bit_is_refused() {
        for mode in [0o775, 0o757, 0o1777] {
            let reason = ownership_refusal(0, mode, &[0]).unwrap();
            assert!(reason.contains("writable"), "{mode:o}: {reason}");
        }
    }

    fn refusal(check: HelperCheck) -> String {
        match check {
            HelperCheck::Refused(reason) => reason,
            other => panic!("expected a refusal, got {other:?}"),
        }
    }

    #[test]
    fn check_helper_names_why_a_path_is_refused() {
        let dir = tempfile::tempdir().unwrap();
        assert_eq!(
            check_helper(&dir.path().join("missing")),
            HelperCheck::Absent
        );

        let reason = refusal(check_helper(dir.path()));
        assert!(reason.contains("not a regular file"), "{reason}");

        let link = dir.path().join("link");
        std::os::unix::fs::symlink("/usr/bin/env", &link).unwrap();
        let reason = refusal(check_helper(&link));
        assert!(reason.contains("symlink"), "{reason}");

        // Running as root would own the file, and the directory check below
        // is what refuses it then.
        let file = dir.path().join("bailey-bpf-helper");
        std::fs::write(&file, "").unwrap();
        let reason = refusal(check_helper(&file));
        assert!(
            reason.contains("does not stand for host root") || reason.contains("writable"),
            "a file the caller wrote is refused: {reason}"
        );
    }

    /// A directory anyone may write, or a symlink, above the helper would let
    /// someone swap the path, so either one refuses it.
    #[test]
    fn a_swappable_directory_is_refused() {
        use std::os::unix::fs::PermissionsExt;
        let caller = unsafe { libc::geteuid() };
        let dir = tempfile::tempdir().unwrap();

        let open = dir.path().join("open");
        std::fs::create_dir(&open).unwrap();
        std::fs::set_permissions(&open, std::fs::Permissions::from_mode(0o777)).unwrap();
        let reason = directory_refusal(&open, &[caller]).unwrap();
        assert!(
            reason.ends_with("open is group or world writable"),
            "{reason}"
        );

        let link = dir.path().join("bin");
        std::os::unix::fs::symlink("/usr/bin", &link).unwrap();
        let reason = directory_refusal(&link, &[caller]).unwrap();
        assert!(reason.ends_with("bin is a symlink"), "{reason}");

        assert_eq!(directory_refusal(dir.path(), &[caller]), None);
    }

    #[test]
    fn the_candidates_are_the_fixed_paths_in_order() {
        let candidates = helper_candidates();
        let paths: Vec<&Path> = candidates.iter().map(|c| c.path.as_path()).collect();
        assert_eq!(
            paths,
            [Path::new(HELPER_PATHS[0]), Path::new(HELPER_PATHS[1])]
        );
        assert_eq!(HELPER_PATHS[0], HELPER_INSTALL_PATH);
        if let Some(found) = locate_helper() {
            assert!(HELPER_PATHS.iter().any(|fixed| Path::new(fixed) == found));
        }
    }

    #[test]
    fn only_our_greeting_is_our_protocol() {
        use bailey_common::{HELLO, PROTOCOL_VERSION};
        assert!(helper_speaks_our_protocol([HELLO, PROTOCOL_VERSION]));
        assert!(!helper_speaks_our_protocol([HELLO, PROTOCOL_VERSION + 1]));
        assert!(!helper_speaks_our_protocol([
            HELLO ^ 0xff,
            PROTOCOL_VERSION
        ]));
    }

    /// A script that sends `greeting` and then waits for stdin to close, the
    /// way the helper waits for a target.
    fn fake_helper(dir: &Path, name: &str, greeting: &str) -> PathBuf {
        use std::os::unix::fs::PermissionsExt;
        let path = dir.join(name);
        std::fs::write(
            &path,
            format!("#!/bin/sh\nprintf '{greeting}'\ncat >/dev/null\n"),
        )
        .unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755)).unwrap();
        path
    }

    /// Probe a just-written script. A test forking in parallel can hold its
    /// descriptor for a moment, which the kernel answers with ETXTBSY and the
    /// probe reads as a helper that cannot start, so that one answer is retried.
    fn status_of(path: &Path) -> HelperStatus {
        for _ in 0..100 {
            match helper_status_at(path) {
                HelperStatus::NotPermitted(_) => {
                    std::thread::sleep(Duration::from_millis(10));
                }
                other => return other,
            }
        }
        helper_status_at(path)
    }

    #[test]
    fn the_status_follows_the_greeting() {
        use bailey_common::{HELLO, PROTOCOL_VERSION};
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let octal = |byte: u8| format!("\\{byte:03o}");

        let ready = fake_helper(
            dir.path(),
            "ready",
            &format!("{}{}", octal(HELLO), octal(PROTOCOL_VERSION)),
        );
        assert_eq!(status_of(&ready), HelperStatus::Ready(ready.clone()));

        let other = PROTOCOL_VERSION + 1;
        let old = fake_helper(
            dir.path(),
            "old",
            &format!("{}{}", octal(HELLO), octal(other)),
        );
        assert_eq!(
            status_of(&old),
            HelperStatus::Incompatible(old.clone(), [HELLO, other])
        );

        let stranger = fake_helper(dir.path(), "stranger", "\\177\\177");
        assert_eq!(
            status_of(&stranger),
            HelperStatus::Incompatible(stranger.clone(), [0x7f, 0x7f])
        );

        // The marker proves the script ran, so the answer is the missing
        // greeting and not a spawn that failed.
        let ran = dir.path().join("ran");
        let silent = dir.path().join("silent");
        std::fs::write(
            &silent,
            format!("#!/bin/sh\ntouch {}\nexit 1\n", ran.display()),
        )
        .unwrap();
        std::fs::set_permissions(&silent, std::fs::Permissions::from_mode(0o755)).unwrap();
        let mut status = helper_status_at(&silent);
        for _ in 0..100 {
            if ran.exists() {
                break;
            }
            std::thread::sleep(Duration::from_millis(10));
            status = helper_status_at(&silent);
        }
        assert!(ran.exists(), "the silent helper ran");
        assert_eq!(status, HelperStatus::NotPermitted(silent.clone()));

        let inert = dir.path().join("inert");
        std::fs::write(&inert, "#!/bin/sh\n").unwrap();
        assert_eq!(
            helper_status_at(&inert),
            HelperStatus::NotPermitted(inert.clone())
        );
    }

    #[test]
    fn each_status_has_its_doctor_line() {
        use bailey_common::{HELLO, PROTOCOL_VERSION};
        let path = PathBuf::from(HELPER_INSTALL_PATH);
        let line = |status| helper_line(&status).expect("a found helper has a line");

        assert_eq!(
            line(HelperStatus::Ready(path.clone())),
            "  helper: ready (/usr/local/bin/bailey-bpf-helper)"
        );
        let cannot = line(HelperStatus::NotPermitted(path.clone()));
        assert!(
            cannot.starts_with(
                "  helper: found but cannot load (/usr/local/bin/bailey-bpf-helper)\n"
            ),
            "{cannot}"
        );
        assert!(cannot.contains("setcap cap_bpf,cap_perfmon+ep"), "{cannot}");
        assert_eq!(
            line(HelperStatus::Incompatible(
                path.clone(),
                [HELLO, PROTOCOL_VERSION + 1]
            )),
            format!(
                "  helper: wrong protocol (/usr/local/bin/bailey-bpf-helper): speaks {}, this build speaks {PROTOCOL_VERSION}",
                PROTOCOL_VERSION + 1
            )
        );
        assert_eq!(
            line(HelperStatus::Incompatible(path, [0x7f, 0x7f])),
            "  helper: unrecognised helper (/usr/local/bin/bailey-bpf-helper): greeting 0x7f"
        );
        assert_eq!(helper_line(&HelperStatus::Missing), None);
    }

    #[test]
    fn abi_thresholds_follow_the_reported_level() {
        let with = |abi| Capabilities {
            landlock_abi: abi,
            unprivileged_userns: false,
            workspace_overlay: Ok(()),
            btf: false,
            cgroup_delegated: Vec::new(),
            helper: HelperStatus::Missing,
        };

        assert!(!with(None).landlock_network());
        assert!(!with(Some(3)).landlock_network());
        assert!(with(Some(4)).landlock_network());
        assert!(!with(Some(5)).landlock_scope());
        assert!(with(Some(6)).landlock_scope());
    }

    /// A named root answers for the controllers a child of it would carry.
    ///
    /// The tree is temporary: the host's own cgroup hierarchy is never touched.
    /// A root that does not exist answers nothing, which is one of the two ways
    /// the probe used to claim a controller the run would then refuse to use.
    #[test]
    fn a_named_root_answers_with_the_controllers_it_carries() {
        let _env = crate::test_support::env_lock();

        unsafe { std::env::set_var(cgroup::ROOT_OVERRIDE, "/nonexistent/cgroup/root") };
        let missing = cgroup_delegated();
        unsafe { std::env::remove_var(cgroup::ROOT_OVERRIDE) };
        assert!(
            missing.is_empty(),
            "a root that does not exist must answer nothing: {missing:?}"
        );
    }

    /// The probe answers the question the run asks, so it may never claim a
    /// controller a run could not actually use.
    ///
    /// A plain directory holding the controller filenames carries them because
    /// something delegated them to *it*, which says nothing about what it may
    /// hand to a child. The run asks by creating a child and looking there, so
    /// a directory that is not a cgroup at all must answer nothing rather than
    /// advertise every controller.
    #[test]
    fn the_probe_never_claims_a_controller_the_run_cannot_use() {
        let _env = crate::test_support::env_lock();

        let not_a_cgroup = tempfile::tempdir().unwrap();
        for file in ["cgroup.procs", "memory.max", "pids.max", "cpu.max"] {
            std::fs::write(not_a_cgroup.path().join(file), "").unwrap();
        }
        unsafe { std::env::set_var(cgroup::ROOT_OVERRIDE, not_a_cgroup.path()) };

        let claimed = cgroup_delegated();
        // The same question, asked the way `try_create_cgroup` asks it.
        let usable = cgroup::usable_root(&["memory", "pids", "cpu"]).is_some();
        unsafe { std::env::remove_var(cgroup::ROOT_OVERRIDE) };

        assert!(
            claimed.is_empty(),
            "a directory that cannot host a run must answer nothing: {claimed:?}"
        );
        assert!(
            !usable,
            "and the run's own search must refuse it too, or the two disagree"
        );
    }
}
