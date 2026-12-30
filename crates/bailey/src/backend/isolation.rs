//! Namespace-based world reconstruction, layered under Landlock enforcement.
//!
//! When enabled, the target runs in a fresh user, mount, and PID namespace with
//! a root rebuilt from the policy's granted paths, so ungranted paths are absent
//! rather than merely denied, and host processes are invisible. This runs inside
//! the enforcement `pre_exec`, before Landlock and seccomp are applied, and is
//! fully unprivileged via the user namespace.

use std::ffi::{CString, OsStr, OsString};
use std::fs;
use std::io::{self, Read};
use std::os::fd::{AsFd, AsRawFd, BorrowedFd, FromRawFd, OwnedFd, RawFd};
use std::os::unix::ffi::{OsStrExt, OsStringExt};
use std::os::unix::fs::{FileTypeExt, MetadataExt, OpenOptionsExt, PermissionsExt};
use std::os::unix::net::UnixStream;
use std::os::unix::process::{CommandExt, ExitStatusExt};
use std::path::{Path, PathBuf};
use std::process::{Command, ExitStatus};

use nix::mount::{MntFlags, MsFlags, mount, umount2};
use nix::sched::{CloneFlags, unshare};
use nix::unistd::{chdir, pivot_root};

use crate::backend::Target;
use crate::backend::enforce::{reap, set_open_files_limit};
use crate::backend::fdpass::send_fds;
use crate::backend::idmap::Range;
use crate::backend::meeting::Meeting;
use crate::backend::pidfd::PidFd;
use crate::backend::terminal::Opening;

/// Hostname a target sees, in place of the machine's own.
const SANDBOX_HOSTNAME: &str = "sandbox";

/// A path to bind into the reconstructed root.
#[derive(Clone)]
pub struct BindMount {
    /// Source path on the host.
    pub source: PathBuf,
    /// Where it appears in the reconstructed root. Usually the source's own path.
    pub at: PathBuf,
    /// Whether the source is a directory (otherwise a file mountpoint is made).
    pub is_dir: bool,
}

/// A symlink to recreate inside the reconstructed root.
///
/// Binding a symlink follows it, which puts a *regular file* where the link was.
/// That changes what a program sees about itself: an interpreter that resolves
/// imports relative to its own path, node among them, then looks beside the link
/// rather than beside the file the link points at, and fails to find its own
/// modules. Recreating the link keeps the shape of the filesystem the program was
/// installed into.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SymLink {
    /// Where the link goes in the new root.
    pub at: PathBuf,
    /// What it points at, exactly as the host has it, relative or absolute.
    pub to: PathBuf,
}

/// A path to conceal inside the reconstructed root.
///
/// Concealment is how a denial is enforced beneath a granted parent. Landlock
/// rules can only add access, so a denied path that arrives with its parent's
/// bind mount is covered over instead: an empty read-only filesystem in its
/// place, leaving nothing to read and nothing to write.
pub struct Conceal {
    /// Absolute path to cover, as it appears in the new root.
    pub path: PathBuf,
    /// Whether the path is a directory.
    pub is_dir: bool,
}

/// A path to re-mount read-only after binding, so a writable hierarchy can
/// still have read-only islands in it.
///
/// Both names are carried because they answer different questions. `visible`
/// is where the mount is placed, inside the reconstructed root. `host` is where
/// the path really lives, which is the only spelling an `exists()` can answer
/// anything about: asking it of `visible` for a relocated grant asks about a
/// name that exists nowhere, so a lost path is skipped in silence and a name
/// that happens to collide with a host directory errors on the wrong path.
#[derive(Clone)]
pub struct ReadOnly {
    /// Where the path lives on the host.
    pub host: PathBuf,
    /// Where the target sees it, which is where the mount goes.
    pub visible: PathBuf,
}

impl PartialEq for ReadOnly {
    fn eq(&self, other: &Self) -> bool {
        self.visible == other.visible
    }
}

impl Eq for ReadOnly {}

impl std::fmt::Debug for ReadOnly {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}", self.visible.display())
    }
}

/// The set of paths to reconstruct in the target's root.
pub struct IsolationPlan {
    /// Paths to bind into the new root.
    pub binds: Vec<BindMount>,
    /// Symlinks to recreate rather than follow.
    pub links: Vec<SymLink>,
    /// Paths to cover over after binding.
    pub conceal: Vec<Conceal>,
    /// Paths to re-mount read-only after binding.
    pub read_only: Vec<ReadOnly>,
    /// Paths beneath those that stay writable, as the target sees them.
    pub writable: Vec<PathBuf>,
    /// Directories that lead to a covered or read-only path, which the target
    /// must not move away to put another in the place.
    pub held: Vec<PathBuf>,
    /// Whether to also take the target out of the host's network namespace.
    pub network: bool,
    /// The private home: where it lives on the host, and where it appears
    /// inside.
    pub home: Option<(PathBuf, PathBuf)>,
    /// Directories to show beneath the home, writable, each with its place.
    pub caches: Vec<(PathBuf, PathBuf)>,
    /// Whether to give the target a private `/tmp`.
    pub private_tmp: bool,
    /// Size of the private `/tmp`, in bytes, when it is a tmpfs.
    pub tmp_bytes: u64,
    /// A host directory to back `/tmp` with instead of a tmpfs, if any.
    pub tmp_dir: Option<PathBuf>,
    /// Whether to give the target a devpts instance of its own, so it can
    /// allocate pseudo-terminals.
    pub devpts: bool,
    /// Whether to give the target a private `/dev/shm`.
    pub private_shm: bool,
    /// Size of the private `/dev/shm`, in bytes.
    pub shm_bytes: u64,
    /// The session runtime directory to mount as a per-run tmpfs, so relayed
    /// service sockets have somewhere to appear and the target has somewhere
    /// to put its own. The path is where the target sees it.
    pub runtime_dir: Option<PathBuf>,
    /// Files to write in a `/run` that is mounted for them in memory, by where the
    /// target sees them. A `/var` comes with it, which Podman 4 mounts over to
    /// set up a network.
    pub run_files: Vec<(PathBuf, String)>,
    /// Directory to start the target in, once the new root is in place.
    pub cwd: PathBuf,
    /// Host directory the new root is staged in, created exclusively by the
    /// parent before the run and removed by it after.
    pub staging: PathBuf,
    /// The per-run combined trust bundle, bound read-only over each path in
    /// [`Self::ca_bundle_overlays`]. `None` when no host is
    /// intercepted.
    pub ca_bundle_source: Option<PathBuf>,
    /// The paths in the root the bundle is bound over, in preference order.
    pub ca_bundle_overlays: Vec<PathBuf>,
    /// The overlay path the CA variables name: the first one the root
    /// carries.
    pub ca_bundle_visible: Option<PathBuf>,
    /// The project directory to mount copy-on-write, or writable itself.
    pub overlay: Option<Overlay>,
    /// Whether everything bound from the host is read-only.
    pub read_only_binds: bool,
}

/// A project directory that the target may change.
pub struct Overlay {
    /// The project on the host.
    pub project: PathBuf,
    /// Where the target sees it.
    pub visible: PathBuf,
    /// The device and inode the project had when the run was planned.
    pub identity: (u64, u64),
    /// Where what the target writes goes.
    pub layer: Layer,
}

/// Where the changes to an [`Overlay`] go.
pub enum Layer {
    /// Into the project itself.
    Project,
    /// A filesystem in memory of this many bytes, dropped with the run.
    Memory(u64),
    /// Two directories of one filesystem, which outlive it.
    Disk {
        /// The directory holding the changes.
        upper: PathBuf,
        /// A directory overlayfs prepares them in.
        work: PathBuf,
    },
}

/// Whether namespace isolation actually works on this host.
///
/// This probes for real by attempting the core setup (user namespace, uid/gid
/// maps, mount namespace, and a tmpfs mount) in a throwaway child. A sysctl
/// alone is not enough: a host can report user namespaces as permitted while a
/// policy such as AppArmor still blocks `unshare(CLONE_NEWUSER)`. The caller
/// (the enforcement backend) is single-threaded when it calls this, so the fork
/// is safe.
pub fn available() -> bool {
    match unsafe { libc::fork() } {
        -1 => false,
        0 => {
            let code = i32::from(probe().is_err());
            unsafe { libc::_exit(code) }
        }
        pid => {
            let mut status: libc::c_int = 0;
            unsafe { libc::waitpid(pid, &mut status, 0) };
            libc::WIFEXITED(status) && libc::WEXITSTATUS(status) == 0
        }
    }
}

/// Write the limit on user namespaces that may be created beneath the current
/// one.
///
/// Every user namespace registers its own copy of this sysctl, so a write from
/// inside one applies to it alone. The kernel charges each creation to every
/// ancestor namespace and refuses it with `ENOSPC` once an ancestor's limit is
/// reached, so a small limit here bounds the whole subtree beneath this
/// namespace, whatever an inner namespace raises its own limit to.
pub(crate) fn set_user_namespace_limit(limit: u32) -> io::Result<()> {
    fs::write("/proc/sys/user/max_user_namespaces", format!("{limit}"))
}

/// Map the caller's uid and gid into a freshly created user namespace.
///
/// `uid` and `gid` are the caller's ids in the parent namespace's terms, the
/// only ids this process is allowed to map. The ids presented are the host's,
/// from [`HOST_IDENTITY`], so a target built beneath a proxy namespace reads
/// its caller's uid rather than the 0 the proxy mapped the caller to.
pub(crate) fn write_identity_map(uid: u32, gid: u32) -> io::Result<()> {
    write_map(host_identity(), (uid, gid))
}

/// The uid and gid the caller has on the host.
pub(crate) fn host_identity() -> (u32, u32) {
    *HOST_IDENTITY.get_or_init(|| (unsafe { libc::getuid() }, unsafe { libc::getgid() }))
}

/// Create a user namespace and those of `more`, in which this process has the
/// uid and gid of `inside`, and the range of ids it has now if it has one.
pub(crate) fn create_user_namespace(more: CloneFlags, inside: (u32, u32)) -> io::Result<()> {
    let outside = (unsafe { libc::getuid() }, unsafe { libc::getgid() });
    let flags = CloneFlags::CLONE_NEWUSER | more;
    if let Some(range) = Range::entered() {
        return range.pass_on(flags, inside, outside);
    }
    unshare(flags).map_err(errno)?;
    write_map(inside, outside)
}

/// Map `outside`, the uid and gid of this process in the parent namespace, to
/// `inside` in the one it has just created.
pub(crate) fn write_map(inside: (u32, u32), outside: (u32, u32)) -> io::Result<()> {
    fs::write("/proc/self/setgroups", "deny")?;
    fs::write(
        "/proc/self/gid_map",
        format!("{} {} 1", inside.1, outside.1),
    )?;
    fs::write(
        "/proc/self/uid_map",
        format!("{} {} 1", inside.0, outside.0),
    )
}

/// The numerical identity the caller had on the host, captured before any
/// namespace remaps it.
///
/// The private-network namespace maps the caller to 0 so `nft` keeps its
/// capabilities across exec, and `getuid` inside it answers 0. Writing that 0
/// straight back from a namespace built beneath it would make the target root,
/// which programs refuse and D-Bus EXTERNAL authentication rejects, so the
/// host identity is captured once, before the first unshare, and every map
/// written afterwards presents it.
static HOST_IDENTITY: std::sync::OnceLock<(u32, u32)> = std::sync::OnceLock::new();

/// Record the caller's host identity before the first namespace remaps it.
pub(crate) fn capture_host_identity() {
    host_identity();
}

/// Create a guard user namespace beneath the current one: an identity map and
/// a limit on what may be created beneath it.
///
/// A run that builds its namespaces from the host starts here, so its own
/// namespace spends the guard's slot and none is left for the target. Any
/// failure is returned rather than skipped: continuing would drop a boundary
/// the summary claims, and bailey does not run that way.
pub(crate) fn create_guard_namespace(limit: u32) -> io::Result<()> {
    create_user_namespace(CloneFlags::empty(), host_identity())?;
    set_user_namespace_limit(limit)
}

fn probe() -> io::Result<()> {
    enter_private_mounts()?;
    let dir = PathBuf::from(format!("/tmp/.bailey-probe.{}", unsafe { libc::getpid() }));
    fs::create_dir_all(&dir)?;
    let mounted = mount(
        Some("tmpfs"),
        &dir,
        Some("tmpfs"),
        MsFlags::empty(),
        None::<&str>,
    )
    .map_err(errno);
    let _ = umount2(&dir, MntFlags::MNT_DETACH);
    let _ = fs::remove_dir(&dir);
    mounted
}

/// Enter a user and a mount namespace whose mounts stay in it.
fn enter_private_mounts() -> io::Result<()> {
    let uid = unsafe { libc::getuid() };
    let gid = unsafe { libc::getgid() };
    capture_host_identity();
    unshare(CloneFlags::CLONE_NEWUSER).map_err(errno)?;
    write_identity_map(uid, gid)?;
    unshare(CloneFlags::CLONE_NEWNS).map_err(errno)?;
    mount(
        None::<&str>,
        "/",
        None::<&str>,
        MsFlags::MS_REC | MsFlags::MS_PRIVATE,
        None::<&str>,
    )
    .map_err(errno)
}

/// Whether a workspace overlay records what a target does in it, on this
/// host.
///
/// A real one is mounted in memory, in a throwaway child. An overlay that
/// mounts and cannot record a deletion or a replaced directory is of no use,
/// so both are tried. The error names the step that failed.
pub fn probe_overlay() -> Result<(), String> {
    attempt(try_overlay)
}

/// Whether an environment can keep a project's changes in `dir`, and lets the
/// programs in it create user namespaces. What it leaves in `dir` is the
/// caller's to delete.
pub(crate) fn probe_environment(dir: &Path, namespaces: u32) -> Result<(), String> {
    attempt(|| try_environment(dir, namespaces))
}

/// Run `body` in a throwaway child.
pub(crate) fn attempt(body: impl FnOnce() -> Result<(), String>) -> Result<(), String> {
    let (mut answer, tell) = io::pipe().map_err(|error| error.to_string())?;
    match unsafe { libc::fork() } {
        -1 => Err(io::Error::last_os_error().to_string()),
        0 => {
            if let Err(reason) = body() {
                let _ = io::Write::write_all(&mut &tell, reason.as_bytes());
            }
            unsafe { libc::_exit(0) }
        }
        child => {
            drop(tell);
            let mut reason = String::new();
            let read = answer.read_to_string(&mut reason);
            let ended = reap(child as u32);
            match (read, ended) {
                (Ok(0), Ok(status)) if status.success() => Ok(()),
                (Ok(0), _) => Err("the attempt ended early".to_owned()),
                (Err(error), _) => Err(error.to_string()),
                _ => Err(reason),
            }
        }
    }
}

fn try_environment(at: &Path, namespaces: u32) -> Result<(), String> {
    let step = |what: &'static str| move |error: io::Error| format!("{what}: {error}");
    create_guard_namespace(namespaces).map_err(step("a user namespace"))?;
    enter_private_mounts().map_err(step("a mount namespace in it"))?;
    let kept = open_directory(at).map_err(step("the store"))?;
    keeps_user_attributes(kept.as_fd()).map_err(step(
        "keeping user extended attributes on the store's filesystem",
    ))?;
    let merged = at.join("merged");
    (|| {
        let dir = |name: &str| {
            let path = at.join(name);
            fs::create_dir(&path)?;
            open_directory(&path)
        };
        let (lower, upper, work) = (dir("lower")?, dir("upper")?, dir("work")?);
        fs::create_dir(&merged)?;
        fs::write(at.join("lower/file"), "")?;
        mount_overlay(&merged, lower.as_fd(), upper.as_fd(), work.as_fd())
    })()
    .map_err(step("mounting an overlay on the store's filesystem"))?;
    fs::remove_file(merged.join("file")).map_err(step("deleting a file in it"))?;
    unshare(CloneFlags::CLONE_NEWUSER)
        .map_err(errno)
        .map_err(step("a user namespace inside"))
}

fn try_overlay() -> Result<(), String> {
    let step = |what: &'static str| move |error: io::Error| format!("{what}: {error}");
    enter_private_mounts().map_err(step("a mount namespace"))?;
    let at = Path::new("/tmp");
    mount_tmpfs(at, 1 << 20, "mode=0700").map_err(step("a tmpfs"))?;
    let root = open_directory(at).map_err(step("a tmpfs"))?;
    check_user_attributes(root.as_fd()).map_err(|error| error.to_string())?;

    let dir = |name: &str| {
        let path = at.join(name);
        fs::create_dir(&path)?;
        open_directory(&path)
    };
    let merged = at.join("merged");
    let (lower, upper, work) = (|| {
        let layers = (dir("lower")?, dir("upper")?, dir("work")?);
        fs::create_dir(&merged)?;
        fs::write(at.join("lower/file"), "")?;
        fs::create_dir(at.join("lower/dir"))?;
        fs::write(at.join("lower/dir/inner"), "")?;
        Ok(layers)
    })()
    .map_err(step("the directories to overlay"))?;
    mount_overlay(&merged, lower.as_fd(), upper.as_fd(), work.as_fd())
        .map_err(step("mounting an overlay"))?;

    (|| {
        fs::remove_file(merged.join("file"))?;
        let whiteout = fs::symlink_metadata(at.join("upper/file"))?;
        match whiteout.file_type().is_char_device() && whiteout.rdev() == 0 {
            true => Ok(()),
            false => Err(io::Error::other("it left no whiteout")),
        }
    })()
    .map_err(step("deleting a file"))?;
    (|| {
        fs::remove_file(merged.join("dir/inner"))?;
        fs::remove_dir(merged.join("dir"))?;
        fs::create_dir(merged.join("dir"))?;
        let replaced = open_directory(&at.join("upper/dir"))?;
        let mut value = [0u8; 1];
        let read = unsafe {
            libc::fgetxattr(
                replaced.as_raw_fd(),
                c"user.overlay.opaque".as_ptr(),
                value.as_mut_ptr().cast(),
                value.len(),
            )
        };
        match read == 1 && value == *b"y" {
            true => Ok(()),
            false => Err(io::Error::other("it was not marked as replaced")),
        }
    })()
    .map_err(step("replacing a directory"))
}

/// Enter the isolation namespaces and reconstruct the root.
///
/// Returns `Ok` only in the child that becomes PID 1 of the new PID
/// namespace, with the root built in `plan.staging` and not entered yet. The
/// caller enters it with [`switch_root`] and hands the target to
/// [`run_as_init`], which keeps PID 1 free to reap the namespace's orphans.
/// The intermediate parent waits for that child and exits with its status, so
/// it never returns.
///
/// With `guard`, that many user namespaces may exist beneath a guard namespace,
/// and the one entered here is the first.
pub fn enter(plan: &IsolationPlan, guard: Option<u32>, handoff: RawFd) -> io::Result<()> {
    // Before any namespace remaps the caller, so every map written later
    // presents the host's numbers even though getuid stops answering with
    // them.
    capture_host_identity();
    // The guard namespace when this run builds its own from the host. A limit
    // of one is spent by the run's own namespace, so the target cannot create
    // one beneath it and regain capabilities over namespaces of its own.
    if let Some(limit) = guard {
        create_guard_namespace(limit)?;
    }

    // An identity map, not `0 {uid} 1`. What permits the mounts below is
    // CAP_SYS_ADMIN in the new user namespace, which its creator holds whatever
    // uid the map names, so mapping to 0 buys nothing and costs two things: a
    // program that refuses to run as root does, Electron and Chromium among
    // them, and D-Bus EXTERNAL authentication fails, because the client offers
    // the uid it sees while the daemon reads SO_PEERCRED and gets the real one.
    // Keeping the caller's uid leaves the keyring, and everything behind the
    // session bus, reachable.
    create_user_namespace(CloneFlags::empty(), host_identity())?;

    // UTS as well, so the target is not told the machine's name. Denying
    // /etc/hostname is not enough: `uname` is a syscall, and a program that
    // asks the kernel gets the real name however the filesystem is confined.
    // SysV segments, message queues, semaphores and POSIX mqueues are not
    // files, so no filesystem policy can reach them. Without this namespace
    // they are shared with every process of the same user outside the sandbox,
    // and `/proc/sysvipc` lists them.
    let mut flags = CloneFlags::CLONE_NEWNS
        | CloneFlags::CLONE_NEWPID
        | CloneFlags::CLONE_NEWUTS
        | CloneFlags::CLONE_NEWIPC;
    if plan.network {
        flags |= CloneFlags::CLONE_NEWNET;
    }
    unshare(flags).map_err(errno)?;
    set_hostname(SANDBOX_HOSTNAME)?;
    if plan.network {
        crate::backend::network::bring_loopback_up()?;
    }

    match unsafe { libc::fork() } {
        -1 => Err(io::Error::last_os_error()),
        0 => {
            // Child: PID 1 in the new PID namespace. It reconstructs the root
            // and returns so the caller can enter it, apply the remaining
            // confinement and start the target as its child.
            setup_root(plan, handoff)
        }
        pid => {
            // Parent: reap the sandbox's init and exit with its status. An init
            // that was killed took the target along and told of neither.
            // Never returns.
            let status = reap(pid as u32).map_or(FAILED, ExitStatus::into_raw);
            if libc::WIFSIGNALED(status) {
                let _ = send_status(handoff, status);
            }
            unsafe { libc::_exit(status_code(status)) }
        }
    }
}

/// Run the target as a child of PID 1 and wait for it, reaping orphans.
///
/// The caller of [`enter`] ends up as PID 1 of the sandbox's PID namespace,
/// and the kernel hands every orphaned process to PID 1 while reaping nothing
/// itself. Exec'ing the target directly would therefore make the target its
/// own init: every grandchild whose parent dies first would stay a zombie
/// holding a host PID for the rest of the run. Enough leaked zombies drain the
/// kernel's PID space, and then `fork` fails on the whole host.
///
/// Spawning the target as a child keeps PID 1 free to reap: this function
/// blocks on `waitpid(-1)`, discards whatever reparents to it, sends the
/// target's own status through `handoff`, and exits with its exit code, or
/// `128 + signal` when the target died by signal.
///
/// `open_files` limits the target alone, since a small number would leave this
/// process without the descriptors it starts the target with.
///
/// This process still holds the caller's environment and memory, so it is made
/// unreadable before the target exists. Executing the target undoes that for
/// the target alone.
///
/// Once the target has been executed, handles to this process and to the
/// target go to the supervising process through `handoff`.
///
/// Only a failure to start the target or to hand it over returns, so the
/// caller can report it through the usual spawn-error path. On success the
/// process never returns: it exits from inside.
pub(crate) fn run_as_init(
    target: &Target,
    env: &[(OsString, OsString)],
    open_files: Option<u64>,
    terminal: Option<Opening>,
    meeting: Option<Meeting>,
    handoff: RawFd,
) -> io::Result<()> {
    let mut command = Command::new(&target.program);
    command.args(&target.args);
    command.env_clear();
    for (key, value) in env {
        command.env(key, value);
    }
    if let Some(cwd) = &target.cwd {
        command.current_dir(cwd);
    }
    if unsafe { libc::prctl(libc::PR_SET_DUMPABLE, 0, 0, 0, 0) } != 0 {
        return Err(io::Error::last_os_error());
    }
    if let Some(count) = open_files {
        unsafe { command.pre_exec(move || set_open_files_limit(count)) };
    }
    if let Some(terminal) = terminal {
        unsafe { command.pre_exec(move || terminal.enter()) };
    }
    if let Some(meeting) = meeting {
        unsafe {
            command.pre_exec(move || {
                if let Meeting::Notified(_) = meeting {
                    be_readable()?;
                }
                meeting.keep()
            })
        };
    }
    execute_only(&mut command)?;
    let pid = command.spawn()?.id();
    let supervisor = hand_over(unsafe { OwnedFd::from_raw_fd(handoff) }, pid)?;
    let status = supervise(pid, terminal);
    let _ = send_status(supervisor.as_raw_fd(), status);
    unsafe { libc::_exit(status_code(status)) }
}

/// Have `command` fail where the kernel cannot execute its program, which is a
/// path. The standard library may give such a file to `sh` instead, depending
/// on what else is to be done before the execution. The variables that were set
/// on `command` are the whole environment.
pub(crate) fn execute_only(command: &mut Command) -> io::Result<()> {
    let text = |words: &[&OsStr]| CString::new(words.join(OsStr::new("=")).into_vec());
    let program = text(&[command.get_program()])?;
    let args = std::iter::once(command.get_program()).chain(command.get_args());
    let args = args
        .map(|arg| text(&[arg]))
        .collect::<Result<Vec<_>, _>>()?;
    let env = command.get_envs();
    let env = env.filter_map(|(key, value)| Some(text(&[key, value?])));
    let env = env.collect::<Result<Vec<_>, _>>()?;
    let pointers = |texts: &[CString]| -> Vec<*const libc::c_char> {
        let texts = texts.iter().map(|text| text.as_ptr());
        texts.chain([std::ptr::null()]).collect()
    };
    let execute = move || {
        let (args, env) = (pointers(&args), pointers(&env));
        unsafe { libc::execve(program.as_ptr(), args.as_ptr(), env.as_ptr()) };
        Err(io::Error::last_os_error())
    };
    unsafe { command.pre_exec(execute) };
    Ok(())
}

/// Let an observer on the host read this process, which has only the target's
/// execution before it.
fn be_readable() -> io::Result<()> {
    match unsafe { libc::prctl(libc::PR_SET_DUMPABLE, 1, 0, 0, 0) } {
        0 => Ok(()),
        _ => Err(io::Error::last_os_error()),
    }
}

/// The wait status of a process that exited with 1.
const FAILED: libc::c_int = 1 << 8;

/// Tell the supervising process how the target ended. An exit code alone
/// cannot, since a target may exit with the code a signal death is given.
fn send_status(handoff: RawFd, status: libc::c_int) -> io::Result<()> {
    let bytes = status.to_ne_bytes();
    let sent = unsafe {
        libc::send(
            handoff,
            bytes.as_ptr().cast(),
            bytes.len(),
            libc::MSG_NOSIGNAL,
        )
    };
    if sent < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

/// Read what [`send_status`] sent, once the run is over. A run that ended
/// before it could tell has sent nothing.
pub(crate) fn sent_status(handoff: &UnixStream) -> Option<ExitStatus> {
    let mut bytes = [0u8; size_of::<libc::c_int>()];
    let received = unsafe {
        libc::recv(
            handoff.as_raw_fd(),
            bytes.as_mut_ptr().cast(),
            bytes.len(),
            libc::MSG_DONTWAIT,
        )
    };
    (received == bytes.len() as isize)
        .then(|| ExitStatus::from_raw(libc::c_int::from_ne_bytes(bytes)))
}

/// Send handles to PID 1 and the target, and wait for them to be accepted.
///
/// The far end closes without an answer when it could not take the handles,
/// and the sandbox must not outlive the process that was to hold it. Returns
/// the connection to that process.
pub(crate) fn hand_over(handoff: OwnedFd, target: u32) -> io::Result<OwnedFd> {
    let init = PidFd::open(std::process::id())?;
    let target = PidFd::open(target)?;
    send_fds(
        handoff.as_raw_fd(),
        &[init.as_fd().as_raw_fd(), target.as_fd().as_raw_fd()],
    )?;
    let mut answer = [0u8; 1];
    let mut handoff = fs::File::from(handoff);
    handoff.read_exact(&mut answer)?;
    Ok(handoff.into())
}

/// Answer [`hand_over`]: the handles arrived and are held.
pub(crate) fn accept_handover(handoff: &UnixStream) -> io::Result<()> {
    let answer = [0u8; 1];
    let sent = unsafe {
        libc::send(
            handoff.as_raw_fd(),
            answer.as_ptr().cast(),
            answer.len(),
            libc::MSG_NOSIGNAL,
        )
    };
    if sent < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

/// Wait on every child, reaping the namespace's orphans, and report the
/// target's own status.
pub(crate) fn supervise(target: u32, terminal: Option<Opening>) -> libc::c_int {
    let mut status: libc::c_int = 0;
    let flags = terminal.map_or(0, |_| libc::WUNTRACED);
    loop {
        let pid = unsafe { libc::waitpid(-1, &mut status, flags) };
        if pid < 0 {
            if io::Error::last_os_error().kind() == io::ErrorKind::Interrupted {
                continue;
            }
            return FAILED;
        }
        if pid as u32 != target {
            continue;
        }
        match terminal {
            Some(terminal) if libc::WIFSTOPPED(status) => {
                terminal.stopped(pid, libc::WSTOPSIG(status));
            }
            _ => return status,
        }
    }
}

/// Exit code of a reaped child, counting a signal death as a shell would.
fn status_code(status: libc::c_int) -> i32 {
    if libc::WIFEXITED(status) {
        return libc::WEXITSTATUS(status);
    }
    if libc::WIFSIGNALED(status) {
        return 128 + libc::WTERMSIG(status);
    }
    1
}

fn setup_root(plan: &IsolationPlan, handoff: RawFd) -> io::Result<()> {
    // Make the whole tree private so our mount changes do not propagate.
    mount(
        None::<&str>,
        "/",
        None::<&str>,
        MsFlags::MS_REC | MsFlags::MS_PRIVATE,
        None::<&str>,
    )
    .map_err(errno)?;

    // Created exclusively by the parent before the run, so the mountpoint is
    // the one the parent's guard removes: the PID here is 1 in the new
    // namespace and would collide between concurrent runs.
    let new_root = plan.staging.clone();
    if !new_root.is_dir() {
        return Err(io::Error::other(format!(
            "the staging directory `{}` is missing",
            new_root.display()
        )));
    }
    mount(
        Some("tmpfs"),
        &new_root,
        Some("tmpfs"),
        MsFlags::empty(),
        Some("mode=0755"),
    )
    .map_err(errno)?;

    // The private /tmp goes first: a shared /tmp is a channel between every
    // program on the machine, so the target gets its own, discarded with the
    // namespace. It must precede the binds, because a granted path *under* /tmp
    // has to land inside this tmpfs rather than be covered by it.
    if plan.private_tmp {
        let target = new_root.join("tmp");
        if let Some(dir) = &plan.tmp_dir {
            // A bind of a disk directory, which covers the host's /tmp just as
            // the tmpfs would, but on disk. The directory is the caller's to
            // create and to bound.
            fs::create_dir_all(&target)?;
            mount(
                Some(dir),
                &target,
                None::<&str>,
                MsFlags::MS_BIND | MsFlags::MS_REC,
                None::<&str>,
            )
            .map_err(errno)?;
        } else {
            mount_tmpfs(&target, plan.tmp_bytes, "mode=1777")?;
        }
    }

    // The private home goes before the binds, so that a granted path *inside*
    // the home lands within the private one rather than being covered by it.
    if let Some((host, inside)) = &plan.home {
        let target = new_root.join(inside.strip_prefix("/").unwrap_or(inside));
        fs::create_dir_all(&target)?;
        mount(
            Some(host),
            &target,
            None::<&str>,
            MsFlags::MS_BIND | MsFlags::MS_REC,
            None::<&str>,
        )
        .map_err(errno)?;
    }

    for (source, at) in &plan.caches {
        let relative = at.strip_prefix("/").unwrap_or(at);
        make_beneath(&new_root, relative, true)
            .and_then(|(_, target)| bind_writable(open_directory(source)?.as_fd(), target.as_fd()))
            .map_err(|error| {
                let at = at.display();
                io::Error::new(error.kind(), format!("the shared cache at `{at}`: {error}"))
            })?;
    }

    if !plan.run_files.is_empty() {
        mount_tmpfs(&new_root.join("run"), plan.tmp_bytes, "mode=0755")?;
        fs::create_dir_all(new_root.join("var"))?;
    }
    for (at, text) in &plan.run_files {
        let at = new_root.join(at.strip_prefix("/").unwrap_or(at));
        if let Some(dir) = at.parent() {
            fs::create_dir_all(dir)?;
        }
        fs::write(at, text)?;
    }

    // The per-run runtime directory goes before the binds too, because the
    // relayed sockets bind into it. It is the target's own: mode 0700 on a
    // tmpfs mounted under the run's identity mapping means only the target's
    // uid reaches it, which is what a session runtime directory is for.
    if let Some(dir) = &plan.runtime_dir {
        let target = new_root.join(dir.strip_prefix("/").unwrap_or(dir));
        mount_tmpfs(&target, plan.tmp_bytes, "mode=0700")?;
    }

    for bind in &plan.binds {
        bind_into(&new_root, bind, plan.read_only_binds)?;
    }

    // After the binds, which is what creates the directories these sit in.
    for link in &plan.links {
        let relative = link.at.strip_prefix("/").unwrap_or(&link.at);
        let at = new_root.join(relative);
        // A mountpoint from an earlier run can still be sitting here: the private
        // home persists, and a bind of a path beneath it leaves the empty file
        // that anchored the mount. That leftover is not a mount now, and letting
        // it stand would shadow the link with an empty, unexecutable file.
        if let Ok(meta) = at.symlink_metadata() {
            let replaceable = meta.file_type().is_symlink() || (meta.is_file() && meta.len() == 0);
            if !replaceable {
                continue;
            }
            fs::remove_file(&at)?;
        }
        if let Some(parent) = at.parent() {
            fs::create_dir_all(parent)?;
        }
        std::os::unix::fs::symlink(&link.to, &at)?;
    }

    // After the binds, so that a bind covering /dev does not hide it.
    if plan.private_shm {
        mount_tmpfs(&new_root.join("dev/shm"), plan.shm_bytes, "mode=1777")?;
    }

    // A devpts instance of the run's own, over whatever was bound at
    // /dev/pts. Binding the host's is not enough and not even right: the
    // kernel resolves /dev/ptmx through the devpts mounted at /dev/pts in the
    // same mount namespace, and a bind into a reconstructed /dev breaks that
    // association, so opening it returns ENOENT and every pty allocation
    // fails. `forkpty(3) failed` is what a terminal makes of that. An
    // instance of its own also keeps the run's terminals off the host's,
    // which is the answer a sandbox wants anyway.
    if plan.devpts {
        let pts = new_root.join("dev/pts");
        fs::create_dir_all(&pts)?;
        mount(
            Some("devpts"),
            &pts,
            Some("devpts"),
            MsFlags::MS_NOSUID | MsFlags::MS_NOEXEC,
            Some("newinstance,ptmxmode=0666,mode=0620"),
        )
        .map_err(errno)?;
        // The multiplexer has to come from this instance. The node bound from
        // the host answers for the host's.
        let ptmx = new_root.join("dev/ptmx");
        if !ptmx.exists() {
            let _ = fs::File::create(&ptmx);
        }
        mount(
            Some(&pts.join("ptmx")),
            &ptmx,
            None::<&str>,
            MsFlags::MS_BIND,
            None::<&str>,
        )
        .map_err(errno)?;
    }

    // After the binds, so that it covers the project inside a granted parent,
    // and before the covers and the read-only remounts, which have to apply to
    // what the target sees.
    if let Some(overlay) = &plan.overlay {
        let layer = mount_workspace(&new_root, overlay).map_err(|error| {
            let what = match overlay.layer {
                Layer::Project => "the project cannot be written",
                _ => "the workspace overlay",
            };
            io::Error::other(format!("{what}: {error}"))
        })?;
        if let Some(layer) = layer {
            send_fds(handoff, &[layer.as_raw_fd()])?;
        }
    }

    conceal_all(&new_root, &plan.conceal)?;
    if let Some(source) = &plan.ca_bundle_source {
        let landed = mount_ca_bundle(&new_root, source, &plan.ca_bundle_overlays)?;
        if landed == 0 {
            return Err(io::Error::other(
                "the CA bundle could not be placed: none of the system trust \
                 paths reached the sandbox root, so intercepted hosts would be \
                 untrusted; the run is refused",
            ));
        }
    }
    keep_mounts(&new_root, &plan.held)?;
    keep_mounts(&new_root, &plan.writable)?;
    remount_read_only(&new_root, &plan.read_only)?;

    // A fresh /proc, meaningful because we are in a new PID namespace.
    let proc_dir = new_root.join("proc");
    fs::create_dir_all(&proc_dir)?;
    mount(
        Some("proc"),
        &proc_dir,
        Some("proc"),
        MsFlags::empty(),
        None::<&str>,
    )
    .map_err(errno)?;

    fs::create_dir_all(new_root.join(OLD_ROOT))?;
    Ok(())
}

/// What the host's root is called while the new one is entered.
const OLD_ROOT: &str = ".oldroot";

/// Enter the root [`enter`] built in `staging`, let go of the host's, and start
/// in `cwd`.
pub(crate) fn switch_root(staging: &Path, cwd: &Path) -> io::Result<()> {
    pivot_root(staging, &staging.join(OLD_ROOT)).map_err(errno)?;
    chdir("/").map_err(errno)?;
    let old_root = Path::new("/").join(OLD_ROOT);
    umount2(&old_root, MntFlags::MNT_DETACH).map_err(errno)?;
    let _ = fs::remove_dir(old_root);

    // Back into the directory the target was invoked from, so relative paths
    // resolve the way they do outside the sandbox.
    if chdir(cwd).is_err() {
        chdir("/").map_err(errno)?;
    }
    Ok(())
}

/// Make the root itself read-only, and nothing mounted in it.
pub(crate) fn close_root() -> io::Result<()> {
    mount(
        None::<&str>,
        "/",
        None::<&str>,
        MsFlags::MS_REMOUNT | MsFlags::MS_BIND | MsFlags::MS_RDONLY,
        None::<&str>,
    )
    .map_err(errno)
}

/// The bytes of a layer's cap for each entry it may hold. An empty file takes
/// about as much memory, which the size of the filesystem leaves out.
const BYTES_PER_ENTRY: u64 = 1024;

/// Mount `overlay` in the staged root. Returns the root of a layer in memory,
/// which no path in the sandbox leads to.
fn mount_workspace(new_root: &Path, overlay: &Overlay) -> io::Result<Option<OwnedFd>> {
    let lower = open_directory(&overlay.project)?;
    let meta = fs::File::from(lower.try_clone()?).metadata()?;
    if (meta.dev(), meta.ino()) != overlay.identity {
        return Err(io::Error::other(format!(
            "`{}` was replaced while the run was set up",
            overlay.project.display()
        )));
    }
    let relative = overlay
        .visible
        .strip_prefix("/")
        .unwrap_or(&overlay.visible);
    let place = |upper: OwnedFd, work: OwnedFd| {
        let (target, _held) = make_beneath(new_root, relative, true)?;
        mount_overlay(&target, lower.as_fd(), upper.as_fd(), work.as_fd())
    };

    let cap = match &overlay.layer {
        Layer::Project => {
            let (_, target) = make_beneath(new_root, relative, true)?;
            bind_writable(lower.as_fd(), target.as_fd())?;
            return Ok(None);
        }
        Layer::Memory(cap) => *cap,
        Layer::Disk { upper, work } => {
            place(open_directory(upper)?, open_directory(work)?)?;
            return Ok(None);
        }
    };
    let scratch = new_root.join(".bailey-layer");
    let entries = (cap / BYTES_PER_ENTRY).max(1024);
    mount_tmpfs(&scratch, cap, &format!("mode=0700,nr_inodes={entries}"))?;
    let layer = open_directory(&scratch)?;
    check_user_attributes(layer.as_fd())?;
    for (name, mode) in [("upper", meta.mode() & 0o1777), ("work", 0o700)] {
        let dir = scratch.join(name);
        fs::create_dir(&dir)?;
        fs::set_permissions(&dir, fs::Permissions::from_mode(mode))?;
    }
    place(
        open_directory(&scratch.join("upper"))?,
        open_directory(&scratch.join("work"))?,
    )?;
    umount2(&scratch, MntFlags::MNT_DETACH).map_err(errno)?;
    fs::remove_dir(&scratch)?;
    Ok(Some(layer))
}

/// Mount an overlay of `lower` on `target`, with its changes in `upper`.
///
/// It keeps the `noexec` of the mount the lower directory is on, which an
/// overlay does not take over by itself.
fn mount_overlay(
    target: &Path,
    lower: BorrowedFd<'_>,
    upper: BorrowedFd<'_>,
    work: BorrowedFd<'_>,
) -> io::Result<()> {
    let mut flags = MsFlags::MS_NOSUID | MsFlags::MS_NODEV;
    if nix::sys::statvfs::fstatvfs(lower)
        .map_err(errno)?
        .flags()
        .contains(nix::sys::statvfs::FsFlags::ST_NOEXEC)
    {
        flags |= MsFlags::MS_NOEXEC;
    }
    let options = format!(
        "lowerdir=/proc/self/fd/{},upperdir=/proc/self/fd/{},workdir=/proc/self/fd/{},userxattr",
        lower.as_raw_fd(),
        upper.as_raw_fd(),
        work.as_raw_fd()
    );
    mount(
        Some("overlay"),
        target,
        Some("overlay"),
        flags,
        Some(options.as_str()),
    )
    .map_err(errno)
}

fn check_user_attributes(dir: BorrowedFd<'_>) -> io::Result<()> {
    keeps_user_attributes(dir).map_err(|error| {
        io::Error::other(format!(
            "tmpfs does not hold user extended attributes here, which needs Linux 6.6 or later, \
             while `storage = \"disk\"` does not: {error}"
        ))
    })
}

/// Fail unless the filesystem of `dir` keeps the extended attributes an
/// overlay mounted by a user records its state in.
pub(crate) fn keeps_user_attributes(dir: BorrowedFd<'_>) -> io::Result<()> {
    let name = c"user.bailey";
    let kept =
        unsafe { libc::fsetxattr(dir.as_raw_fd(), name.as_ptr(), [1u8].as_ptr().cast(), 1, 0) }
            == 0
            && unsafe { libc::fremovexattr(dir.as_raw_fd(), name.as_ptr()) } == 0;
    match kept {
        true => Ok(()),
        false => Err(io::Error::last_os_error()),
    }
}

fn open_directory(path: &Path) -> io::Result<OwnedFd> {
    fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW)
        .open(path)
        .map(OwnedFd::from)
}

/// Mount a fresh tmpfs, creating the mountpoint first.
fn mount_tmpfs(target: &Path, size_bytes: u64, mode: &str) -> io::Result<()> {
    fs::create_dir_all(target)?;
    mount(
        Some("tmpfs"),
        target,
        Some("tmpfs"),
        MsFlags::MS_NOSUID | MsFlags::MS_NODEV,
        Some(format!("size={size_bytes},{mode}").as_str()),
    )
    .map_err(errno)
}

/// Give each path a mount of its own, which a read-only remount of a directory
/// above it leaves alone, and which cannot be renamed. A link has none: what it
/// leads to is granted, or not, by its own path.
fn keep_mounts(new_root: &Path, paths: &[PathBuf]) -> io::Result<()> {
    for path in paths {
        let named = path.strip_prefix("/").unwrap_or(path);
        let resolved = parent_in_root(new_root, named)?;
        let Some((target, held)) = resolve_beneath(new_root, &resolved)? else {
            continue;
        };
        if fs::File::from(held.try_clone()?).metadata()?.is_symlink() {
            continue;
        }
        mount(
            Some(&target),
            &target,
            None::<&str>,
            MsFlags::MS_BIND | MsFlags::MS_REC,
            None::<&str>,
        )
        .map_err(errno)?;
    }
    Ok(())
}

/// Re-mount each read-only path over itself, read-only.
///
/// This is the one way to take write access away from part of a granted
/// hierarchy: Landlock rules only ever add rights, but a read-only mount is
/// enforced by the VFS whatever the ruleset says. The contents stay readable,
/// which is what distinguishes this from concealment.
fn remount_read_only(new_root: &Path, paths: &[ReadOnly]) -> io::Result<()> {
    for entry in paths {
        let path = &entry.visible;
        let named = path.strip_prefix("/").unwrap_or(path);
        // A directory on the way may be a link the root carries, such as
        // `/usr/sbin` inside a bound `/usr`. The walk below stops at links, so
        // the parent is resolved first, inside the root, where the link leads.
        let resolved = parent_in_root(new_root, named)?;
        let relative = resolved.as_path();
        if resolve_beneath(new_root, relative)?.is_none() {
            // A path this host does not have was never bound, so there is
            // nothing to remount and nothing to protect: a policy may name
            // something a given host lacks. A path that does exist and is still
            // not in the root is a path the sandbox lost, which is the case a
            // silent skip turned into a writable host file.
            //
            // The existence test is asked of the host spelling. The visible one
            // is where the mount goes, and for a relocated grant that is a name
            // the host has never heard of, so asking it there answers nothing
            // and a lost path is skipped in silence.
            if entry.host.exists() {
                return Err(io::Error::other(format!(
                    "the read-only path {} exists on the host but is not in the \
                     sandbox root, so it cannot be remounted read-only",
                    entry.host.display()
                )));
            }
            continue;
        }
        let target = new_root.join(relative);
        // A link at the named path is refused only when following it would leave
        // the sandbox. `mount` follows the final component, so a link pointing
        // outside the root lands the read-only bind on its destination and
        // leaves the named path writable against the host. A link that stays
        // inside is the ordinary case: bailey recreates a symlinked target as a
        // link rather than binding through it, and the destination is itself
        // bound and remounted in its own right, so there is nothing to move.
        // A link whose destination, resolved under the new root, is not there is
        // one that leaves the sandbox: the kernel will follow it to the host and
        // the read-only bind lands wherever that goes. A link that does resolve
        // inside is the ordinary case, including bailey's own recreated links for
        // symlinked targets, and its destination is bound and remounted in its
        // own right.
        let link_target = std::fs::read_link(&target).ok();
        let escapes = link_target
            .as_ref()
            .is_some_and(|to| !resolves_inside(new_root, &target, to));
        if let Some(to) = link_target.filter(|_| escapes) {
            return Err(io::Error::other(format!(
                "the read-only path {} is a symlink to {}, which leaves the \
                 sandbox, and a read-only mount cannot be placed on one: the \
                 kernel follows the link when the mount is placed by its path",
                path.display(),
                to.display()
            )));
        }
        mount(
            Some(&target),
            &target,
            None::<&str>,
            MsFlags::MS_BIND | MsFlags::MS_REC,
            None::<&str>,
        )
        .map_err(errno)?;
        let carried = mount_bits(&target)?;
        mount(
            None::<&str>,
            &target,
            None::<&str>,
            MsFlags::MS_REMOUNT
                | MsFlags::MS_BIND
                | MsFlags::MS_REC
                | MsFlags::MS_RDONLY
                | locked_flags(carried),
            None::<&str>,
        )
        .map_err(errno)?;
    }
    Ok(())
}

/// The flags that the kernel reports for the mount that holds `path`.
///
/// `nix` drops every flag that the headers of the target do not name, and
/// those of musl do not name relatime.
fn mount_bits(path: &Path) -> io::Result<libc::c_ulong> {
    let path = CString::new(path.as_os_str().as_bytes())?;
    let mut stat = std::mem::MaybeUninit::<libc::statvfs>::uninit();
    // SAFETY: `path` ends with a NUL and `stat` has room for the result.
    if unsafe { libc::statvfs(path.as_ptr(), stat.as_mut_ptr()) } != 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: a successful call has filled `stat`.
    Ok(unsafe { stat.assume_init() }.f_flag)
}

/// The flags of a mount that a remount inside a user namespace must repeat.
///
/// A mount inherited from a more privileged namespace has nosuid, nodev,
/// noexec and its atime mode locked, and a remount that leaves one out is
/// refused with EPERM. A read grant beneath a `nosuid,nodev` /tmp failed every
/// run that way. `bits` is what [`mount_bits`] reports for the mount.
fn locked_flags(bits: libc::c_ulong) -> MsFlags {
    // The kernel reports this on musl as well, but musl's headers do not name
    // it, and both shipped binaries are musl.
    const ST_RELATIME: libc::c_ulong = 0x1000;
    let pairs = [
        (libc::ST_NOSUID, MsFlags::MS_NOSUID),
        (libc::ST_NODEV, MsFlags::MS_NODEV),
        (libc::ST_NOEXEC, MsFlags::MS_NOEXEC),
        (libc::ST_NOATIME, MsFlags::MS_NOATIME),
        (libc::ST_NODIRATIME, MsFlags::MS_NODIRATIME),
        (ST_RELATIME, MsFlags::MS_RELATIME),
    ];
    let mut flags = MsFlags::empty();
    for (reported, carried) in pairs {
        if bits & reported != 0 {
            flags |= carried;
        }
    }
    // A remount that names no atime mode gets relatime, so a strictatime
    // mount has to say so or it too is refused.
    if bits & (libc::ST_NOATIME | ST_RELATIME) == 0 {
        flags |= MsFlags::MS_STRICTATIME;
    }
    flags
}

/// Cover each denied path that survived into the new root.
///
/// Directories are replaced by an empty read-only tmpfs. Files are covered by a
/// bind of an empty placeholder, which is unlinked once the binds hold a
/// reference to it. Read-only is enforced by the mount rather than by the mode
/// bits, which the target could otherwise bypass as root inside its own user
/// namespace.
fn conceal_all(new_root: &Path, conceal: &[Conceal]) -> io::Result<()> {
    let placeholder = new_root.join(".bailey-empty");
    let needs_placeholder = conceal.iter().any(|item| !item.is_dir);
    if needs_placeholder {
        fs::File::create(&placeholder)?;
    }

    for item in conceal {
        let relative = item.path.strip_prefix("/").unwrap_or(&item.path);
        let Some((target, _held)) = resolve_beneath(new_root, relative)? else {
            continue;
        };
        if item.is_dir {
            mount(
                Some("tmpfs"),
                &target,
                Some("tmpfs"),
                MsFlags::MS_RDONLY | MsFlags::MS_NOSUID | MsFlags::MS_NODEV,
                Some("mode=0000"),
            )
            .map_err(errno)?;
        } else {
            mount(
                Some(&placeholder),
                &target,
                None::<&str>,
                MsFlags::MS_BIND,
                None::<&str>,
            )
            .map_err(errno)?;
            // Named by its real path, not by the descriptor: the bind above
            // made a mount the descriptor does not refer to, so a remount of
            // `/proc/self/fd/N` finds nothing there and fails the whole run.
            // The same reason `remount_read_only` names its target this way.
            mount(
                None::<&str>,
                &new_root.join(relative),
                None::<&str>,
                MsFlags::MS_REMOUNT | MsFlags::MS_BIND | MsFlags::MS_RDONLY,
                None::<&str>,
            )
            .map_err(errno)?;
        }
    }

    if needs_placeholder {
        let _ = fs::remove_file(&placeholder);
    }
    Ok(())
}

/// Bind the per-run trust bundle read-only over each system trust path the
/// root carries.
///
/// The bundle is public material: the host's own certificates and the run's
/// CA. The mount is the only way it enters the target's view, so a swapped
/// path cannot change what the target reads. A symlink at a covered path is
/// mounted through, which lands the bundle on its destination, the way a
/// distribution lays its bundle out; a symlink that leaves the sandbox is
/// refused, the same rule the read-only islands apply.
///
/// @returns how many paths the bundle landed on.
fn mount_ca_bundle(new_root: &Path, source: &Path, overlays: &[PathBuf]) -> io::Result<usize> {
    let mut landed = 0;
    for path in overlays {
        let relative = path.strip_prefix("/").unwrap_or(path);
        let Some((target, _held)) = resolve_beneath(new_root, relative)? else {
            continue;
        };
        let visible = new_root.join(relative);
        if let Ok(to) = std::fs::read_link(&visible)
            && !resolves_inside(new_root, &visible, &to)
        {
            return Err(io::Error::other(format!(
                "the trust bundle path {} is a symlink to {}, which leaves \
                 the sandbox, and the CA bundle cannot be placed on one",
                path.display(),
                to.display()
            )));
        }
        mount(
            Some(source),
            &target,
            None::<&str>,
            MsFlags::MS_BIND,
            None::<&str>,
        )
        .map_err(|err| {
            io::Error::other(format!(
                "binding the CA bundle {} onto {}: {err}",
                source.display(),
                path.display()
            ))
        })?;
        // Named by its real path rather than the descriptor, for the same
        // reason `conceal_all` names its target that way. The mount inherits
        // its flags from the host filesystem the bundle sits on, so the
        // remount repeats what `locked_flags` says the kernel refuses to see
        // dropped, exactly as `remount_read_only` does for its grants.
        let carried = mount_bits(&visible).map_err(|err| {
            io::Error::other(format!(
                "reading the mount flags of the CA bundle at {}: {err}",
                path.display()
            ))
        })?;
        mount(
            None::<&str>,
            &visible,
            None::<&str>,
            MsFlags::MS_REMOUNT | MsFlags::MS_BIND | MsFlags::MS_RDONLY | locked_flags(carried),
            None::<&str>,
        )
        .map_err(|err| {
            io::Error::other(format!(
                "remounting the CA bundle at {} read-only: {err}",
                path.display()
            ))
        })?;
        landed += 1;
    }
    Ok(landed)
}

/// Open `path` beneath `dir`, close-on-exec, with the lookup held to the
/// `RESOLVE_` flags in `resolve`.
pub(crate) fn openat2(
    dir: BorrowedFd<'_>,
    path: &Path,
    flags: libc::c_int,
    resolve: u64,
) -> io::Result<OwnedFd> {
    let path = CString::new(path.as_os_str().as_encoded_bytes())?;
    let how = OpenHow {
        flags: (flags | libc::O_CLOEXEC) as u64,
        mode: 0,
        resolve,
    };
    let fd = unsafe {
        libc::syscall(
            libc::SYS_openat2,
            dir.as_raw_fd(),
            path.as_ptr(),
            &how as *const OpenHow,
            std::mem::size_of::<OpenHow>(),
        )
    };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(unsafe { OwnedFd::from_raw_fd(fd as i32) })
}

/// `struct open_how`, the argument `openat2` takes.
#[repr(C)]
struct OpenHow {
    flags: u64,
    mode: u64,
    resolve: u64,
}

/// `RESOLVE_IN_ROOT`: absolute links and `..` stay beneath the starting
/// directory, so nothing resolved this way can leave the sandbox root.
const RESOLVE_IN_ROOT: u64 = 0x10;
/// `RESOLVE_BENEATH`: a lookup that would leave the starting directory fails.
pub(crate) const RESOLVE_BENEATH: u64 = 0x08;
/// `RESOLVE_NO_SYMLINKS`: no symlink is followed.
pub(crate) const RESOLVE_NO_SYMLINKS: u64 = 0x04;
/// `RESOLVE_NO_XDEV`: no mount is crossed.
pub(crate) const RESOLVE_NO_XDEV: u64 = 0x01;
/// `RESOLVE_NO_MAGICLINKS`: `/proc/<pid>/fd` style links are refused.
pub(crate) const RESOLVE_NO_MAGICLINKS: u64 = 0x02;

/// `relative` with the links in its parent directories resolved inside
/// `root`, and its final component kept as named.
///
/// Links are followed only as far as the root reaches: an absolute link or a
/// `..` resolves against `root` itself, never the host. A parent that does
/// not exist is returned as named, so the caller's own existence check
/// answers for it.
fn parent_in_root(root: &Path, relative: &Path) -> io::Result<PathBuf> {
    let (Some(parent), Some(name)) = (relative.parent(), relative.file_name()) else {
        return Ok(relative.to_path_buf());
    };
    if parent.as_os_str().is_empty() {
        return Ok(relative.to_path_buf());
    }
    let root_c = CString::new(root.as_os_str().as_encoded_bytes())
        .map_err(|_| io::Error::other("the sandbox root holds a nul"))?;
    let root_fd = unsafe {
        libc::open(
            root_c.as_ptr(),
            libc::O_PATH | libc::O_DIRECTORY | libc::O_CLOEXEC,
        )
    };
    if root_fd < 0 {
        return Err(io::Error::last_os_error());
    }
    let root_fd = unsafe { OwnedFd::from_raw_fd(root_fd) };
    let fd = match openat2(
        root_fd.as_fd(),
        parent,
        libc::O_PATH | libc::O_DIRECTORY,
        RESOLVE_IN_ROOT | RESOLVE_NO_MAGICLINKS,
    ) {
        Ok(fd) => fd,
        Err(error) => {
            return match error.raw_os_error() {
                Some(libc::ENOENT) | Some(libc::ENOTDIR) => Ok(relative.to_path_buf()),
                _ => Err(error),
            };
        }
    };
    let landed = std::fs::read_link(format!("/proc/self/fd/{}", fd.as_raw_fd()))?;
    let inside = landed
        .strip_prefix(root)
        .map(Path::to_path_buf)
        .map_err(|_| {
            io::Error::other(format!(
                "the read-only path {} resolved outside the sandbox root",
                relative.display()
            ))
        })?;
    Ok(inside.join(name))
}

/// Resolve an existing path beneath `root` without following a symlink.
///
/// The companion to [`make_beneath`] for steps that mount over something that
/// is already there. A planted link would otherwise move the concealment or
/// the read-only cover somewhere other than the path it was written for,
/// leaving the one it names uncovered.
///
/// @returns `None` when the path is simply not there, which is not an error:
/// a policy may name something this run did not bind.
fn resolve_beneath(root: &Path, relative: &Path) -> io::Result<Option<(PathBuf, OwnedFd)>> {
    let root_c = CString::new(root.as_os_str().as_encoded_bytes())
        .map_err(|_| io::Error::other("the sandbox root holds a nul"))?;
    let fd = unsafe {
        libc::open(
            root_c.as_ptr(),
            libc::O_PATH | libc::O_DIRECTORY | libc::O_CLOEXEC,
        )
    };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    let mut dir = unsafe { OwnedFd::from_raw_fd(fd) };

    let components: Vec<_> = relative.components().collect();
    for (index, component) in components.iter().enumerate() {
        let std::path::Component::Normal(name) = component else {
            return Ok(None);
        };
        let Ok(name) = CString::new(name.as_encoded_bytes()) else {
            return Ok(None);
        };
        let last = index + 1 == components.len();
        let flags = if last {
            libc::O_PATH | libc::O_NOFOLLOW | libc::O_CLOEXEC
        } else {
            libc::O_PATH | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC
        };
        let opened = unsafe { libc::openat(dir.as_raw_fd(), name.as_ptr(), flags) };
        if opened < 0 {
            let error = io::Error::last_os_error();
            return match error.kind() {
                io::ErrorKind::NotFound => Ok(None),
                _ => Err(error),
            };
        }
        dir = unsafe { OwnedFd::from_raw_fd(opened) };
    }

    let path = PathBuf::from(format!("/proc/self/fd/{}", dir.as_raw_fd()));
    Ok(Some((path, dir)))
}

/// Whether a link at `target` points somewhere still inside `root`.
///
/// The question is the one the guard is asking: does following this link leave
/// the sandbox. `Path::join` does not normalise, so a relative destination
/// written with `..` keeps those components, and an `exists()` on the joined
/// form then asks the host about a path that has already climbed out of the
/// root. The components are walked here instead, so a `..` that would rise
/// above the root is what answers no, and the destination is only asked about
/// once it is known to be inside.
fn resolves_inside(root: &Path, target: &Path, to: &Path) -> bool {
    let joined = if to.is_absolute() {
        root.join(to.strip_prefix("/").unwrap_or(to))
    } else {
        match target.parent() {
            Some(parent) => parent.join(to),
            None => return false,
        }
    };
    let Ok(rest) = joined.strip_prefix(root) else {
        return false;
    };
    let mut inside = root.to_path_buf();
    for component in rest.components() {
        match component {
            std::path::Component::Normal(name) => inside.push(name),
            std::path::Component::ParentDir => {
                if inside == root {
                    return false;
                }
                if !inside.pop() {
                    return false;
                }
            }
            std::path::Component::CurDir => {}
            // A root or a prefix is not a destination beneath the root.
            _ => return false,
        }
    }
    inside.starts_with(root) && inside.exists()
}

/// Create a path beneath `root` without following a symlink on the way.
///
/// The private home is a directory the target writes and bailey reuses on the
/// next run, and graft points are created inside it while the sandbox is being
/// built: as the invoking user, before any policy applies. A link left there
/// would otherwise be followed, and `create_dir_all` would make directories at
/// its destination somewhere else on the host entirely.
///
/// Each component is opened with `O_NOFOLLOW`, so a link is an error rather
/// than a redirect. The descriptor is returned with the path, because
/// `/proc/self/fd` only names it while it is open, and it names what was
/// opened rather than walking the components again.
fn make_beneath(root: &Path, relative: &Path, is_dir: bool) -> io::Result<(PathBuf, OwnedFd)> {
    fn name_of(component: std::path::Component<'_>) -> io::Result<CString> {
        match component {
            std::path::Component::Normal(name) => CString::new(name.as_encoded_bytes())
                .map_err(|_| io::Error::other("a graft point name holds a nul")),
            _ => Err(io::Error::other("a graft point must be a plain path")),
        }
    }

    fn owned(fd: libc::c_int) -> io::Result<OwnedFd> {
        if fd < 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(unsafe { OwnedFd::from_raw_fd(fd) })
    }

    let root_c = CString::new(root.as_os_str().as_encoded_bytes())
        .map_err(|_| io::Error::other("the sandbox root holds a nul"))?;
    let mut dir = owned(unsafe {
        libc::open(
            root_c.as_ptr(),
            libc::O_PATH | libc::O_DIRECTORY | libc::O_CLOEXEC,
        )
    })?;

    let components: Vec<_> = relative.components().collect();
    for (index, component) in components.iter().enumerate() {
        let name = name_of(*component)?;
        let last = index + 1 == components.len();

        if last && !is_dir {
            // A bind mount needs a mountpoint of a matching kind. `O_NOFOLLOW`
            // refuses an existing link rather than truncating what it points at.
            let made = owned(unsafe {
                libc::openat(
                    dir.as_raw_fd(),
                    name.as_ptr(),
                    libc::O_CREAT | libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
                    0o644,
                )
            })?;
            let path = PathBuf::from(format!("/proc/self/fd/{}", made.as_raw_fd()));
            return Ok((path, made));
        }

        if unsafe { libc::mkdirat(dir.as_raw_fd(), name.as_ptr(), 0o755) } != 0 {
            let error = io::Error::last_os_error();
            if error.kind() != io::ErrorKind::AlreadyExists {
                return Err(error);
            }
        }
        dir = owned(unsafe {
            libc::openat(
                dir.as_raw_fd(),
                name.as_ptr(),
                libc::O_PATH | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
            )
        })
        .map_err(|error| {
            io::Error::new(
                error.kind(),
                format!(
                    "refusing to build {} through {name:?}: {error}",
                    relative.display()
                ),
            )
        })?;
    }

    let path = PathBuf::from(format!("/proc/self/fd/{}", dir.as_raw_fd()));
    Ok((path, dir))
}

fn bind_into(new_root: &Path, bind: &BindMount, read_only: bool) -> io::Result<()> {
    let relative = bind.at.strip_prefix("/").unwrap_or(&bind.at);
    // Held until the mount is done: the path names the descriptor.
    let (target, held) = make_beneath(new_root, relative, bind.is_dir)?;
    if read_only {
        return bind_read_only(&bind.source, held.as_fd()).map_err(|error| {
            io::Error::new(
                error.kind(),
                format!("`{}` read-only: {error}", bind.source.display()),
            )
        });
    }

    mount(
        Some(&bind.source),
        &target,
        None::<&str>,
        MsFlags::MS_BIND | MsFlags::MS_REC,
        None::<&str>,
    )
    .map_err(errno)
}

const MOUNT_ATTR_RDONLY: u64 = 1;
const MOUNT_ATTR_NOSUID: u64 = 2;
const MOUNT_ATTR_NODEV: u64 = 4;

/// Mount `source` and everything mounted in it over `target`, read-only from
/// the moment it is there.
fn bind_read_only(source: &Path, target: BorrowedFd<'_>) -> io::Result<()> {
    let tree = clone_mounts(source)?;
    set_mount_attributes(&tree, libc::AT_RECURSIVE, MOUNT_ATTR_RDONLY, 0)?;
    attach_mounts(&tree, target)
}

/// Bind the directory `source` at `target` so that it can be written, with every
/// mount beneath it read-only.
fn bind_writable(source: BorrowedFd<'_>, target: BorrowedFd<'_>) -> io::Result<()> {
    let source = format!("/proc/self/fd/{}", source.as_raw_fd());
    let tree = clone_mounts(Path::new(&source))?;
    let closed = MOUNT_ATTR_RDONLY | MOUNT_ATTR_NOSUID | MOUNT_ATTR_NODEV;
    set_mount_attributes(&tree, libc::AT_RECURSIVE, closed, 0)?;
    set_mount_attributes(&tree, 0, 0, MOUNT_ATTR_RDONLY)?;
    attach_mounts(&tree, target)
}

/// A copy of the mount at `source` and of those beneath it, which is nowhere yet.
fn clone_mounts(source: &Path) -> io::Result<OwnedFd> {
    const OPEN_TREE_CLONE: libc::c_uint = 1;

    let source = CString::new(source.as_os_str().as_encoded_bytes())?;
    let tree = unsafe {
        libc::syscall(
            libc::SYS_open_tree,
            libc::AT_FDCWD,
            source.as_ptr(),
            OPEN_TREE_CLONE | (libc::O_CLOEXEC | libc::AT_RECURSIVE) as libc::c_uint,
        )
    };
    match tree {
        -1 => Err(io::Error::last_os_error()),
        tree => Ok(unsafe { OwnedFd::from_raw_fd(tree as RawFd) }),
    }
}

fn set_mount_attributes(
    tree: &OwnedFd,
    flags: libc::c_int,
    set: u64,
    clear: u64,
) -> io::Result<()> {
    #[repr(C)]
    struct MountAttributes {
        set: u64,
        clear: u64,
        propagation: u64,
        user_namespace: u64,
    }

    let attributes = MountAttributes {
        set,
        clear,
        propagation: 0,
        user_namespace: 0,
    };
    let answer = unsafe {
        libc::syscall(
            libc::SYS_mount_setattr,
            tree.as_raw_fd(),
            c"".as_ptr(),
            libc::AT_EMPTY_PATH | flags,
            &attributes,
            size_of::<MountAttributes>(),
        )
    };
    match answer {
        -1 => Err(io::Error::last_os_error()),
        _ => Ok(()),
    }
}

fn attach_mounts(tree: &OwnedFd, target: BorrowedFd<'_>) -> io::Result<()> {
    const MOVE_MOUNT_F_EMPTY_PATH: libc::c_uint = 0x4;
    const MOVE_MOUNT_T_EMPTY_PATH: libc::c_uint = 0x40;

    let answer = unsafe {
        libc::syscall(
            libc::SYS_move_mount,
            tree.as_raw_fd(),
            c"".as_ptr(),
            target.as_raw_fd(),
            c"".as_ptr(),
            MOVE_MOUNT_F_EMPTY_PATH | MOVE_MOUNT_T_EMPTY_PATH,
        )
    };
    match answer {
        -1 => Err(io::Error::last_os_error()),
        _ => Ok(()),
    }
}

/// Sets the hostname inside the new UTS namespace.
///
/// The name is fixed rather than derived from anything: a name that varied with
/// the target or the caller would put back the identity this removes.
fn set_hostname(name: &str) -> io::Result<()> {
    let bytes = name.as_bytes();
    let result = unsafe { libc::sethostname(bytes.as_ptr().cast(), bytes.len()) };
    if result != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

fn errno(err: nix::errno::Errno) -> io::Error {
    io::Error::from_raw_os_error(err as i32)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_support::skip;
    use nix::errno::Errno;

    /// Run `body` in a forked child and return its exit code, so a test can
    /// drive namespace setup that mutates the process: every probe here ends
    /// in namespace state the parent must not inherit.
    fn child_exit_code(body: impl FnOnce() -> i32) -> i32 {
        match unsafe { libc::fork() } {
            -1 => panic!("fork failed: {}", io::Error::last_os_error()),
            0 => unsafe { libc::_exit(body()) },
            pid => {
                let mut status: libc::c_int = 0;
                unsafe { libc::waitpid(pid, &mut status, 0) };
                if libc::WIFEXITED(status) {
                    libc::WEXITSTATUS(status)
                } else {
                    -1
                }
            }
        }
    }

    /// Map the caller's uid and gid into the namespace just created, the way
    /// the namespace layers do, so a further unshare is charged like a real
    /// one. The values are the ones captured before any unshare, since inside
    /// an unmapped namespace they read as the overflow uid.
    fn map_caller(uid: u32, gid: u32) -> io::Result<()> {
        write_identity_map(uid, gid)
    }

    #[test]
    fn a_guard_of_one_leaves_room_for_exactly_one_child_namespace() {
        if !crate::backend::isolation::available() {
            skip("user namespaces unavailable on this host");
            return;
        }
        assert_eq!(
            child_exit_code(|| {
                let uid = unsafe { libc::getuid() };
                let gid = unsafe { libc::getgid() };
                if create_guard_namespace(1).is_err() {
                    return 1;
                }
                if unshare(CloneFlags::CLONE_NEWUSER).is_err() {
                    return 2;
                }
                if map_caller(uid, gid).is_err() {
                    return 3;
                }
                match unshare(CloneFlags::CLONE_NEWUSER) {
                    Err(Errno::ENOSPC) => 0,
                    _ => 4,
                }
            }),
            0
        );
    }

    #[test]
    fn a_guard_of_zero_refuses_the_first_child_namespace() {
        if !crate::backend::isolation::available() {
            skip("user namespaces unavailable on this host");
            return;
        }
        assert_eq!(
            child_exit_code(|| {
                if create_guard_namespace(0).is_err() {
                    return 1;
                }
                match unshare(CloneFlags::CLONE_NEWUSER) {
                    Err(Errno::ENOSPC) => 0,
                    _ => 2,
                }
            }),
            0
        );
    }

    #[test]
    fn raising_the_limit_in_an_inner_namespace_does_not_lift_the_guard() {
        if !crate::backend::isolation::available() {
            skip("user namespaces unavailable on this host");
            return;
        }
        assert_eq!(
            child_exit_code(|| {
                let uid = unsafe { libc::getuid() };
                let gid = unsafe { libc::getgid() };
                if create_guard_namespace(1).is_err() {
                    return 1;
                }
                if unshare(CloneFlags::CLONE_NEWUSER).is_err() {
                    return 2;
                }
                if map_caller(uid, gid).is_err() {
                    return 3;
                }
                if set_user_namespace_limit(500).is_err() {
                    return 4;
                }
                match unshare(CloneFlags::CLONE_NEWUSER) {
                    Err(Errno::ENOSPC) => 0,
                    _ => 5,
                }
            }),
            0
        );
    }

    #[test]
    fn the_atime_mode_of_every_mount_is_seen() {
        let mounts = fs::read_to_string("/proc/self/mounts").unwrap();
        let mut last = std::collections::HashMap::new();
        for line in mounts.lines() {
            let fields: Vec<&str> = line.split(' ').collect();
            last.insert(fields[1], fields[3]);
        }
        for path in ["/", "/proc"] {
            let relatime = last[path].split(',').any(|option| option == "relatime");
            let flags = locked_flags(mount_bits(Path::new(path)).unwrap());
            assert_eq!(flags.contains(MsFlags::MS_RELATIME), relatime, "{path}");
        }
    }

    #[test]
    fn a_nosuid_nodev_relatime_mount_keeps_all_three() {
        let bits = libc::ST_NOSUID | libc::ST_NODEV | 0x1000;
        assert_eq!(
            locked_flags(bits),
            MsFlags::MS_NOSUID | MsFlags::MS_NODEV | MsFlags::MS_RELATIME
        );
    }

    #[test]
    fn a_noatime_mount_is_not_given_a_second_atime_mode() {
        let flags = locked_flags(libc::ST_NOATIME | libc::ST_NOEXEC);
        assert_eq!(flags, MsFlags::MS_NOATIME | MsFlags::MS_NOEXEC);
    }

    #[test]
    fn a_strictatime_mount_says_so() {
        assert_eq!(locked_flags(0), MsFlags::MS_STRICTATIME);
    }

    /// A read-only entry naming a path the host has but the sandbox root does
    /// not used to be skipped in silence, which is how a lost path became a
    /// writable host file with nothing said. The run now refuses and names it.
    #[test]
    fn a_lost_read_only_entry_is_an_error() {
        if !crate::backend::isolation::available() {
            skip("user namespaces unavailable on this host");
            return;
        }
        let host = tempfile::tempdir().unwrap();
        let held = host.path().join("held");
        std::fs::create_dir_all(&held).unwrap();
        let empty_root = tempfile::tempdir().unwrap();
        let new_root = empty_root.path().join("root");
        std::fs::create_dir_all(&new_root).unwrap();

        let error = remount_read_only(
            &new_root,
            &[ReadOnly {
                host: held.clone(),
                visible: held.clone(),
            }],
        )
        .expect_err("a path the root lost must be an error");
        let message = error.to_string();
        assert!(
            message.contains(&*held.to_string_lossy()),
            "the error must name the path it could not remount: {message}"
        );
    }

    /// A link whose destination is reached by climbing out of the root is
    /// refused, and the reason it needs its own test is that the obvious
    /// implementation of the check gets this case wrong.
    ///
    /// `Path::join` does not normalise, so a relative destination written with
    /// `..` keeps those components, and an `exists()` on the joined form asks the
    /// host about a path that has already left the root. When the host happens
    /// to have that path the check says the link stays inside, and the read-only
    /// bind lands on a host file the policy never named. Relative links with
    /// `..` in them are ordinary in `/bin`, `/lib` and `/sbin`, and bailey
    /// recreates them verbatim, so this is the common case rather than an
    /// exotic one.
    #[test]
    fn a_relative_link_that_climbs_out_of_the_root_is_refused() {
        let root = tempfile::tempdir().unwrap();
        let new_root = root.path().join("root");
        std::fs::create_dir_all(new_root.join("a").join("b")).unwrap();
        // A destination the host really has, outside the root, which is what
        // makes the old check answer yes.
        std::fs::create_dir_all(root.path().join("outside")).unwrap();
        std::fs::create_dir_all(new_root.join("a").join("b").join("inside")).unwrap();
        std::os::unix::fs::symlink(
            "../../../outside",
            new_root.join("a").join("b").join("climbs"),
        )
        .unwrap();

        let target = new_root.join("a").join("b").join("climbs");
        assert!(
            !resolves_inside(&new_root, &target, Path::new("../../../outside")),
            "a link that climbs above the root must not be read as staying inside"
        );
        assert!(
            resolves_inside(&new_root, &target, Path::new("inside")),
            "a link that stays beneath the root must still be allowed"
        );
        assert!(
            !resolves_inside(&new_root, &target, Path::new("/etc")),
            "an absolute link outside the root must be refused"
        );
    }

    /// The existence test in `remount_read_only` is asked of the host spelling,
    /// not the visible one. For a relocated grant the visible name is where the
    /// mount goes and is a name the host has never heard of, so asking it there
    /// answers nothing: a path the root lost is skipped in silence, and a name
    /// that happens to collide with a real host directory errors while naming
    /// the wrong path.
    #[test]
    fn a_lost_relocated_entry_is_an_error_naming_the_host_path() {
        if !crate::backend::isolation::available() {
            skip("user namespaces unavailable on this host");
            return;
        }
        let host = tempfile::tempdir().unwrap();
        let source = host.path().join("srv-data");
        std::fs::create_dir_all(&source).unwrap();
        let empty_root = tempfile::tempdir().unwrap();
        let new_root = empty_root.path().join("root");
        std::fs::create_dir_all(&new_root).unwrap();

        // The relocated entry: the host has the source, the root lost it, and
        // the visible spelling is the `at` name, which exists nowhere.
        let error = remount_read_only(
            &new_root,
            &[ReadOnly {
                host: source.clone(),
                visible: PathBuf::from("/data"),
            }],
        )
        .expect_err("a path the host has but the root lost must be an error");
        let message = error.to_string();
        assert!(
            message.contains(&*source.to_string_lossy()),
            "the error must name the host path, which is the one the operator \
             can act on: {message}"
        );
        assert!(
            !message.contains("/data"),
            "the error must not name the visible spelling, which exists nowhere \
             on the host: {message}"
        );
    }

    /// A path this host does not have was never bound, so there is nothing to
    /// remount and nothing to protect. A policy may name something a given host
    /// lacks, and refusing over it would make every optional entry a trap.
    /// A read-only entry whose final component is a symlink cannot be honoured.
    /// `mount` follows the final component, so placing the island by its path
    /// lands the read-only bind on the link's destination and leaves the named
    /// path writable against the host; and the kernel refuses a bind of a
    /// symlink outright, so no descriptor route exists either. The run is
    /// refused and names the path, which is the only answer that does not
    /// quietly grant what the policy retracted.
    #[test]
    fn a_read_only_island_over_a_link_is_refused_rather_than_followed() {
        if !crate::backend::isolation::available() {
            skip("user namespaces unavailable on this host");
            return;
        }
        // The remount is a mount, so it needs a namespace of its own to be
        // allowed in, and the test cannot disturb the host's. The child forks
        // and reports, the way the capability probe does. The directory is made
        // before the fork: finding where to put it reads the environment, whose
        // lock another thread may hold as the child is forked.
        let dir = tempfile::tempdir().unwrap();
        let ok = unsafe {
            match libc::fork() {
                -1 => false,
                0 => {
                    let code = i32::from(child_refuses_a_named_link(dir.path()).is_err());
                    libc::_exit(code)
                }
                pid => {
                    let mut status: libc::c_int = 0;
                    libc::waitpid(pid, &mut status, 0);
                    libc::WIFEXITED(status) && libc::WEXITSTATUS(status) == 0
                }
            }
        };
        assert!(ok, "a read-only island over a link must be refused");
    }

    /// The body, run in a child with a private mount namespace. Establishes the
    /// island over a symlink and checks the run refuses and names the path, so
    /// the parent's answer is one bit.
    fn child_refuses_a_named_link(dir: &Path) -> io::Result<()> {
        let uid = unsafe { libc::getuid() };
        let gid = unsafe { libc::getgid() };
        unshare(CloneFlags::CLONE_NEWUSER).map_err(errno)?;
        fs::write("/proc/self/setgroups", "deny")?;
        fs::write("/proc/self/gid_map", format!("{gid} {gid} 1"))?;
        fs::write("/proc/self/uid_map", format!("{uid} {uid} 1"))?;
        unshare(CloneFlags::CLONE_NEWNS).map_err(errno)?;
        mount(
            None::<&str>,
            "/",
            None::<&str>,
            MsFlags::MS_REC | MsFlags::MS_PRIVATE,
            None::<&str>,
        )
        .map_err(errno)?;

        let new_root = dir.join("root");
        let destination = dir.join("real");
        std::fs::create_dir_all(&new_root).unwrap();
        std::fs::create_dir_all(&destination).unwrap();
        std::os::unix::fs::symlink(&destination, new_root.join("link")).unwrap();

        let error = remount_read_only(
            &new_root,
            &[ReadOnly {
                host: PathBuf::from("/link"),
                visible: PathBuf::from("/link"),
            }],
        )
        .expect_err("a read-only island over a link must be refused, not followed");
        if !error.to_string().contains("/link") {
            return Err(io::Error::other(format!(
                "the refusal must name the path: {error}"
            )));
        }
        Ok(())
    }

    #[test]
    fn an_absent_read_only_entry_is_not_an_error() {
        if !crate::backend::isolation::available() {
            skip("user namespaces unavailable on this host");
            return;
        }
        let empty_root = tempfile::tempdir().unwrap();
        let new_root = empty_root.path().join("root");
        std::fs::create_dir_all(&new_root).unwrap();
        let absent = empty_root.path().join("nothing-here");
        assert!(!absent.exists());
        remount_read_only(
            &new_root,
            &[ReadOnly {
                host: absent.clone(),
                visible: absent,
            }],
        )
        .expect("an absent path needs no mount");
    }
}
