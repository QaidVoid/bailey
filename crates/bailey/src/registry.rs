//! The registry of running sandboxes: naming them, finding them and ending
//! them from another process.
//!
//! A run holds a name by holding a `flock` on `<name>.lock` in a directory
//! only its user can enter, for as long as any of its own bailey processes
//! lives. What the run says about itself sits beside the lock in
//! `<name>.json`. The kernel drops the lock however its holders died, so a
//! lock that can be taken is a run that is gone.
//!
//! A record is only a claim by whoever wrote the file, and a confined target
//! may be able to write the directory. [`Live::kill`] and [`Live::signal`]
//! therefore act on what the kernel says about the lock and the processes. A
//! record only tells them where to look.

use std::ffi::OsString;
use std::fs::{self, DirBuilder, File, OpenOptions};
use std::io::{self, Read, Write};
use std::os::fd::{AsRawFd, FromRawFd};
use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};

use crate::backend::cgroup;
use crate::backend::enforce::{Reach, runtime_dir_host};
use crate::backend::pidfd::PidFd;
use crate::backend::random_suffix;

/// The record format this build reads and writes.
const VERSION: u32 = 1;

/// The longest name a run may have, in bytes.
const NAME_LIMIT: usize = 64;

/// The highest suffix tried for a name derived from the target.
const SUFFIX_LIMIT: u32 = 999;

/// How much of a run's command line its record keeps, in bytes.
const COMMAND_LIMIT: usize = 64 * 1024;

/// The largest record worth reading.
const RECORD_LIMIT: u64 = 4 * 1024 * 1024;

/// How many processes may lie between a run's owner and its target: the
/// target, PID 1, the waiter and the network namespace's creator.
const LINEAGE_LIMIT: usize = 4;

/// A process, identified for as long as the host is up.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct Process {
    /// The process id, in the PID namespace of the run's owner.
    pub pid: u32,
    /// When the process started, in clock ticks since boot.
    pub start: u64,
}

impl Process {
    /// Identify the process a handle names, failing when it has exited.
    pub(crate) fn of(handle: &PidFd) -> io::Result<Self> {
        let pid = handle.pid()?;
        let start = stat(pid)?.start;
        if handle.has_exited()? {
            return Err(io::Error::from_raw_os_error(libc::ESRCH));
        }
        Ok(Self { pid, start })
    }

    /// When the process started, in seconds since the Unix epoch.
    pub(crate) fn started(&self) -> io::Result<u64> {
        let uptime = fs::read_to_string("/proc/uptime")?;
        let uptime = uptime.split('.').next().and_then(|secs| secs.parse().ok());
        let uptime: u64 = uptime.ok_or(io::ErrorKind::InvalidData)?;
        let hertz = unsafe { libc::sysconf(libc::_SC_CLK_TCK) }.max(1) as u64;
        let age = uptime.saturating_sub(self.start / hertz);
        Ok(unix_time(SystemTime::now()).saturating_sub(age))
    }
}

/// What a run says about itself.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Record {
    /// The format of the record.
    pub version: u32,
    /// The name the run was registered under.
    pub name: String,
    /// The bailey process the user started.
    pub owner: Process,
    /// When the run was registered, in seconds since the Unix epoch.
    pub started: u64,
    /// The target and its arguments, ending in `...` where they were too long
    /// to keep.
    pub command: Vec<String>,
    /// The directory the run was started from.
    pub cwd: String,
    /// The run's processes, once its target has been executed.
    pub running: Option<Running>,
}

/// The processes of a run whose target has been executed.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Running {
    /// The target.
    pub target: Process,
    /// PID 1 of the sandbox, under isolation.
    pub init: Option<Process>,
    /// The id of the run's own cgroup, when ending the run ends that.
    pub cgroup: Option<u64>,
    /// When the run's timeout ends it, in seconds since the Unix epoch.
    pub deadline: Option<u64>,
}

/// Seconds since the Unix epoch.
pub(crate) fn unix_time(at: SystemTime) -> u64 {
    at.duration_since(UNIX_EPOCH)
        .map_or(0, |since| since.as_secs())
}

/// The user's runtime directories that are private to them, preferred first.
///
/// The session's is found without `XDG_RUNTIME_DIR` too, so a run started from
/// cron and one started from a session share a registry.
pub(crate) fn runtime_dirs() -> impl Iterator<Item = PathBuf> {
    let session = PathBuf::from(format!("/run/user/{}", unsafe { libc::geteuid() }));
    runtime_dir_host()
        .into_iter()
        .chain(Some(session).filter(|dir| private(dir)))
}

fn shared() -> PathBuf {
    PathBuf::from(format!("/tmp/bailey-{}", unsafe { libc::geteuid() }))
}

/// Every directory that is bailey's own to keep a registry in, whatever
/// environment the run that uses it was started from.
pub(crate) fn reserved() -> Vec<PathBuf> {
    runtime_dirs()
        .map(|runtime| runtime.join("bailey"))
        .chain([shared()])
        .collect()
}

/// Every directory this process may keep a registry in, preferred first.
fn candidates() -> impl Iterator<Item = PathBuf> {
    runtime_dirs()
        .take(1)
        .map(|runtime| runtime.join("bailey"))
        .chain([shared()])
        .map(|parent| parent.join("runs"))
}

/// Every registry this user has runs in.
fn existing() -> impl Iterator<Item = PathBuf> {
    candidates().filter(|dir| dir.parent().is_some_and(private) && private(dir))
}

/// The directory this user's runs are registered in, created if needed.
///
/// Fails when no candidate can be made private to the user.
pub fn directory() -> io::Result<PathBuf> {
    let mut refused = Vec::new();
    for dir in candidates() {
        match make_private(&dir) {
            Ok(()) => return Ok(dir),
            Err(error) => refused.push(error.to_string()),
        }
    }
    Err(io::Error::other(refused.join("; ")))
}

fn make_private(dir: &Path) -> io::Result<()> {
    for part in dir.parent().into_iter().chain([dir]) {
        match DirBuilder::new().mode(0o700).create(part) {
            Err(error) if error.kind() != io::ErrorKind::AlreadyExists => {
                return Err(io::Error::other(format!("`{}`: {error}", part.display())));
            }
            _ => check_private(part)?,
        }
    }
    Ok(())
}

fn private(dir: &Path) -> bool {
    check_private(dir).is_ok()
}

fn check_private(dir: &Path) -> io::Result<()> {
    let meta = fs::symlink_metadata(dir)?;
    let private =
        meta.is_dir() && meta.uid() == unsafe { libc::geteuid() } && meta.mode() & 0o7777 == 0o700;
    if !private {
        return Err(io::Error::other(format!(
            "`{}` is not a directory private to this user",
            dir.display()
        )));
    }
    Ok(())
}

/// Check that `name` can name a run.
pub fn check_name(name: &str) -> Result<(), String> {
    let plain = |byte: u8| byte.is_ascii_alphanumeric() || b"._-".contains(&byte);
    if name.is_empty()
        || name.len() > NAME_LIMIT
        || !name.as_bytes()[0].is_ascii_alphanumeric()
        || !name.bytes().all(plain)
    {
        return Err(format!(
            "a name is up to {NAME_LIMIT} letters, digits, dots, dashes and underscores, \
             starting with a letter or digit"
        ));
    }
    Ok(())
}

/// The last part of `path` as a name, short enough to take a numeric suffix, or
/// `None` when it holds nothing a name can start with.
pub(crate) fn name_from(path: &Path) -> Option<String> {
    let file = path.file_name().unwrap_or_default().to_string_lossy();
    let name: String = file
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || "._-".contains(c) {
                c
            } else {
                '-'
            }
        })
        .skip_while(|c| !c.is_ascii_alphanumeric())
        .take(NAME_LIMIT - format!("-{SUFFIX_LIMIT}").len())
        .collect();
    (!name.is_empty()).then_some(name)
}

/// A name for a run of `program`.
fn derived_name(program: &Path) -> String {
    name_from(program).unwrap_or_else(|| "run".into())
}

/// The arguments of `command` that fit in a record.
fn abridged(command: &[OsString]) -> Vec<String> {
    let mut room = COMMAND_LIMIT;
    let mut kept: Vec<String> = command
        .iter()
        .map(|argument| argument.to_string_lossy().into_owned())
        .take_while(|argument| {
            let left = room.checked_sub(argument.len() + 1);
            room = left.unwrap_or(0);
            left.is_some()
        })
        .collect();
    if kept.len() < command.len() {
        kept.push("...".into());
    }
    kept
}

/// A run's hold on its name.
///
/// Dropping it in the process that took it removes the record. A copy that a
/// fork left in another process only keeps the name from being taken.
#[derive(Debug)]
pub struct Claim {
    dir: PathBuf,
    lock: File,
    record: Record,
}

impl Claim {
    /// Claim `name` in `dir` for a run of `command`, or return `None` when a
    /// live run holds it there or in another registry of this user.
    pub fn named(dir: &Path, name: &str, command: &[OsString]) -> io::Result<Option<Self>> {
        check_name(name).map_err(io::Error::other)?;
        if existing().any(|other| other != dir && live(&other, name).is_some()) {
            return Ok(None);
        }
        let Some(lock) = take(&lock_path(dir, name), || {})? else {
            return Ok(None);
        };
        let claim = Self {
            dir: dir.to_path_buf(),
            lock,
            record: Record {
                version: VERSION,
                name: name.to_owned(),
                owner: Process::of(&PidFd::open(std::process::id())?)?,
                started: unix_time(SystemTime::now()),
                command: abridged(command),
                cwd: std::env::current_dir()
                    .unwrap_or_default()
                    .to_string_lossy()
                    .into_owned(),
                running: None,
            },
        };
        claim.write(&claim.record)?;
        Ok(Some(claim))
    }

    /// Claim the first free name derived from `program`, or return `None`
    /// when every one is held by a live run.
    pub fn derived(dir: &Path, program: &Path, command: &[OsString]) -> io::Result<Option<Self>> {
        let base = derived_name(program);
        for suffix in 1..=SUFFIX_LIMIT {
            let name = match suffix {
                1 => base.clone(),
                _ => format!("{base}-{suffix}"),
            };
            if let Some(claim) = Self::named(dir, &name, command)? {
                return Ok(Some(claim));
            }
        }
        Ok(None)
    }

    /// The name the run holds.
    pub fn name(&self) -> &str {
        &self.record.name
    }

    /// Record the run's processes, which makes it one that can be ended.
    pub(crate) fn publish(&self, running: Running) -> io::Result<()> {
        self.write(&Record {
            running: Some(running),
            ..self.record.clone()
        })
    }

    fn write(&self, record: &Record) -> io::Result<()> {
        let fresh = self
            .dir
            .join(format!(".{}.{}", record.name, random_suffix()));
        let written = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&fresh)
            .and_then(|mut file| file.write_all(&serde_json::to_vec(record)?))
            .and_then(|()| fs::rename(&fresh, record_path(&self.dir, &record.name)));
        if written.is_err() {
            let _ = fs::remove_file(&fresh);
        }
        written
    }
}

impl Drop for Claim {
    fn drop(&mut self) {
        let lock = lock_path(&self.dir, self.name());
        if self.record.owner.pid == std::process::id()
            && names_inode(&lock, &self.lock).unwrap_or(false)
        {
            let _ = fs::remove_file(record_path(&self.dir, self.name()));
            let _ = fs::remove_file(lock);
        }
    }
}

fn lock_path(dir: &Path, name: &str) -> PathBuf {
    dir.join(format!("{name}.lock"))
}

fn record_path(dir: &Path, name: &str) -> PathBuf {
    dir.join(format!("{name}.json"))
}

/// Create and lock the file at `path`, or return `None` when a live process
/// holds it. `created` runs between the two steps.
///
/// A fresh file can be mistaken for a stale one and unlinked before it is
/// locked, so the hold counts only once the path is seen to still name the
/// locked inode. A stale file is unlinked under its own lock after the same
/// check, so no claimer removes another's fresh file.
fn take(path: &Path, mut created: impl FnMut()) -> io::Result<Option<File>> {
    loop {
        let fresh = OpenOptions::new()
            .read(true)
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(path);
        match fresh {
            Ok(file) => {
                created();
                flock(&file, libc::LOCK_EX)?;
                if names_inode(path, &file)? {
                    return Ok(Some(file));
                }
            }
            Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {
                let file = match open_plain(path) {
                    Ok(file) => file,
                    Err(error) if error.kind() == io::ErrorKind::NotFound => continue,
                    Err(error) => return Err(error),
                };
                match flock(&file, libc::LOCK_EX | libc::LOCK_NB) {
                    Ok(()) if names_inode(path, &file)? => fs::remove_file(path)?,
                    Ok(()) => {}
                    Err(error) if error.kind() == io::ErrorKind::WouldBlock => return Ok(None),
                    Err(error) => return Err(error),
                }
            }
            Err(error) => return Err(error),
        }
    }
}

/// Apply `flock`, going on when a signal interrupts it.
pub(crate) fn flock(file: &File, operation: i32) -> io::Result<()> {
    while unsafe { libc::flock(file.as_raw_fd(), operation) } < 0 {
        let error = io::Error::last_os_error();
        if error.kind() != io::ErrorKind::Interrupted {
            return Err(error);
        }
    }
    Ok(())
}

/// Apply `operation` to `file`, or return whether another holds it.
pub(crate) fn try_flock(file: &File, operation: i32) -> io::Result<bool> {
    match flock(file, operation | libc::LOCK_NB) {
        Ok(()) => Ok(true),
        Err(error) if error.kind() == io::ErrorKind::WouldBlock => Ok(false),
        Err(error) => Err(error),
    }
}

/// Whether `path` still names the open `file`.
pub(crate) fn names_inode(path: &Path, file: &File) -> io::Result<bool> {
    let held = file.metadata()?;
    match fs::symlink_metadata(path) {
        Ok(named) => Ok((named.dev(), named.ino()) == (held.dev(), held.ino())),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(false),
        Err(error) => Err(error),
    }
}

/// Open a regular file for reading without following a link or waiting on a
/// pipe, since anything may have been put in the registry.
fn open_plain(path: &Path) -> io::Result<File> {
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)?;
    if !file.metadata()?.is_file() {
        return Err(io::Error::other(format!(
            "`{}` is not a regular file",
            path.display()
        )));
    }
    Ok(file)
}

/// A run whose record its owner still holds.
#[derive(Debug)]
pub struct Live {
    /// The name the run is found under.
    pub name: String,
    /// What the run says about itself.
    pub record: Record,
    owner: PidFd,
}

/// Why a run was not ended or signalled.
#[derive(Debug, thiserror::Error)]
pub enum Refusal {
    /// The run has not executed its target yet.
    #[error("the run is still starting")]
    Starting,
    /// The process the record names has exited.
    #[error("the run is gone")]
    Gone,
    /// The record names something that is not the run's.
    #[error("the run's record is not to be trusted: {0}")]
    Unverified(String),
    /// The kernel refused.
    #[error(transparent)]
    Io(#[from] io::Error),
}

/// Every live run of this user, by name.
pub fn list() -> io::Result<Vec<Live>> {
    let mut runs = Vec::new();
    for dir in existing() {
        for entry in fs::read_dir(&dir)? {
            let file = entry?.file_name();
            let name = file.to_str().and_then(|file| file.strip_suffix(".lock"));
            runs.extend(name.and_then(|name| live(&dir, name)));
        }
    }
    runs.sort_by(|a, b| a.name.cmp(&b.name));
    Ok(runs)
}

/// The live run called `name`, if there is one.
pub fn find(name: &str) -> Option<Live> {
    existing().find_map(|dir| live(&dir, name))
}

fn live(dir: &Path, name: &str) -> Option<Live> {
    check_name(name).ok()?;
    let record = read_record(&record_path(dir, name))?;
    let lock = open_plain(&lock_path(dir, name)).ok()?;
    let owner = PidFd::open(record.owner.pid).ok()?;
    if !runs_this_program(record.owner.pid) || !holds(record.owner.pid, &lock).ok()? {
        return None;
    }
    (Process::of(&owner).ok()? == record.owner).then(|| Live {
        name: name.to_owned(),
        record,
        owner,
    })
}

fn read_record(path: &Path) -> Option<Record> {
    #[derive(Deserialize)]
    struct Versioned {
        version: u32,
    }

    let mut text = Vec::new();
    open_plain(path)
        .ok()?
        .take(RECORD_LIMIT)
        .read_to_end(&mut text)
        .ok()?;
    let versioned: Versioned = serde_json::from_slice(&text).ok()?;
    if versioned.version != VERSION {
        return None;
    }
    serde_json::from_slice(&text).ok()
}

/// Whether process `pid` runs the program this process runs.
///
/// Other programs lock files too, and a target that can write one can move it
/// into the registry to have its holder taken for the owner of a run. A program
/// of the same file name counts, so that replacing bailey does not hide the
/// runs it had started.
fn runs_this_program(pid: u32) -> bool {
    let program = |process: &str| {
        let exe = PathBuf::from(format!("/proc/{process}/exe"));
        let file = fs::metadata(&exe).ok()?;
        let name = fs::read_link(&exe).ok()?.file_name()?.to_str()?.to_owned();
        let name = name.strip_suffix(" (deleted)").unwrap_or(&name).to_owned();
        Some(((file.dev(), file.ino()), name))
    };
    match (program("self"), program(&pid.to_string())) {
        (Some(ours), Some(theirs)) => ours.0 == theirs.0 || ours.1 == theirs.1,
        _ => false,
    }
}

/// Whether process `pid` has the file open and exclusively locked.
///
/// Read from the process's own descriptors, because `/proc/locks` can leave a
/// held lock out while others on the host come and go.
fn holds(pid: u32, file: &File) -> io::Result<bool> {
    let wanted = file.metadata()?;
    for entry in fs::read_dir(format!("/proc/{pid}/fdinfo"))? {
        let entry = entry?;
        let Ok(info) = fs::read_to_string(entry.path()) else {
            continue;
        };
        let locked = info.lines().any(|line| {
            line.starts_with("lock:") && line.contains("FLOCK") && line.contains("WRITE")
        });
        if !locked {
            continue;
        }
        let descriptor = Path::new("/proc")
            .join(pid.to_string())
            .join("fd")
            .join(entry.file_name());
        if fs::metadata(descriptor)
            .is_ok_and(|open| (open.dev(), open.ino()) == (wanted.dev(), wanted.ino()))
        {
            return Ok(true);
        }
    }
    Ok(false)
}

impl Live {
    /// End the run with SIGKILL, and say how far that reached.
    ///
    /// An isolated run ends with its PID namespace and one with a cgroup of
    /// its own with that, so every process in it ends. A run with neither
    /// loses its target only.
    pub fn kill(&self) -> Result<Reach, Refusal> {
        let running = self.record.running.as_ref().ok_or(Refusal::Starting)?;
        if let Some(init) = &running.init {
            self.verify(init)?.signal(libc::SIGKILL)?;
            return Ok(Reach::Run);
        }
        let target = self.verify(&running.target)?;
        if let Some(cgroup) = running.cgroup {
            self.kill_cgroup(&target, cgroup)?;
            return Ok(Reach::Run);
        }
        target.signal(libc::SIGKILL)?;
        Ok(Reach::Target("the run has no cgroup of its own".into()))
    }

    /// Deliver `signal` to the run's target alone.
    pub fn signal(&self, signal: i32) -> Result<(), Refusal> {
        let running = self.record.running.as_ref().ok_or(Refusal::Starting)?;
        self.verify(&running.target)?.signal(signal)
    }

    /// Hold a process the record names, once it is shown to descend from the
    /// owner.
    ///
    /// Each process on the way up is held, seen to still have the parent it
    /// was followed to, and then seen alive, so none can have been replaced in
    /// between.
    fn verify(&self, named: &Process) -> Result<Descendant, Refusal> {
        let mut lineage: Vec<(u32, PidFd)> = Vec::new();
        let mut pid = named.pid;
        while pid != self.record.owner.pid {
            if lineage.len() == LINEAGE_LIMIT || pid == 0 {
                return Err(Refusal::Unverified(format!(
                    "process {} is not one of its owner's",
                    named.pid
                )));
            }
            let handle = PidFd::open(pid).map_err(gone_or)?;
            let stat = stat(pid).map_err(|_| Refusal::Gone)?;
            if lineage.is_empty() && stat.start != named.start {
                return Err(Refusal::Gone);
            }
            lineage.push((pid, handle));
            pid = stat.parent;
        }
        let parents = lineage.iter().skip(1).map(|(pid, _)| *pid);
        for ((child, _), parent) in lineage.iter().zip(parents.chain([pid])) {
            if stat(*child).map_err(|_| Refusal::Gone)?.parent != parent {
                return Err(Refusal::Gone);
            }
        }
        for handle in lineage
            .iter()
            .map(|(_, handle)| handle)
            .chain([&self.owner])
        {
            if handle.has_exited()? {
                return Err(Refusal::Gone);
            }
        }
        if lineage.is_empty() {
            return Err(Refusal::Unverified(
                "it names its owner as its target".into(),
            ));
        }
        Ok(Descendant { lineage })
    }

    /// Kill the cgroup `target` is in, once it is shown to be the run's own.
    ///
    /// The recorded id is as trustworthy as the registry, so it cannot be
    /// enough: a run with no cgroup of its own leaves its target in the one
    /// bailey is in, which may be the user's whole session.
    fn kill_cgroup(&self, target: &Descendant, id: u64) -> Result<(), Refusal> {
        let unverified = |why: &str| Refusal::Unverified(why.to_owned());
        let cgroup = cgroup::of(target.pid()).ok_or(Refusal::Gone)?;
        if target.has_exited()? {
            return Err(Refusal::Gone);
        }
        let owner = self.record.owner.pid;
        for bailey in target.ancestors().chain([owner]) {
            if cgroup::of(bailey).is_none_or(|theirs| theirs.starts_with(&cgroup)) {
                return Err(unverified("the target's cgroup holds bailey itself"));
            }
        }
        let dir = cgroup::open(&cgroup)?;
        if fs::metadata(format!("/proc/self/fd/{}", dir.as_raw_fd()))?.ino() != id {
            return Err(unverified(
                "the target is not in the cgroup made for the run",
            ));
        }
        let file = unsafe {
            libc::openat(
                dir.as_raw_fd(),
                c"cgroup.kill".as_ptr(),
                libc::O_WRONLY | libc::O_CLOEXEC,
            )
        };
        if file < 0 {
            return Err(io::Error::last_os_error().into());
        }
        unsafe { File::from_raw_fd(file) }.write_all(b"1")?;
        Ok(())
    }
}

fn gone_or(error: io::Error) -> Refusal {
    match error.raw_os_error() {
        Some(libc::ESRCH) => Refusal::Gone,
        _ => Refusal::Io(error),
    }
}

/// A process shown to descend from a run's owner, held with every process
/// between the two.
struct Descendant {
    lineage: Vec<(u32, PidFd)>,
}

impl Descendant {
    fn pid(&self) -> u32 {
        self.lineage[0].0
    }

    fn ancestors(&self) -> impl Iterator<Item = u32> + '_ {
        self.lineage[1..].iter().map(|(pid, _)| *pid)
    }

    fn has_exited(&self) -> io::Result<bool> {
        self.lineage[0].1.has_exited()
    }

    fn signal(&self, signal: i32) -> Result<(), Refusal> {
        self.lineage[0].1.signal(signal).map_err(gone_or)
    }
}

/// What `/proc/<pid>/stat` says about where a process came from.
#[derive(Debug, PartialEq, Eq)]
struct Stat {
    parent: u32,
    start: u64,
}

fn stat(pid: u32) -> io::Result<Stat> {
    let text = fs::read(format!("/proc/{pid}/stat"))?;
    parse_stat(&String::from_utf8_lossy(&text))
        .ok_or_else(|| io::Error::other(format!("/proc/{pid}/stat is malformed")))
}

fn parse_stat(text: &str) -> Option<Stat> {
    let (_, fields) = text.rsplit_once(')')?;
    let mut fields = fields.split_whitespace();
    Some(Stat {
        parent: fields.nth(1)?.parse().ok()?,
        start: fields.nth(17)?.parse().ok()?,
    })
}

#[cfg(test)]
mod tests {
    use std::ffi::CString;
    use std::os::unix::ffi::OsStrExt;
    use std::os::unix::fs::PermissionsExt;
    use std::process::{Child, Command, Stdio};
    use std::sync::Barrier;

    use super::*;

    fn registry() -> tempfile::TempDir {
        let dir = tempfile::tempdir().unwrap();
        fs::set_permissions(dir.path(), fs::Permissions::from_mode(0o700)).unwrap();
        dir
    }

    fn claim(dir: &Path, name: &str) -> Option<Claim> {
        Claim::named(dir, name, &["true".into()]).unwrap()
    }

    fn files(dir: &Path) -> Vec<String> {
        let mut files: Vec<String> = fs::read_dir(dir)
            .unwrap()
            .map(|entry| entry.unwrap().file_name().into_string().unwrap())
            .collect();
        files.sort();
        files
    }

    fn identify(pid: u32) -> Process {
        Process::of(&PidFd::open(pid).unwrap()).unwrap()
    }

    fn running(target: Process, cgroup: Option<u64>) -> Running {
        Running {
            target,
            init: None,
            cgroup,
            deadline: None,
        }
    }

    /// A live record of this process, naming `target` as its target.
    fn live_with(dir: &Path, target: Process, cgroup: Option<u64>) -> Live {
        let claim = Box::leak(Box::new(claim(dir, "run").unwrap()));
        claim.publish(running(target, cgroup)).unwrap();
        live(dir, "run").expect("the record is live")
    }

    fn sleeper() -> Child {
        Command::new("sleep").arg("60").spawn().unwrap()
    }

    fn end(mut child: Child) {
        child.kill().unwrap();
        child.wait().unwrap();
    }

    #[test]
    fn a_registry_directory_is_created_private() {
        let parent = registry();
        let dir = parent.path().join("bailey/runs");
        make_private(&dir).unwrap();
        make_private(&dir).unwrap();
        for part in [dir.parent().unwrap(), &dir] {
            let mode = fs::metadata(part).unwrap().permissions().mode();
            assert_eq!(mode & 0o7777, 0o700, "{part:?}");
        }
    }

    #[test]
    fn a_directory_others_could_enter_or_replace_is_refused() {
        let parent = registry();
        let open = parent.path().join("open");
        fs::create_dir(&open).unwrap();
        fs::set_permissions(&open, fs::Permissions::from_mode(0o755)).unwrap();
        let link = parent.path().join("link");
        std::os::unix::fs::symlink(parent.path(), &link).unwrap();
        let file = parent.path().join("file");
        fs::write(&file, "").unwrap();
        for refused in [&open, &link, &file] {
            assert!(make_private(refused).is_err(), "{refused:?}");
            assert!(make_private(&refused.join("runs")).is_err(), "{refused:?}");
        }
        assert!(check_private(parent.path()).is_ok());
    }

    #[test]
    fn a_directory_of_another_user_is_refused() {
        let foreign = fs::read_dir("/proc")
            .unwrap()
            .filter_map(|entry| Some(entry.ok()?.path()))
            .chain([PathBuf::from("/root"), PathBuf::from("/lost+found")])
            .find(|path| {
                fs::symlink_metadata(path).is_ok_and(|meta| {
                    meta.is_dir()
                        && meta.mode() & 0o7777 == 0o700
                        && meta.uid() != unsafe { libc::geteuid() }
                })
            });
        if let Some(foreign) = foreign {
            assert!(check_private(&foreign).is_err(), "{foreign:?}");
        }
    }

    #[test]
    fn names_are_checked() {
        for name in ["a", "python3", "3d", "a.b_c-d", &"x".repeat(64)] {
            check_name(name).unwrap();
        }
        for name in [
            "",
            ".",
            "..",
            "-a",
            "_a",
            "a/b",
            "a b",
            "a\n",
            "é",
            &"x".repeat(65),
        ] {
            assert!(check_name(name).is_err(), "{name:?}");
        }
    }

    #[test]
    fn names_are_derived_from_the_program() {
        for (program, name) in [
            ("/usr/bin/python3", "python3"),
            ("/opt/My Game é.x86_64", "My-Game--.x86_64"),
            ("/opt/.hidden", "hidden"),
            ("/opt/ééé", "run"),
            ("/", "run"),
        ] {
            assert_eq!(derived_name(Path::new(program)), name);
        }
        let long = derived_name(Path::new(&"x".repeat(200)));
        check_name(&format!("{long}-{SUFFIX_LIMIT}")).unwrap();
        assert_eq!(long.len(), 60);
    }

    #[test]
    fn a_held_name_is_refused_and_suffixed() {
        let dir = registry();
        let first = claim(dir.path(), "tool").unwrap();
        assert!(claim(dir.path(), "tool").is_none());
        let derive = || Claim::derived(dir.path(), Path::new("/bin/tool"), &[]).unwrap();
        let second = derive().unwrap();
        assert_eq!(second.name(), "tool-2");
        assert_eq!(derive().unwrap().name(), "tool-3");
        drop(first);
        assert_eq!(derive().unwrap().name(), "tool");
        drop(second);
        assert_eq!(files(dir.path()), Vec::<String>::new());
    }

    #[test]
    fn no_name_is_left_once_every_suffix_is_held() {
        let dir = registry();
        let derive = || Claim::derived(dir.path(), Path::new("/bin/tool"), &[]).unwrap();
        let mut limit: libc::rlimit = unsafe { std::mem::zeroed() };
        unsafe {
            libc::getrlimit(libc::RLIMIT_NOFILE, &mut limit);
            limit.rlim_cur = limit.rlim_max.min(8192);
            libc::setrlimit(libc::RLIMIT_NOFILE, &limit);
        }
        let held: Vec<Claim> = (0..SUFFIX_LIMIT).map(|_| derive().unwrap()).collect();
        assert_eq!(held.last().unwrap().name(), "tool-999");
        assert!(derive().is_none());
    }

    #[test]
    fn two_claimers_of_one_name_yield_one_claim() {
        for _ in 0..200 {
            let dir = registry();
            let barrier = Barrier::new(2);
            let claims: Vec<Option<Claim>> = std::thread::scope(|scope| {
                let claimers: Vec<_> = (0..2)
                    .map(|_| {
                        scope.spawn(|| {
                            barrier.wait();
                            claim(dir.path(), "one")
                        })
                    })
                    .collect();
                claimers.into_iter().map(|c| c.join().unwrap()).collect()
            });
            assert_eq!(claims.iter().flatten().count(), 1);
        }
    }

    #[test]
    fn a_claimer_whose_fresh_file_was_taken_for_stale_backs_off() {
        let dir = registry();
        let path = lock_path(dir.path(), "one");
        let created = Barrier::new(2);
        let resume = Barrier::new(2);
        std::thread::scope(|scope| {
            let slow = scope.spawn(|| {
                let mut first = true;
                take(&path, || {
                    if std::mem::take(&mut first) {
                        created.wait();
                        resume.wait();
                    }
                })
                .unwrap()
            });
            created.wait();
            let fast = claim(dir.path(), "one").expect("the unlocked file is stale");
            resume.wait();
            assert!(slow.join().unwrap().is_none());
            assert_eq!(files(dir.path()), ["one.json", "one.lock"]);
            assert!(live(dir.path(), "one").is_some());
            drop(fast);
        });
    }

    #[test]
    fn a_stale_record_is_taken_over() {
        let dir = registry();
        let claimed = claim(dir.path(), "one").unwrap();
        let record = fs::read(record_path(dir.path(), "one")).unwrap();
        drop(claimed);
        fs::write(lock_path(dir.path(), "one"), "").unwrap();
        fs::write(record_path(dir.path(), "one"), record).unwrap();
        assert!(live(dir.path(), "one").is_none());
        assert!(claim(dir.path(), "one").is_some());
    }

    #[test]
    fn a_forked_copy_of_a_claim_removes_nothing() {
        let dir = registry();
        let claimed = claim(dir.path(), "one").unwrap();
        let pid = unsafe { libc::fork() };
        if pid == 0 {
            drop(claimed);
            unsafe { libc::_exit(0) };
        }
        let mut status = 0;
        assert_eq!(unsafe { libc::waitpid(pid, &mut status, 0) }, pid);
        assert_eq!(status, 0);
        assert!(live(dir.path(), "one").is_some());
        assert!(claim(dir.path(), "one").is_none());
    }

    #[test]
    fn a_claim_leaves_a_name_it_no_longer_holds_alone() {
        let dir = registry();
        let old = claim(dir.path(), "one").unwrap();
        fs::remove_file(lock_path(dir.path(), "one")).unwrap();
        let new = claim(dir.path(), "one").unwrap();
        drop(old);
        assert!(live(dir.path(), "one").is_some());
        drop(new);
    }

    #[test]
    fn a_record_round_trips_and_an_unknown_version_is_skipped() {
        let dir = registry();
        let claimed = claim(dir.path(), "one").unwrap();
        let path = record_path(dir.path(), "one");
        assert_eq!(read_record(&path).as_ref(), Some(&claimed.record));
        assert_eq!(live(dir.path(), "one").unwrap().record.running, None);

        let running = Running {
            target: identify(std::process::id()),
            init: Some(identify(std::process::id())),
            cgroup: Some(7),
            deadline: Some(8),
        };
        claimed.publish(running.clone()).unwrap();
        assert_eq!(read_record(&path).unwrap().running, Some(running));

        let text = fs::read_to_string(&path).unwrap();
        fs::write(&path, text.replace("\"version\":1", "\"version\":2")).unwrap();
        assert!(live(dir.path(), "one").is_none());
    }

    #[test]
    fn a_record_whose_owner_does_not_hold_the_lock_is_not_live() {
        let dir = registry();
        let claimed = claim(dir.path(), "one").unwrap();
        let child = sleeper();
        let mut record = claimed.record.clone();
        record.owner = identify(child.id());
        claimed.write(&record).unwrap();
        assert!(live(dir.path(), "one").is_none());

        record.owner = claimed.record.owner;
        record.owner.start += 1;
        claimed.write(&record).unwrap();
        assert!(live(dir.path(), "one").is_none());
        end(child);
    }

    #[test]
    fn a_file_another_program_locked_makes_no_run() {
        let dir = registry();
        let claimed = claim(dir.path(), "one").unwrap();
        let holder = Command::new("sleep")
            .arg("60")
            .stdin(claimed.lock.try_clone().unwrap())
            .spawn()
            .unwrap();
        while runs_this_program(holder.id()) {
            std::thread::yield_now();
        }
        let mut record = claimed.record.clone();
        record.owner = identify(holder.id());
        claimed.write(&record).unwrap();
        assert!(holds(holder.id(), &claimed.lock).unwrap());
        assert!(live(dir.path(), "one").is_none());
        end(holder);
    }

    #[test]
    fn a_command_line_too_long_to_keep_is_cut_and_the_run_stays_listed() {
        let dir = registry();
        let words = ["sh", "-c", "true"];
        let short = words.map(OsString::from);
        assert_eq!(abridged(&short), words);
        for command in [
            [&short[..], &vec!["\u{1}".repeat(100_000).into(); 50]].concat(),
            [&short[..], &vec![OsString::new(); 2_000_000]].concat(),
        ] {
            let _claimed = Claim::named(dir.path(), "one", &command).unwrap().unwrap();
            let kept = live(dir.path(), "one").unwrap().record.command;
            assert_eq!(kept[..3], words);
            assert_eq!(kept.last().unwrap(), "...");
        }
    }

    #[test]
    fn a_lock_is_seen_in_its_holder_only_while_held() {
        let dir = registry();
        let path = lock_path(dir.path(), "one");
        let me = std::process::id();
        let held = take(&path, || {}).unwrap().unwrap();
        let other = open_plain(&path).unwrap();
        assert!(holds(me, &other).unwrap());
        assert!(!holds(me, &File::open("/proc/self/exe").unwrap()).unwrap());
        flock(&held, libc::LOCK_SH).unwrap();
        assert!(!holds(me, &other).unwrap());
        drop(held);
        assert!(!holds(me, &other).unwrap());
    }

    #[test]
    fn what_was_put_in_place_of_a_record_is_not_followed() {
        let dir = registry();
        let claimed = claim(dir.path(), "one").unwrap();
        let path = record_path(dir.path(), "one");
        let elsewhere = dir.path().join("elsewhere");
        fs::rename(&path, &elsewhere).unwrap();
        std::os::unix::fs::symlink(&elsewhere, &path).unwrap();
        assert!(live(dir.path(), "one").is_none());

        fs::remove_file(&path).unwrap();
        let name = CString::new(path.as_os_str().as_bytes()).unwrap();
        assert_eq!(unsafe { libc::mkfifo(name.as_ptr(), 0o600) }, 0);
        assert!(live(dir.path(), "one").is_none());
        drop(claimed);
    }

    #[test]
    fn a_verified_target_is_signalled_and_killed() {
        let dir = registry();
        let mut child = sleeper();
        let live = live_with(dir.path(), identify(child.id()), None);
        live.signal(0).unwrap();
        assert!(matches!(live.kill(), Ok(Reach::Target(_))));
        let status = child.wait().unwrap();
        assert_eq!(
            std::os::unix::process::ExitStatusExt::signal(&status),
            Some(libc::SIGKILL)
        );
        assert!(matches!(live.kill(), Err(Refusal::Gone)));
    }

    #[test]
    fn a_reused_process_id_is_not_signalled() {
        let dir = registry();
        let mut child = sleeper();
        let mut target = identify(child.id());
        target.start -= 1;
        let live = live_with(dir.path(), target, None);
        assert!(matches!(live.kill(), Err(Refusal::Gone)));
        assert_eq!(child.try_wait().unwrap(), None);
        end(child);
    }

    #[test]
    fn a_process_that_is_not_the_owners_is_not_signalled() {
        let dir = registry();
        let output = Command::new("sh")
            .args(["-c", "sleep 60 > /dev/null & echo $!"])
            .stderr(Stdio::null())
            .output()
            .unwrap();
        let orphan: u32 = String::from_utf8(output.stdout)
            .unwrap()
            .trim()
            .parse()
            .unwrap();
        let live = live_with(dir.path(), identify(orphan), None);
        assert!(matches!(live.kill(), Err(Refusal::Unverified(_))));
        assert!(matches!(live.signal(0), Err(Refusal::Unverified(_))));
        let handle = PidFd::open(orphan).unwrap();
        assert!(!handle.has_exited().unwrap());
        handle.signal(libc::SIGKILL).unwrap();
    }

    #[test]
    fn an_owner_named_as_its_own_target_is_not_signalled() {
        let dir = registry();
        let live = live_with(dir.path(), identify(std::process::id()), None);
        assert!(matches!(live.signal(0), Err(Refusal::Unverified(_))));
    }

    #[test]
    fn a_cgroup_that_holds_bailey_is_not_killed() {
        let dir = registry();
        let mut child = sleeper();
        let id = cgroup::own().and_then(|own| Some(fs::metadata(own).ok()?.ino()));
        let live = live_with(dir.path(), identify(child.id()), Some(id.unwrap_or(1)));
        assert!(live.kill().is_err());
        assert_eq!(child.try_wait().unwrap(), None);
        end(child);
    }

    #[test]
    fn a_starting_run_is_refused() {
        let dir = registry();
        let _claimed = claim(dir.path(), "one").unwrap();
        let live = live(dir.path(), "one").unwrap();
        assert!(matches!(live.kill(), Err(Refusal::Starting)));
        assert!(matches!(live.signal(0), Err(Refusal::Starting)));
    }

    #[test]
    fn stat_reads_past_a_command_name_holding_parentheses() {
        let line = "12 (a) b (c)) S 7 12 12 0 -1 4194560 1 0 0 0 0 0 0 0 20 0 1 0 98765 1 1";
        assert_eq!(
            parse_stat(line),
            Some(Stat {
                parent: 7,
                start: 98765
            })
        );
    }
}
