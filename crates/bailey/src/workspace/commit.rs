//! Applying a layer to the project it was made over.
//!
//! The layer is what a target wrote, and the project may have changed since
//! the run started. Everything is checked before the first write, and every
//! write goes through a descriptor resolved beneath the project.

use std::collections::{BTreeSet, HashSet};
use std::ffi::{CString, OsStr};
use std::fs::{File, Permissions};
use std::io::{self, Read, Seek, SeekFrom};
use std::os::fd::{AsRawFd, FromRawFd};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicI32, Ordering};
use std::sync::{Mutex, MutexGuard, PoisonError};

use super::layer::{
    ChangeSet, Counterparts, DIRECTORY_PERMISSIONS, Entry, Kind, data_from, hole_from, same, shown,
};
use super::part::is_whole;
use super::tree::{Found, Node, names, open_within, walk};
use super::{Baseline, open_directory};
use crate::backend::random_suffix;

/// What the name of every file a commit is still writing starts with.
const TEMPORARY: &str = ".bailey-commit-";

/// A path of the project that keeps a layer from being committed.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) struct Conflict {
    pub path: PathBuf,
    /// The change of the layer it is in the way of.
    pub change: PathBuf,
    pub reason: String,
    pub stake: Stake,
}

/// What taking the layer's version of a path in conflict means.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) enum Stake {
    /// It cannot be taken.
    Blocked,
    /// What the project has there goes away.
    Replaced,
    /// Nothing goes away.
    Nothing,
}

impl std::fmt::Display for Conflict {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}: {}", shown(&self.path), self.reason)
    }
}

/// Open the project, failing when its path names another directory now.
pub(crate) fn open_project(baseline: &Baseline) -> io::Result<File> {
    let project = open_directory(&baseline.project)?;
    let meta = project.metadata()?;
    if (meta.dev(), meta.ino()) != (baseline.device, baseline.inode) {
        return Err(io::Error::other(
            "another directory is at that path now, so nothing was written",
        ));
    }
    Ok(project)
}

/// Every reason not to apply `changes`, in the order of the paths.
pub(super) fn conflicts(
    project: &File,
    baseline: &Baseline,
    changes: &ChangeSet,
    files: &File,
) -> io::Result<Vec<Conflict>> {
    let mut found = BTreeSet::new();
    let mut conflict = |change: &Path, path: &Path, reason: &str, stake: Stake| {
        found.insert(Conflict {
            path: path.to_path_buf(),
            change: change.to_path_buf(),
            reason: reason.to_owned(),
            stake,
        });
    };
    const CHANGED: &str = "changed in the project too";

    let mut counterparts = Counterparts::of(project);
    let mut change = Path::new("");
    let mut is_all = false;
    for (entry, differs) in changes.applied() {
        if !is_all || !entry.path.starts_with(change) {
            change = &entry.path;
            is_all = is_whole(entry);
        }
        let changed = |node: &Node| node.changed_since(entry.since(baseline));
        let real = match counterparts.find(entry) {
            Ok(Some(real)) => real,
            Ok(None) => {
                if entry.copied {
                    conflict(
                        change,
                        &entry.path,
                        "not in the project, which may have had it",
                        Stake::Nothing,
                    );
                }
                continue;
            }
            Err(_) => {
                conflict(
                    change,
                    &entry.path,
                    "cannot be reached without following a symlink or crossing a mount",
                    Stake::Blocked,
                );
                continue;
            }
        };
        if !differs {
            if !real.is_dir() {
                conflict(change, &entry.path, CHANGED, Stake::Blocked);
            }
            continue;
        }
        if same(entry, &real, project, files)? {
            continue;
        }
        if changed(&real) {
            let stake = match real.is_dir() && !entry.removes() {
                true => Stake::Nothing,
                false => Stake::Replaced,
            };
            conflict(change, &entry.path, CHANGED, stake);
        }
        if !real.is_dir() || !entry.removes() {
            continue;
        }
        let inner = match real.directory() {
            Ok(inner) => inner,
            Err(error) => {
                conflict(
                    change,
                    &entry.path,
                    &format!("cannot be removed: {error}"),
                    Stake::Blocked,
                );
                continue;
            }
        };
        walk(&inner, &entry.path, &mut |place, found| {
            let since = entry.since(baseline);
            let since = match changes.hidden.get(place.path) {
                Some(hidden) if !hidden.merged => since.min(hidden.since),
                _ => since,
            };
            match found {
                Found::Entry(node) if node.changed_since(since) => {
                    conflict(change, place.path, CHANGED, Stake::Replaced)
                }
                Found::Unreadable(error) => {
                    conflict(
                        change,
                        place.path,
                        &format!("cannot be removed: {error}"),
                        Stake::Blocked,
                    );
                }
                _ => {}
            }
            Ok(())
        })?;
    }
    let mut found: Vec<_> = found.into_iter().collect();
    found.dedup_by(|next, kept| next.path == kept.path);
    Ok(found)
}

/// Something in the project that a commit touches and does not settle.
pub(super) struct Bystander {
    path: PathBuf,
    seen: Seen,
}

/// What stays the same when a commit writes in a directory, or replaces another
/// name of a file.
#[derive(PartialEq, Eq)]
struct Seen {
    inode: (u64, u64),
    mode: u32,
    content: Option<(i64, i64, u64)>,
}

impl Seen {
    fn of(node: &Node) -> Self {
        let meta = &node.meta;
        Self {
            inode: (meta.dev(), meta.ino()),
            mode: meta.mode(),
            content: (!node.is_dir()).then(|| (meta.mtime(), meta.mtime_nsec(), meta.size())),
        }
    }
}

/// What a commit of `chosen` may touch of the rest of `pending`, where nothing
/// else changed it: the directories above what it writes, and files with more
/// than one name.
pub(super) fn bystanders(
    project: &File,
    baseline: &Baseline,
    pending: &ChangeSet,
    chosen: &ChangeSet,
) -> Vec<Bystander> {
    let written = chosen.written_paths();
    let above: HashSet<&Path> = written.iter().flat_map(|path| path.ancestors()).collect();
    let touched = pending.entries.iter().filter_map(|entry| {
        let real = Node::find(project, &entry.path).ok()??;
        let is_touched = match real.is_dir() {
            true => above.contains(entry.path.as_path()),
            false => !written.contains(&entry.path) && real.meta.nlink() > 1,
        };
        let is_known = !real.changed_since(entry.since(baseline));
        (is_touched && is_known).then(|| Bystander {
            path: entry.path.clone(),
            seen: Seen::of(&real),
        })
    });
    touched.collect()
}

/// The paths of those that only the commit touched.
pub(super) fn untouched(project: &File, bystanders: &[Bystander]) -> HashSet<PathBuf> {
    let same = bystanders.iter().filter(|bystander| {
        let now = Node::find(project, &bystander.path).ok().flatten();
        now.is_some_and(|now| Seen::of(&now) == bystander.seen)
    });
    same.map(|bystander| bystander.path.clone()).collect()
}

/// Where a commit stopped.
#[derive(Debug)]
pub(super) struct Stopped {
    pub path: PathBuf,
    pub error: io::Error,
}

/// Apply `changes`, adding each path to `applied` as it is done. The caller
/// holds [`DeferredSignals`].
pub(super) fn apply(
    project: &File,
    changes: &ChangeSet,
    files: &File,
    id: &str,
    applied: &mut Vec<PathBuf>,
) -> Result<(), Stopped> {
    let mut opened = Vec::new();
    let mut ended = Ok(());
    for (entry, differs) in changes.applied() {
        let done = match differs {
            true => apply_one(project, entry, files, id),
            false => match open_up(project, &entry.path) {
                Err(error) if error.kind() == io::ErrorKind::NotFound => {
                    apply_one(project, entry, files, id)
                }
                opened => opened,
            },
        };
        let stopped = |error| Stopped {
            path: entry.path.clone(),
            error,
        };
        match done.map_err(stopped) {
            Ok(Done::Nothing) => {}
            Ok(Done::Written) => applied.push(entry.path.clone()),
            Ok(Done::Opened(mode)) => {
                opened.push((entry, mode));
                if differs {
                    applied.push(entry.path.clone());
                }
            }
            Err(stopped) => {
                ended = Err(stopped);
                break;
            }
        }
    }
    for (entry, mode) in opened.into_iter().rev() {
        let set = open_within(project, &entry.path, libc::O_PATH | libc::O_DIRECTORY)
            .and_then(|dir| set_permissions(&dir.into(), mode));
        if set.is_err() {
            applied.retain(|path| *path != entry.path);
        }
        ended = ended.and(set.map_err(|error| Stopped {
            path: entry.path.clone(),
            error,
        }));
    }
    ended
}

/// What came of applying an entry.
enum Done {
    /// The project is that way already.
    Nothing,
    Written,
    /// It is a directory its owner can write for now, whose permissions are to
    /// be these once everything in it is written.
    Opened(u32),
}

/// Let the owner write the directory at `path`, which itself stays as it is.
fn open_up(project: &File, path: &Path) -> io::Result<Done> {
    let dir = File::from(open_within(
        project,
        path,
        libc::O_PATH | libc::O_DIRECTORY,
    )?);
    let mode = dir.metadata()?.mode() & DIRECTORY_PERMISSIONS;
    if mode & 0o700 == 0o700 {
        return Ok(Done::Nothing);
    }
    set_permissions(&dir, mode | 0o700)?;
    Ok(Done::Opened(mode))
}

fn apply_one(project: &File, entry: &Entry, files: &File, id: &str) -> io::Result<Done> {
    let real = Node::find(project, &entry.path)?;
    if let Some(real) = &real
        && same(entry, real, project, files)?
    {
        return match real.is_dir() {
            true => open_up(project, &entry.path),
            false => Ok(Done::Nothing),
        };
    }
    let opened = Done::Opened(entry.permissions());
    let Some(name) = entry.path.file_name() else {
        set_permissions(project, entry.permissions() | 0o700)?;
        return Ok(opened);
    };
    let parent = open_within(
        project,
        entry.path.parent().unwrap_or(Path::new("")),
        libc::O_PATH | libc::O_DIRECTORY,
    )?
    .into();
    match &entry.kind {
        Kind::Directory { replaces } => {
            match real {
                Some(real) if real.is_dir() && !replaces => {
                    set_permissions(&real.file, entry.permissions() | 0o700)?;
                }
                real => {
                    if let Some(real) = real {
                        remove(&parent, name, &real)?;
                    }
                    make_directory(&parent, name)?;
                }
            }
            return Ok(opened);
        }
        Kind::File(_) => replace(&parent, name, real, id, |temporary| {
            write_file(entry, files, &parent, temporary)
        })?,
        Kind::Symlink(to) => replace(&parent, name, real, id, |temporary| {
            let to = CString::new(to.as_os_str().as_bytes())?;
            let link = CString::new(temporary)?;
            done(unsafe { libc::symlinkat(to.as_ptr(), parent.as_raw_fd(), link.as_ptr()) })
        })?,
        Kind::Deletion => {
            if let Some(real) = real {
                remove(&parent, name, &real)?;
            }
        }
        Kind::Other => {}
    }
    Ok(Done::Written)
}

/// Put what `make` creates under a temporary name in the place of `real`,
/// which stays until that is complete.
fn replace(
    parent: &File,
    name: &OsStr,
    real: Option<Node>,
    id: &str,
    make: impl FnOnce(&str) -> io::Result<()>,
) -> io::Result<()> {
    let staged = temporary(id);
    let staged = OsStr::new(&staged);
    let placed = make(&staged.to_string_lossy()).and_then(|()| match real.filter(Node::is_dir) {
        Some(real) => match exchange(parent, staged, name) {
            Err(error) if error.raw_os_error() == Some(libc::EINVAL) => {
                remove(parent, name, &real)?;
                rename(parent, staged, name)
            }
            exchanged => exchanged.and_then(|()| remove(parent, staged, &real)),
        },
        None => rename(parent, staged, name),
    });
    if placed.is_err() {
        let _ = unlink(parent, staged, 0);
    }
    placed
}

fn write_file(entry: &Entry, files: &File, parent: &File, temporary: &str) -> io::Result<()> {
    let from = File::from(open_within(files, &entry.path, libc::O_RDONLY)?);
    let name = CString::new(temporary)?;
    let fd = unsafe {
        libc::openat(
            parent.as_raw_fd(),
            name.as_ptr(),
            libc::O_WRONLY | libc::O_CREAT | libc::O_EXCL | libc::O_NOFOLLOW | libc::O_CLOEXEC,
            0o600,
        )
    };
    done(fd)?;
    let to = unsafe { File::from_raw_fd(fd) };
    copy_contents(&from, &to)?;
    to.set_permissions(Permissions::from_mode(entry.permissions()))?;
    let times = [
        libc::timespec {
            tv_sec: 0,
            tv_nsec: libc::UTIME_OMIT,
        },
        libc::timespec {
            tv_sec: entry.modified.0,
            tv_nsec: entry.modified.1,
        },
    ];
    done(unsafe { libc::futimens(to.as_raw_fd(), times.as_ptr()) })
}

/// Copy the contents of `from` into the empty file `to`, leaving its holes out.
pub(super) fn copy_contents(mut from: &File, mut to: &File) -> io::Result<()> {
    let end = from.metadata()?.len();
    to.set_len(end)?;
    let mut at = 0;
    while at < end {
        let data = data_from(from, at)?;
        if data >= end {
            break;
        }
        at = hole_from(from, data, end)?;
        from.seek(SeekFrom::Start(data))?;
        to.seek(SeekFrom::Start(data))?;
        io::copy(&mut from.take(at - data), &mut to)?;
    }
    Ok(())
}

/// Remove an entry of `parent` and everything beneath it.
///
/// A directory its owner cannot write is made writable first, since the
/// target had to do the same to remove it.
fn remove(parent: &File, name: &OsStr, node: &Node) -> io::Result<()> {
    if !node.is_dir() {
        return unlink(parent, name, 0);
    }
    let open_up = |node: &Node| match node.meta.mode() & 0o700 {
        0o700 => Ok(()),
        _ => set_permissions(&node.file, node.meta.mode() & DIRECTORY_PERMISSIONS | 0o700),
    };
    open_up(node)?;
    walk(
        &node.directory()?,
        Path::new(""),
        &mut |place, found| match found {
            Found::Entry(node) if node.is_dir() => open_up(node),
            Found::Entry(_) => unlink(place.parent, place.name, 0),
            Found::Finished => unlink(place.parent, place.name, libc::AT_REMOVEDIR),
            Found::Unreadable(error) => Err(error),
        },
    )?;
    unlink(parent, name, libc::AT_REMOVEDIR)
}

/// Remove what the commit of layer `id` left beside the paths of `changes`.
pub(super) fn sweep(project: &File, changes: &ChangeSet, id: &str) {
    let parents: BTreeSet<&Path> = changes
        .entries
        .iter()
        .filter_map(|entry| entry.path.parent())
        .collect();
    let prefix = format!("{TEMPORARY}{id}-");
    let is_ours = |name: &OsStr| {
        name.to_str()
            .and_then(|name| name.strip_prefix(&prefix))
            .is_some_and(|rest| {
                rest.len() == 16 && rest.bytes().all(|digit| digit.is_ascii_hexdigit())
            })
    };
    for parent in parents {
        let Ok(dir) = open_within(project, parent, libc::O_DIRECTORY).map(File::from) else {
            continue;
        };
        for name in names(&dir).unwrap_or_default() {
            if is_ours(&name)
                && let Ok(Some(node)) = Node::find(&dir, Path::new(&name))
            {
                let _ = remove(&dir, &name, &node);
            }
        }
    }
}

fn temporary(id: &str) -> String {
    format!("{TEMPORARY}{id}-{}", random_suffix())
}

fn done(result: libc::c_int) -> io::Result<()> {
    match result {
        -1 => Err(io::Error::last_os_error()),
        _ => Ok(()),
    }
}

fn unlink(parent: &File, name: &OsStr, flags: libc::c_int) -> io::Result<()> {
    let name = CString::new(name.as_bytes())?;
    done(unsafe { libc::unlinkat(parent.as_raw_fd(), name.as_ptr(), flags) })
}

/// Have two names in `parent` trade places, so that neither is ever missing.
/// The system call is made directly, since musl has no function for it.
fn exchange(parent: &File, one: &OsStr, other: &OsStr) -> io::Result<()> {
    let (one, other) = (
        CString::new(one.as_bytes())?,
        CString::new(other.as_bytes())?,
    );
    let dir = parent.as_raw_fd();
    let exchanged = unsafe {
        libc::syscall(
            libc::SYS_renameat2,
            dir,
            one.as_ptr(),
            dir,
            other.as_ptr(),
            libc::RENAME_EXCHANGE,
        )
    };
    if exchanged != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

fn rename(parent: &File, from: &OsStr, to: &OsStr) -> io::Result<()> {
    let (from, to) = (CString::new(from.as_bytes())?, CString::new(to.as_bytes())?);
    let dir = parent.as_raw_fd();
    done(unsafe { libc::renameat(dir, from.as_ptr(), dir, to.as_ptr()) })
}

fn make_directory(parent: &File, name: &OsStr) -> io::Result<()> {
    let name = CString::new(name.as_bytes())?;
    done(unsafe { libc::mkdirat(parent.as_raw_fd(), name.as_ptr(), 0o700) })
}

/// Set the permissions of the directory `dir` names, which need not be open
/// for reading. It keeps its setgid bit.
pub(super) fn set_permissions(dir: &File, permissions: u32) -> io::Result<()> {
    let special = dir.metadata()?.mode() & 0o6000;
    let path = format!("/proc/self/fd/{}", dir.as_raw_fd());
    std::fs::set_permissions(path, Permissions::from_mode(special | permissions))
}

/// The signal that arrived while they were held back, or 0.
static ARRIVED: AtomicI32 = AtomicI32::new(0);

/// Holds back the signals a person or a system ends a program with, and acts
/// on one that arrived once dropped.
///
/// A handler is used rather than a mask, since a mask covers one thread. One
/// commit of the process holds them at a time, so each puts back what was there
/// before any of them.
pub(crate) struct DeferredSignals {
    before: Vec<(libc::c_int, libc::sigaction)>,
    _held: MutexGuard<'static, ()>,
}

impl DeferredSignals {
    pub(crate) fn hold() -> Self {
        extern "C" fn arrived(signal: libc::c_int) {
            ARRIVED.store(signal, Ordering::SeqCst);
        }

        static HELD: Mutex<()> = Mutex::new(());
        let held = HELD.lock().unwrap_or_else(PoisonError::into_inner);
        let mut before = Vec::new();
        for signal in [libc::SIGINT, libc::SIGTERM, libc::SIGHUP, libc::SIGQUIT] {
            unsafe {
                let mut action: libc::sigaction = std::mem::zeroed();
                action.sa_sigaction = arrived as extern "C" fn(libc::c_int) as usize;
                action.sa_flags = libc::SA_RESTART;
                let mut old: libc::sigaction = std::mem::zeroed();
                if libc::sigaction(signal, &action, &mut old) == 0 {
                    before.push((signal, old));
                }
            }
        }
        Self {
            before,
            _held: held,
        }
    }
}

impl Drop for DeferredSignals {
    fn drop(&mut self) {
        for (signal, action) in &self.before {
            unsafe { libc::sigaction(*signal, action, std::ptr::null_mut()) };
        }
        let arrived = ARRIVED.swap(0, Ordering::SeqCst);
        if arrived != 0 {
            unsafe { libc::raise(arrived) };
        }
    }
}
