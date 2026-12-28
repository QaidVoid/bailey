//! The store of kept layers.
//!
//! A layer is a directory holding `record.json`, which says what it changes,
//! and `files/`, with the contents of its regular files. It is written under
//! another name and renamed into place, so a layer is there whole or not at
//! all.

use std::collections::hash_map::Entry as Slot;
use std::collections::{HashMap, HashSet};
use std::fs::{self, File};
use std::io::{self, Write};
use std::os::fd::AsRawFd;
use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime};

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use super::commit::copy_contents;
use super::layer::{ChangeSet, Kind};
use super::tree::{Found, Node, open_within, walk};
use super::{Baseline, live, open_directory};
use crate::backend::random_suffix;
use crate::backend::world::real_home;
use crate::environment::usage;

/// The record format this build reads and writes.
const VERSION: u32 = 1;

/// What the name of a layer still being written starts with.
const INCOMING: &str = ".incoming-";

/// What a layer consists of.
const RECORD: &str = "record.json";
const FILES: &str = "files";

/// The directory holding a lock for each project.
const LOCKS: &str = "locks";

/// Whether a layer may still be committed.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub(crate) enum State {
    /// Nothing of it was written to the project.
    Kept,
    /// A commit of it began and did not complete.
    Partial {
        /// The paths that were written, as far as that is known.
        applied: Vec<super::RawPath>,
        /// What stopped the commit, unless bailey itself was killed.
        failure: Option<String>,
    },
}

/// What is known about a kept layer.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct Record {
    pub version: u32,
    pub baseline: Baseline,
    /// When the layer was kept, since the Unix epoch.
    pub kept: Duration,
    /// The program that made the changes.
    #[serde(with = "super::raw_path")]
    pub target: PathBuf,
    pub size: u64,
    pub cap: u64,
    pub state: State,
    /// Whether bailey was killed before the run ended.
    #[serde(default)]
    pub interrupted: bool,
    pub changes: ChangeSet,
}

impl Record {
    pub(super) fn new(
        baseline: &Baseline,
        target: &Path,
        (size, cap): (u64, u64),
        changes: ChangeSet,
    ) -> Self {
        Self {
            version: VERSION,
            baseline: baseline.clone(),
            kept: now(),
            target: target.to_path_buf(),
            size,
            cap,
            state: State::Kept,
            interrupted: false,
            changes,
        }
    }
}

/// How long ago the Unix epoch was.
pub(super) fn now() -> Duration {
    SystemTime::now()
        .duration_since(SystemTime::UNIX_EPOCH)
        .unwrap_or_default()
}

/// A layer in the store.
#[derive(Debug)]
pub(crate) struct Layer {
    pub id: String,
    pub path: PathBuf,
    pub record: Record,
}

impl Layer {
    /// The contents of the layer's files, unless they were lost with the
    /// process that held them.
    pub(crate) fn files(&self) -> Option<File> {
        open_directory(&self.path.join(FILES)).ok()
    }

    /// Write the record again after it changed.
    pub(super) fn save(&self) -> io::Result<()> {
        let next = self.path.join("record.next");
        write_record(&next, &self.record)?;
        publish(&next, &self.path.join(RECORD))
    }

    /// Copy the contents in `from` beside the record.
    pub(super) fn add_files(&self, from: &File) -> io::Result<()> {
        let incoming = self.path.join("files.next");
        copy_files(&self.record.changes, from, &incoming)?;
        publish(&incoming, &self.path.join(FILES))
    }

    /// Have the directory `from`, which is in the store, be the contents.
    pub(super) fn move_files(&self, from: &Path) -> io::Result<()> {
        publish(from, &self.path.join(FILES))
    }

    /// Take the changes at the paths that are `gone` out. Returns how much is
    /// left, or removes the layer when nothing is.
    pub(super) fn shrink(mut self, gone: &HashSet<PathBuf>) -> io::Result<Option<String>> {
        let left = self.record.changes.without(gone);
        if left.differing().next().is_none() {
            return self.remove().map(|()| None);
        }
        let kept: HashSet<&PathBuf> = left.entries.iter().map(|entry| &entry.path).collect();
        let dropped: Vec<PathBuf> = gone
            .iter()
            .filter(|path| !kept.contains(path))
            .map(|path| self.path.join(FILES).join(path))
            .collect();
        let counts = left.counts();
        self.record.changes = left;
        self.record.state = State::Kept;
        self.save()?;
        for path in dropped {
            let _ = fs::remove_file(path);
        }
        Ok(Some(counts))
    }

    pub(super) fn remove(self) -> io::Result<()> {
        drop_whole(&self.path, &self.id)
    }
}

/// Delete the directory at `path`, which holds the layer called `id`. It is no
/// layer from the start, and one that this could not finish with is swept later.
/// There may be nothing to delete.
pub(super) fn drop_whole(path: &Path, id: &str) -> io::Result<()> {
    let leaving = incoming(path.parent().unwrap_or(path), &format!("{id}-dropped"));
    match fs::rename(path, &leaving) {
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(()),
        renamed => renamed.and_then(|()| usage::erase(&leaving)),
    }
}

/// Rename a complete `incoming` into place, so that a power loss leaves it
/// whole or not there.
fn publish(incoming: &Path, path: &Path) -> io::Result<()> {
    write_out(&File::open(incoming)?)?;
    fs::rename(incoming, path)?;
    if let Some(parent) = path.parent() {
        sync_directory(parent)?;
    }
    Ok(())
}

/// Wait until everything written to the filesystem `file` is on is on disk.
pub(super) fn write_out(file: &File) -> io::Result<()> {
    match unsafe { libc::syncfs(file.as_raw_fd()) } {
        0 => Ok(()),
        _ => Err(io::Error::last_os_error()),
    }
}

/// A name for a layer of `project`.
pub(super) fn new_id(project: &Path) -> String {
    let suffix = random_suffix();
    format!(
        "{}-{}-{}",
        plain_name(project),
        now().as_secs(),
        &suffix[..8]
    )
}

/// The name of `project`, in letters that are plain everywhere.
fn plain_name(project: &Path) -> String {
    let name = project.file_name().unwrap_or_default().to_string_lossy();
    let base: String = name
        .trim_start_matches('-')
        .chars()
        .map(|c| match c {
            c if c.is_ascii_alphanumeric() || "-_".contains(c) => c,
            _ => '_',
        })
        .take(48)
        .collect();
    match base.is_empty() {
        true => "project".to_owned(),
        false => base,
    }
}

/// Copy what `project`, the directory at `path`, has at `paths` into the store,
/// in the place of what was there before. Returns where that is.
pub(super) fn keep_former(path: &Path, project: &File, paths: &[PathBuf]) -> io::Result<PathBuf> {
    let root = state_dir().ok_or_else(|| io::Error::other("no home is known"))?;
    let root = root.join("replaced");
    make_private(&root)?;
    let kept = root.join(format!("{}-{}", plain_name(path), &digest(path)[..8]));
    let incoming = root.join(format!(".{}", random_suffix()));
    let mut copied: Option<&PathBuf> = None;
    for path in paths {
        if copied.is_some_and(|copied| path.starts_with(copied)) {
            continue;
        }
        copied = Some(path);
        if let Err(error) = copy_tree(project, path, &incoming) {
            let _ = fs::remove_dir_all(&incoming);
            return Err(io::Error::new(
                error.kind(),
                format!("{}: {error}", path.display()),
            ));
        }
    }
    match fs::remove_dir_all(&kept) {
        Err(error) if error.kind() != io::ErrorKind::NotFound => return Err(error),
        _ => publish(&incoming, &kept)?,
    }
    Ok(kept)
}

/// Copy the files, directories and symlinks at `path` in `from` to the same
/// path in `to`.
fn copy_tree(from: &File, path: &Path, to: &Path) -> io::Result<()> {
    let make = |dir: &Path| {
        fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(dir)
    };
    let copy = |parent: &File, name: &Path, node: &Node, to: &Path| {
        if node.is_dir() {
            return make(to);
        }
        if node.meta.is_symlink() {
            return std::os::unix::fs::symlink(node.destination()?, to);
        }
        if !node.meta.is_file() {
            return Ok(());
        }
        let copied = private_file(to)?;
        copy_contents(&open_within(parent, name, libc::O_RDONLY)?.into(), &copied)?;
        copied.set_permissions(fs::Permissions::from_mode(node.meta.mode() & 0o777))
    };
    let Some(node) = Node::find(from, path)? else {
        return Ok(());
    };
    make(to.join(path).parent().unwrap_or(to))?;
    copy(from, path, &node, &to.join(path))?;
    if !node.is_dir() {
        return Ok(());
    }
    walk(&node.directory()?, path, &mut |place, found| match found {
        Found::Entry(node) => copy(
            place.parent,
            Path::new(place.name),
            node,
            &to.join(place.path),
        ),
        Found::Finished => Ok(()),
        Found::Unreadable(error) => Err(error),
    })
}

/// A name for the project at `path` that no other has.
fn digest(path: &Path) -> String {
    use std::os::unix::ffi::OsStrExt;

    let digest = Sha256::digest(path.as_os_str().as_bytes());
    digest.iter().map(|byte| format!("{byte:02x}")).collect()
}

/// Put a layer in the store, with the contents in `files` where there are any.
pub(super) fn add(id: &str, record: Record, files: Option<&File>) -> io::Result<Layer> {
    let root = prepare()?;
    sweep(&root);
    let incoming = incoming(&root, id);
    fs::DirBuilder::new().mode(0o700).create(&incoming)?;
    let written = write_record(&incoming.join(RECORD), &record)
        .and_then(|()| match files {
            Some(files) => copy_files(&record.changes, files, &incoming.join(FILES)),
            None => Ok(()),
        })
        .and_then(|()| {
            let path = root.join(id);
            publish(&incoming, &path)?;
            Ok(path)
        });
    match written {
        Ok(path) => Ok(Layer {
            id: id.to_owned(),
            path,
            record,
        }),
        Err(error) => {
            let _ = fs::remove_dir_all(&incoming);
            Err(error)
        }
    }
}

/// Have the directory `dir`, which is in the store, be the layer called `id`,
/// with what is in its directory `upper` as the contents.
///
/// Wherever this ends early, [`complete`] goes on.
pub(super) fn turn_into(dir: &Path, id: &str, upper: &Path, record: &Record) -> io::Result<()> {
    write_record(&dir.join(RECORD), record)?;
    write_out(&File::open(dir)?)?;
    fs::rename(upper, dir.join(FILES))?;
    complete(dir, id).map(drop)
}

/// Do the last step of [`turn_into`], if that is all that is missing. Returns
/// whether it was.
pub(super) fn complete(dir: &Path, id: &str) -> io::Result<bool> {
    if dir.join(FILES).symlink_metadata().is_err() {
        return Ok(false);
    }
    let path = dir.with_file_name(id);
    fs::rename(dir, &path)?;
    if let Some(root) = path.parent() {
        sync_directory(root)?;
    }
    Ok(true)
}

/// Where this process prepares the layer called `id`.
pub(super) fn incoming(root: &Path, id: &str) -> PathBuf {
    root.join(format!("{INCOMING}{}-{id}", std::process::id()))
}

/// Have a rename in `dir` outlast a power failure, where its filesystem can.
pub(crate) fn sync_directory(dir: &Path) -> io::Result<()> {
    match File::open(dir)?.sync_all() {
        Err(error) if error.raw_os_error() == Some(libc::EINVAL) => Ok(()),
        synced => synced,
    }
}

fn write_record(path: &Path, record: &Record) -> io::Result<()> {
    let mut file = private_file(path)?;
    file.write_all(&serde_json::to_vec(record)?)
}

fn private_file(path: &Path) -> io::Result<File> {
    File::options()
        .write(true)
        .create(true)
        .truncate(true)
        .mode(0o600)
        .open(path)
}

/// Copy every regular file of `changes` that can be read out of `from`.
///
/// Holes stay holes, and links stay links where the store can hold them.
fn copy_files(changes: &ChangeSet, from: &File, to: &Path) -> io::Result<()> {
    let make = |dir: &Path| {
        fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(dir)
    };
    make(to)?;
    let mut linked = HashMap::new();
    for entry in &changes.entries {
        if !matches!(entry.kind, Kind::File(_)) || entry.is_unreadable() {
            continue;
        }
        let path = to.join(&entry.path);
        if let Some(parent) = path.parent() {
            make(parent)?;
        }
        let contents = File::from(open_within(from, &entry.path, libc::O_RDONLY)?);
        let meta = contents.metadata()?;
        if meta.nlink() > 1 {
            match linked.entry(meta.ino()) {
                Slot::Occupied(first) => {
                    if fs::hard_link::<&PathBuf, _>(first.get(), &path).is_ok() {
                        continue;
                    }
                }
                Slot::Vacant(slot) => {
                    slot.insert(path.clone());
                }
            }
        }
        copy_contents(&contents, &private_file(&path)?)?;
    }
    Ok(())
}

/// Remove what a bailey that is gone was still writing or deleting.
pub(super) fn sweep(root: &Path) {
    let Ok(entries) = fs::read_dir(root) else {
        return;
    };
    for entry in entries.flatten() {
        let name = entry.file_name();
        let writer = name
            .to_str()
            .and_then(|name| name.strip_prefix(INCOMING)?.split('-').next()?.parse().ok());
        if let Some(pid) = writer
            && unsafe { libc::kill(pid, 0) } != 0
            && io::Error::last_os_error().raw_os_error() == Some(libc::ESRCH)
        {
            let _ = usage::erase(&entry.path());
        }
    }
}

/// Every layer in the store, newest first.
pub(crate) fn list() -> io::Result<Vec<Layer>> {
    let Some(root) = root() else {
        return Ok(Vec::new());
    };
    live::adopt(&root);
    let entries = match fs::read_dir(&root) {
        Ok(entries) => entries,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(error) => return Err(error),
    };
    let mut layers = Vec::new();
    for entry in entries {
        let entry = entry?;
        let Ok(id) = entry.file_name().into_string() else {
            continue;
        };
        if id == LOCKS || id.starts_with('.') {
            continue;
        }
        match read(&entry.path()) {
            Ok(record) => layers.push(Layer {
                id,
                path: entry.path(),
                record,
            }),
            Err(error) if error.kind() == io::ErrorKind::NotFound => {}
            Err(error) => eprintln!("bailey: warning: the kept layer `{id}`: {error}"),
        }
    }
    layers.sort_by(|a, b| (b.record.kept, &b.id).cmp(&(a.record.kept, &a.id)));
    Ok(layers)
}

/// The layer called `id`.
pub(crate) fn find(id: &str) -> io::Result<Layer> {
    let unknown = || io::Error::new(io::ErrorKind::NotFound, format!("no kept layer is `{id}`"));
    if id.is_empty() || id == LOCKS || id.starts_with('.') || id.contains('/') {
        return Err(unknown());
    }
    let root = root().ok_or_else(unknown)?;
    live::adopt(&root);
    find_only(&root, id)
}

/// The layer called `id` in the store at `root`, as it is there now.
pub(super) fn find_only(root: &Path, id: &str) -> io::Result<Layer> {
    let unknown = || io::Error::new(io::ErrorKind::NotFound, format!("no kept layer is `{id}`"));
    let path = root.join(id);
    let record = read(&path).map_err(|error| match error.kind() {
        io::ErrorKind::NotFound => unknown(),
        _ => error,
    })?;
    Ok(Layer {
        id: id.to_owned(),
        path,
        record,
    })
}

fn read(layer: &Path) -> io::Result<Record> {
    #[derive(Deserialize)]
    struct Versioned {
        version: u32,
    }

    let text = fs::read(layer.join(RECORD))?;
    let Versioned { version } = serde_json::from_slice(&text)?;
    if version != VERSION {
        return Err(io::Error::other(format!(
            "its record has version {version}, and this bailey reads {VERSION}"
        )));
    }
    Ok(serde_json::from_slice(&text)?)
}

/// Hold the commits to `project`, waiting for one that is under way.
pub(crate) fn lock(project: &Path) -> io::Result<File> {
    let locks = prepare()?.join(LOCKS);
    make_private(&locks)?;
    let file = private_file(&locks.join(format!("{}.lock", digest(project))))?;
    loop {
        if unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX) } == 0 {
            return Ok(file);
        }
        let error = io::Error::last_os_error();
        if error.kind() != io::ErrorKind::Interrupted {
            return Err(error);
        }
    }
}

/// The directory bailey keeps its state in, which holds nothing a target may
/// reach.
pub(crate) fn state_dir() -> Option<PathBuf> {
    std::env::var_os("XDG_STATE_HOME")
        .map(PathBuf::from)
        .filter(|dir| dir.is_absolute())
        .or_else(|| Some(real_home()?.join(".local/state")))
        .map(|state| state.join("bailey"))
}

/// The directory kept layers are in, whether or not it exists.
pub(crate) fn root() -> Option<PathBuf> {
    state_dir().map(|state| state.join("changes"))
}

/// The directory kept layers are in, created private to the user if needed.
pub(crate) fn prepare() -> io::Result<PathBuf> {
    let root =
        root().ok_or_else(|| io::Error::other("neither XDG_STATE_HOME nor a home is known"))?;
    make_private(&root)?;
    Ok(root)
}

/// Create `dir` and what is missing above it, and make it private to the user.
pub(crate) fn make_private(dir: &Path) -> io::Result<()> {
    let named =
        |error: io::Error| io::Error::new(error.kind(), format!("`{}`: {error}", dir.display()));
    fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(dir)
        .map_err(named)?;
    let meta = fs::symlink_metadata(dir).map_err(named)?;
    if !meta.is_dir() || meta.uid() != unsafe { libc::geteuid() } {
        return Err(named(io::Error::other(
            "not a directory of this user's own",
        )));
    }
    if meta.mode() & 0o077 != 0 {
        fs::set_permissions(dir, fs::Permissions::from_mode(0o700)).map_err(named)?;
    }
    Ok(())
}
