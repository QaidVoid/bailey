//! What a layer changes, and how that is told.

use std::collections::HashMap;
use std::ffi::CStr;
use std::fmt::Write as _;
use std::fs::File;
use std::io;
use std::os::fd::AsRawFd;
use std::os::unix::fs::{FileExt, FileTypeExt, MetadataExt};
use std::path::{Component, Path, PathBuf};

use serde::{Deserialize, Serialize};

use super::Baseline;
use super::automatic;
use super::tree::{Found, Node, open_within, walk};

/// How many entries the text of a summary lists.
pub(crate) const LISTED: usize = 40;

/// The longest path of an entry, in bytes, which leaves room for the path of
/// the store and the name of a layer in it.
fn longest() -> usize {
    let store = super::store::root().map_or(0, |root| root.as_os_str().len());
    (libc::PATH_MAX as usize).saturating_sub(store + 256)
}

/// The bits of a file's mode a commit carries.
const PERMISSIONS: u32 = 0o777;

/// The bits of a directory's mode a commit carries.
pub(super) const DIRECTORY_PERMISSIONS: u32 = 0o1777;

/// What an entry of a layer is.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub(crate) enum Kind {
    /// A regular file, with its size in bytes.
    File(u64),
    /// A directory. One that replaces its real counterpart hides everything
    /// the real one holds.
    Directory { replaces: bool },
    /// A symlink, with its destination.
    Symlink(#[serde(with = "super::raw_path")] PathBuf),
    /// The removal of the real entry.
    Deletion,
    /// Anything else, such as a named pipe.
    Other,
}

/// Why an entry is not committed.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub(crate) enum Refusal {
    /// It is not a file, a directory or a symlink.
    Unsupported,
    /// It could not be opened or listed, for this reason.
    Unreadable(String),
    /// It is a path the policy denies or keeps read-only, or would take one
    /// with it.
    Denied,
    /// It is in a directory that is not committed itself.
    Beneath,
}

/// One path a layer holds something for.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct Entry {
    /// The path within the project, empty for the project itself.
    #[serde(with = "super::raw_path")]
    pub path: PathBuf,
    pub kind: Kind,
    pub mode: u32,
    /// When it was last modified, in seconds and nanoseconds.
    pub modified: (i64, i64),
    /// Whether overlayfs recorded that it was copied from the project.
    pub copied: bool,
    /// How the project differed from this when the run ended, or `None` when
    /// it did not.
    pub difference: Option<Difference>,
    /// Whether it takes the place of a real directory, which goes away with
    /// everything in it.
    pub replaces: bool,
    pub refusal: Option<Refusal>,
    /// Since when this is based on what the project has, where that is not when
    /// the run started.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub since: Option<(i64, i64)>,
}

impl Entry {
    /// Whether applying this takes away whatever is at its path.
    pub(super) fn removes(&self) -> bool {
        !matches!(self.kind, Kind::Directory { replaces: false })
    }

    /// Since when a change of the project at its path is a conflict.
    pub(super) fn since(&self, baseline: &Baseline) -> (i64, i64) {
        self.since.unwrap_or(baseline.started)
    }

    pub(super) fn permissions(&self) -> u32 {
        self.carried(self.mode)
    }

    /// The bits of `mode` that a commit of this carries.
    pub(super) fn carried(&self, mode: u32) -> u32 {
        match self.kind {
            Kind::Directory { .. } => mode & DIRECTORY_PERMISSIONS,
            _ => mode & PERMISSIONS,
        }
    }

    /// Whether a summary lists this however long it is.
    fn is_marked(&self) -> bool {
        self.replaces || !self.marks().is_empty()
    }

    /// What runs this by itself once it is in the project.
    fn runner(&self) -> Option<&'static str> {
        automatic::runner(&self.path, &self.kind).filter(|_| self.refusal.is_none())
    }

    pub(super) fn is_unreadable(&self) -> bool {
        matches!(self.refusal, Some(Refusal::Unreadable(_)))
    }

    /// What the user should know about this before answering.
    pub(crate) fn marks(&self) -> Vec<String> {
        let escapes = self
            .escapes()
            .then(|| "points outside the project".to_owned());
        let replaces = (self.replaces && !matches!(self.kind, Kind::Directory { .. }))
            .then(|| "replaces a directory and everything in it".to_owned());
        let refusal = self.refusal.as_ref().map(|refusal| match refusal {
            Refusal::Unsupported => {
                "cannot be committed: not a file, a directory or a symlink".to_owned()
            }
            Refusal::Unreadable(reason) => format!("cannot be committed: {reason}"),
            Refusal::Denied => "refused: the policy keeps it from being written".to_owned(),
            Refusal::Beneath => {
                "cannot be committed: something in the directory that replaces the real one is \
                 not"
                .to_owned()
            }
        });
        escapes.into_iter().chain(replaces).chain(refusal).collect()
    }

    /// Whether the symlink leads out of the project.
    fn escapes(&self) -> bool {
        let Kind::Symlink(to) = &self.kind else {
            return false;
        };
        let mut depth = self.path.components().count().saturating_sub(1);
        for part in to.components() {
            match part {
                Component::RootDir | Component::Prefix(_) => return true,
                Component::ParentDir if depth == 0 => return true,
                Component::ParentDir => depth -= 1,
                Component::Normal(_) => depth += 1,
                Component::CurDir => {}
            }
        }
        false
    }
}

/// What a layer holds, parents before what is in them.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct ChangeSet {
    pub entries: Vec<Entry>,
    /// The bytes its files take once each is written out, which is more than
    /// the layer holds where several of them are links to one file.
    pub written: u64,
    /// What was known of paths that something above them hides now.
    #[serde(skip)]
    pub hidden: HashMap<PathBuf, Hidden>,
}

/// A path that a replaced, deleted or closed directory hides.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Hidden {
    /// Since when it was based on the project's.
    pub since: (i64, i64),
    /// Whether it was a directory that showed what the project has in it.
    pub merged: bool,
}

impl ChangeSet {
    /// Read the upper directory of an overlay, whose contents a target wrote.
    ///
    /// Every directory is listed and every regular file opened here, so
    /// nothing turns out to be unreadable once a commit has begun. `denied`
    /// are paths within the project.
    pub(crate) fn read(upper: &File, denied: &[PathBuf]) -> io::Result<Self> {
        let mut entries = vec![entry(PathBuf::new(), &Node::of(upper.try_clone()?.into())?)];
        entries[0].kind = Kind::Directory { replaces: false };
        let mut written = 0;
        let longest = longest();
        walk(upper, Path::new(""), &mut |place, found| {
            match found {
                Found::Entry(node) => {
                    let mut read = entry(place.path.to_path_buf(), node);
                    if node.meta.is_file() {
                        written += node.meta.blocks() * 512;
                    }
                    if place.path.as_os_str().len() > longest {
                        read.refusal = Some(Refusal::Unreadable(
                            "its path is too long to keep".to_owned(),
                        ));
                    } else if node.meta.is_file()
                        && let Err(error) =
                            open_within(place.parent, Path::new(place.name), libc::O_RDONLY)
                    {
                        read.refusal = Some(Refusal::Unreadable(error.to_string()));
                    }
                    entries.push(read);
                }
                Found::Unreadable(error) => {
                    let refusal = Some(Refusal::Unreadable(error.to_string()));
                    match entries.last_mut().filter(|entry| entry.path == place.path) {
                        Some(entry) => entry.refusal = refusal,
                        None => entries.push(Entry {
                            path: place.path.to_path_buf(),
                            kind: Kind::Other,
                            mode: 0,
                            modified: (0, 0),
                            copied: false,
                            difference: None,
                            replaces: false,
                            refusal,
                            since: None,
                        }),
                    }
                }
                Found::Finished => {}
            }
            Ok(())
        })?;
        let mut read = Self {
            entries,
            written,
            hidden: HashMap::new(),
        };
        read.refuse(denied);
        Ok(read)
    }

    /// Mark what a commit must leave alone.
    ///
    /// A directory that would replace a real one is applied whole or not at
    /// all, so an entry in it that is denied or cannot be read keeps the real
    /// directory as it is.
    pub(super) fn refuse(&mut self, denied: &[PathBuf]) {
        for entry in &mut self.entries {
            if denied.iter().any(|path| {
                entry.path.starts_with(path) || entry.removes() && path.starts_with(&entry.path)
            }) && !entry.is_unreadable()
            {
                entry.refusal = Some(Refusal::Denied);
            }
        }
        let holding: Vec<PathBuf> = self
            .entries
            .iter()
            .filter(|entry| {
                matches!(
                    entry.refusal,
                    Some(Refusal::Denied | Refusal::Unreadable(_))
                )
            })
            .map(|entry| entry.path.clone())
            .collect();
        let mut kept: Option<PathBuf> = None;
        for entry in &mut self.entries {
            if kept.as_ref().is_some_and(|dir| entry.path.starts_with(dir)) {
                entry.refusal.get_or_insert(Refusal::Beneath);
                continue;
            }
            if entry.kind != (Kind::Directory { replaces: true }) {
                continue;
            }
            let own = entry.path.clone();
            if holding.iter().any(|path| path.starts_with(&own)) {
                entry.refusal.get_or_insert(Refusal::Beneath);
                kept = Some(own);
            }
        }
    }

    /// The entries a commit goes through, each with whether it is applied. One
    /// that is not is an unchanged directory that holds one that is.
    ///
    /// Everything beneath a directory that replaces a real one is applied.
    pub(super) fn applied(&self) -> impl Iterator<Item = (&Entry, bool)> {
        let mut made: Option<&Path> = None;
        let found: Vec<_> = self
            .entries
            .iter()
            .filter(|entry| entry.refusal.is_none())
            .map(|entry| {
                let within = made.is_some_and(|made| entry.path.starts_with(made));
                if !within && entry.kind == (Kind::Directory { replaces: true }) {
                    made = Some(&entry.path);
                }
                (entry, within || entry.difference.is_some())
            })
            .collect();
        let mut next: Option<&Path> = None;
        let mut kept: Vec<_> = found
            .into_iter()
            .rev()
            .filter(|(entry, differs)| {
                if *differs {
                    next = Some(&entry.path);
                }
                next.is_some_and(|next| next.starts_with(&entry.path))
            })
            .collect();
        kept.reverse();
        kept.into_iter()
    }

    /// Compare every entry with the project as it is now.
    ///
    /// Without a project, every entry reads as an addition. `files` is the
    /// directory the contents are in, and `started` is when the run was.
    ///
    /// A file the target moved still says it was copied from the project. It is
    /// taken to be new where nothing can have been at its path since.
    pub(super) fn compare(
        &mut self,
        project: Option<&File>,
        files: &File,
        baseline: &Baseline,
    ) -> io::Result<()> {
        let mut counterparts = project.map(Counterparts::of);
        for entry in &mut self.entries {
            let real = match &mut counterparts {
                Some(counterparts) => counterparts.find(entry),
                None => Ok(None),
            };
            if let (Ok(None), Some(project)) = (&real, project) {
                entry.copied &= !undisturbed(project, &entry.path, entry.since(baseline));
            }
            entry.replaces = matches!(&real, Ok(Some(real)) if real.is_dir())
                && entry.removes()
                && entry.kind != Kind::Deletion;
            if entry.path.as_os_str().is_empty() && entry.permissions() == baseline.mode {
                continue;
            }
            entry.difference = match (real, project) {
                (Ok(None), Some(_)) if entry.kind == Kind::Deletion => None,
                (_, _) if entry.kind == Kind::Deletion => Some(Difference::Deleted),
                (Ok(None), _) => Some(Difference::Added),
                (Ok(Some(real)), Some(project))
                    if entry.refusal.is_none() && same(entry, &real, project, files)? =>
                {
                    None
                }
                _ => Some(Difference::Modified),
            };
        }
        Ok(())
    }

    /// The entries that differ from the project, as it was compared.
    pub(crate) fn differing(&self) -> impl Iterator<Item = &Entry> + Clone {
        self.entries
            .iter()
            .filter(|entry| entry.difference.is_some())
    }

    /// The entries a commit leaves out although they differ.
    pub(crate) fn refused(&self) -> impl Iterator<Item = &Entry> {
        self.differing().filter(|entry| entry.refusal.is_some())
    }

    /// How many paths are added, modified and deleted.
    pub(crate) fn counts(&self) -> String {
        Self::counted(self.differing())
    }

    /// How many paths a commit adds, modifies and deletes.
    pub(crate) fn written_counts(&self) -> String {
        Self::counted(self.differing().filter(|entry| entry.refusal.is_none()))
    }

    fn counted<'a>(entries: impl Iterator<Item = &'a Entry> + Clone) -> String {
        let count = |difference| {
            let entries = entries.clone();
            entries
                .filter(|entry| entry.difference == Some(difference))
                .count()
        };
        format!(
            "{} added, {} modified, {} deleted",
            count(Difference::Added),
            count(Difference::Modified),
            count(Difference::Deleted)
        )
    }

    /// The lines that name what a commit writes and a tool then runs by itself,
    /// or nothing.
    pub(crate) fn automatic(&self) -> String {
        let mut lines = String::new();
        for (entry, tool) in self
            .differing()
            .filter_map(|entry| Some((entry, entry.runner()?)))
        {
            if lines.is_empty() {
                lines.push_str(
                    "  run on this machine by themselves once they are in the project, among the \
                     files bailey knows of:\n",
                );
            }
            let _ = writeln!(lines, "    {entry}  [{tool}]");
        }
        lines
    }

    /// The lines that list what differs: first what runs by itself, then every
    /// marked entry and others up to `limit` in all.
    pub(crate) fn listing(&self, limit: usize) -> String {
        let mut lines = self.automatic();
        let others = || self.differing().filter(|entry| entry.runner().is_none());
        if !lines.is_empty() && others().next().is_some() {
            lines.push_str("  the others:\n");
        }
        let marked = others().filter(|entry| entry.is_marked()).count();
        let mut room = limit.saturating_sub(marked);
        let mut left = 0;
        for entry in others() {
            if !entry.is_marked() {
                if room == 0 {
                    left += 1;
                    continue;
                }
                room -= 1;
            }
            let _ = writeln!(lines, "  {entry}");
        }
        if left > 0 {
            let _ = writeln!(
                lines,
                "  and {left} more, which `bailey changes show` lists once the layer is kept"
            );
        }
        lines
    }
}

/// Finds what the project has at the path of each entry of a layer, asked for
/// in their order.
///
/// Where the layer puts a directory in the place of something else, nothing is
/// beneath it, even if that was a symlink to a directory. Beneath one that
/// replaces a directory, nothing is reached through a symlink in that.
pub(super) struct Counterparts<'a> {
    project: &'a File,
    made: Option<PathBuf>,
    replaced: Option<PathBuf>,
}

impl<'a> Counterparts<'a> {
    pub(super) fn of(project: &'a File) -> Self {
        Self {
            project,
            made: None,
            replaced: None,
        }
    }

    pub(super) fn find(&mut self, entry: &Entry) -> io::Result<Option<Node>> {
        if let Some(made) = &self.made
            && entry.path.starts_with(made)
        {
            return Ok(None);
        }
        let within =
            |dir: &Option<PathBuf>| dir.as_ref().is_some_and(|dir| entry.path.starts_with(dir));
        let real = match Node::find(self.project, &entry.path) {
            Err(error) if error.raw_os_error() == Some(libc::ELOOP) && within(&self.replaced) => {
                None
            }
            real => real?,
        };
        if entry.kind == (Kind::Directory { replaces: true }) {
            match &real {
                Some(real) if !real.is_dir() => self.made = Some(entry.path.clone()),
                Some(_) if !within(&self.replaced) => self.replaced = Some(entry.path.clone()),
                _ => {}
            }
        }
        Ok(real)
    }
}

/// Whether nothing was removed from `path`, where nothing is, since `started`.
/// The directory it was in would have changed.
fn undisturbed(project: &File, path: &Path, started: (i64, i64)) -> bool {
    path.ancestors()
        .skip(1)
        .find_map(|above| match Node::find(project, above) {
            Err(error) if error.raw_os_error() == Some(libc::ELOOP) => None,
            found => found.transpose(),
        })
        .is_some_and(|above| above.is_ok_and(|above| !above.changed_since(started)))
}

impl std::fmt::Display for Entry {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let difference = self.difference.map_or("", Difference::name);
        write!(f, "{difference:<9} {}", shown(&self.path))?;
        match &self.kind {
            Kind::Directory { .. } if self.replaces => f.write_str("/  (replaced)")?,
            Kind::Directory { .. } => f.write_str("/")?,
            Kind::Symlink(to) => write!(f, " -> {}", shown(to))?,
            _ => {}
        }
        for mark in self.marks() {
            write!(f, "  ({mark})")?;
        }
        Ok(())
    }
}

/// How the project differs once an entry is applied.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub(crate) enum Difference {
    Added,
    Modified,
    Deleted,
}

impl Difference {
    fn name(self) -> &'static str {
        match self {
            Self::Added => "added",
            Self::Modified => "modified",
            Self::Deleted => "deleted",
        }
    }
}

/// `path` for a terminal, quoted when it holds anything that is not plain
/// text.
pub(crate) fn shown(path: &Path) -> String {
    if path.as_os_str().is_empty() {
        return ".".to_owned();
    }
    let quoted = format!("{path:?}");
    match path.to_str() {
        Some(plain) if quoted[1..quoted.len() - 1] == *plain && plain.trim() == plain => {
            plain.to_owned()
        }
        _ => quoted,
    }
}

/// `bytes` for a person.
pub(crate) fn size(bytes: u64) -> String {
    let units = ["bytes", "KiB", "MiB", "GiB", "TiB"];
    let mut value = bytes as f64;
    let mut unit = 0;
    while value >= 1024.0 && unit + 1 < units.len() {
        value /= 1024.0;
        unit += 1;
    }
    let digits = usize::from(unit > 0 && value.fract() > 0.05);
    format!("{value:.digits$} {}", units[unit])
}

/// Describe one entry of an overlay's upper directory.
pub(super) fn entry(path: PathBuf, node: &Node) -> Entry {
    let meta = &node.meta;
    let kind = meta.file_type();
    let mut refusal = None;
    let mut unreadable = |error: io::Error| {
        refusal = Some(Refusal::Unreadable(error.to_string()));
    };
    let mut copied = false;
    let kind = if kind.is_file() {
        match attribute(node, c"user.overlay.origin") {
            Ok(origin) => copied = origin.is_some(),
            Err(error) => unreadable(error),
        }
        Kind::File(meta.len())
    } else if kind.is_dir() {
        match attribute(node, c"user.overlay.origin") {
            Ok(origin) => copied = origin.is_some(),
            Err(error) => unreadable(error),
        }
        let replaces = match attribute(node, c"user.overlay.opaque") {
            Ok(opaque) => opaque.as_deref() == Some(b"y"),
            Err(error) => {
                unreadable(error);
                false
            }
        };
        Kind::Directory { replaces }
    } else if kind.is_symlink() {
        match node.destination() {
            Ok(to) => Kind::Symlink(to),
            Err(error) => {
                unreadable(error);
                Kind::Other
            }
        }
    } else if kind.is_char_device() && meta.rdev() == 0 {
        Kind::Deletion
    } else {
        refusal = Some(Refusal::Unsupported);
        Kind::Other
    };
    Entry {
        path,
        kind,
        mode: meta.mode() & 0o7777,
        modified: (meta.mtime(), meta.mtime_nsec()),
        copied,
        difference: None,
        replaces: false,
        refusal,
        since: None,
    }
}

/// The value of an extended attribute, or `None` when it is not set.
///
/// The descriptor only names the entry, so the attribute is read through its
/// link in `/proc`.
fn attribute(node: &Node, name: &CStr) -> io::Result<Option<Vec<u8>>> {
    let path = std::ffi::CString::new(format!("/proc/self/fd/{}", node.file.as_raw_fd()))?;
    let mut value = vec![0u8; 256];
    let read = unsafe {
        libc::getxattr(
            path.as_ptr(),
            name.as_ptr(),
            value.as_mut_ptr().cast(),
            value.len(),
        )
    };
    if read < 0 {
        let error = io::Error::last_os_error();
        return match error.raw_os_error() {
            Some(libc::ENODATA) => Ok(None),
            Some(libc::ERANGE) => Ok(Some(Vec::new())),
            _ => Err(error),
        };
    }
    value.truncate(read as usize);
    Ok(Some(value))
}

/// Whether committing `entry` over `real` would change nothing.
pub(super) fn same(entry: &Entry, real: &Node, project: &File, files: &File) -> io::Result<bool> {
    let permissions = entry.carried(real.meta.mode()) == entry.permissions();
    Ok(match &entry.kind {
        Kind::File(size) => {
            permissions
                && real.meta.is_file()
                && real.meta.len() == *size
                && match open_within(project, &entry.path, libc::O_RDONLY) {
                    Ok(real) => {
                        let ours = open_within(files, &entry.path, libc::O_RDONLY)?;
                        equal(&real.into(), &ours.into(), *size)?
                    }
                    Err(_) => false,
                }
        }
        Kind::Directory { replaces } => !replaces && permissions && real.is_dir(),
        Kind::Symlink(to) => {
            real.meta.is_symlink()
                && real
                    .destination()
                    .is_ok_and(|real| real.as_os_str() == to.as_os_str())
        }
        Kind::Deletion | Kind::Other => false,
    })
}

/// Whether two files of `len` bytes hold the same, passing over what is a hole
/// in both.
fn equal(one: &File, other: &File, len: u64) -> io::Result<bool> {
    const CHUNK: u64 = 1 << 16;
    let mut buffers = [vec![0; CHUNK as usize], vec![0; CHUNK as usize]];
    let mut at = 0;
    while at < len {
        at = data_from(one, at)?.min(data_from(other, at)?);
        let many = CHUNK.min(len.saturating_sub(at)) as usize;
        let [ours, theirs] = &mut buffers;
        for (file, buffer) in [(one, &mut *ours), (other, &mut *theirs)] {
            match file.read_exact_at(&mut buffer[..many], at) {
                Err(error) if error.kind() == io::ErrorKind::UnexpectedEof => return Ok(false),
                read => read?,
            }
        }
        if ours[..many] != theirs[..many] {
            return Ok(false);
        }
        at += many as u64;
    }
    Ok(true)
}

/// Where the data of `file` goes on at or after `at`, or `u64::MAX` when only
/// a hole is left. A filesystem that cannot tell has data everywhere.
pub(super) fn data_from(file: &File, at: u64) -> io::Result<u64> {
    match seek(file, at, libc::SEEK_DATA) {
        Err(error) if error.raw_os_error() == Some(libc::ENXIO) => Ok(u64::MAX),
        Err(error) if cannot_tell(&error) => Ok(at),
        data => data,
    }
}

/// Where the data of `file` at `at` ends, which is at `end` when no hole
/// follows.
pub(super) fn hole_from(file: &File, at: u64, end: u64) -> io::Result<u64> {
    match seek(file, at, libc::SEEK_HOLE) {
        Err(error) if cannot_tell(&error) => Ok(end),
        hole => hole,
    }
}

fn cannot_tell(error: &io::Error) -> bool {
    matches!(
        error.raw_os_error(),
        Some(libc::EINVAL | libc::EOPNOTSUPP | libc::ENOSYS)
    )
}

fn seek(file: &File, at: u64, whence: libc::c_int) -> io::Result<u64> {
    match unsafe { libc::lseek(file.as_raw_fd(), at as libc::off_t, whence) } {
        -1 => Err(io::Error::last_os_error()),
        found => Ok(found as u64),
    }
}
