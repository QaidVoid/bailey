//! Reading directory trees nobody vouches for.
//!
//! Every tree this module's siblings read or remove goes through [`walk`]. It
//! opens each entry relative to its parent, decides what it is from the
//! descriptor it opened, never follows a symlink, and reports what it cannot
//! open instead of passing over it.

use std::ffi::{CString, OsStr, OsString};
use std::fs::{File, FileType, Metadata};
use std::io;
use std::os::fd::{AsFd, AsRawFd, FromRawFd, OwnedFd};
use std::os::unix::ffi::{OsStrExt, OsStringExt};
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};

use crate::backend::isolation::{
    RESOLVE_BENEATH, RESOLVE_NO_MAGICLINKS, RESOLVE_NO_SYMLINKS, RESOLVE_NO_XDEV, openat2,
};

/// An entry of a tree, held by a descriptor that only names it.
pub(crate) struct Node {
    pub file: File,
    pub meta: Metadata,
}

impl Node {
    /// Open `path` beneath `dir`, or return `None` when there is nothing.
    ///
    /// Fails when the way there leads through a symlink or onto another mount.
    pub(super) fn find(dir: &File, path: &Path) -> io::Result<Option<Self>> {
        match open_within(dir, path, libc::O_PATH) {
            Ok(fd) => Self::of(fd).map(Some),
            Err(error) => match error.raw_os_error() {
                Some(libc::ENOENT | libc::ENOTDIR) => Ok(None),
                _ => Err(error),
            },
        }
    }

    pub(crate) fn of(fd: OwnedFd) -> io::Result<Self> {
        let file = File::from(fd);
        let meta = file.metadata()?;
        Ok(Self { file, meta })
    }

    /// The directory this names, opened for reading.
    pub(crate) fn directory(&self) -> io::Result<File> {
        open_within(&self.file, Path::new("."), libc::O_DIRECTORY).map(File::from)
    }

    /// Where the symlink this names points.
    pub(super) fn destination(&self) -> io::Result<PathBuf> {
        let mut buffer = vec![0u8; libc::PATH_MAX as usize];
        let read = unsafe {
            libc::readlinkat(
                self.file.as_raw_fd(),
                c"".as_ptr(),
                buffer.as_mut_ptr().cast(),
                buffer.len(),
            )
        };
        if read < 0 {
            return Err(io::Error::last_os_error());
        }
        buffer.truncate(read as usize);
        Ok(OsString::from_vec(buffer).into())
    }

    pub(crate) fn is_dir(&self) -> bool {
        self.meta.is_dir()
    }

    /// Whether it was changed at `time` or later, in seconds and nanoseconds.
    pub(super) fn changed_since(&self, time: (i64, i64)) -> bool {
        (self.meta.ctime(), self.meta.ctime_nsec()) >= time
    }
}

/// Open `path` without opening the file itself, which takes no permission on it.
///
/// This is `O_PATH`, so a grant installs on `/dev/tty` where there is no
/// controlling terminal. `std::fs::OpenOptions` masks custom flags with
/// `!O_ACCMODE`, and musl counts `O_PATH` within `O_ACCMODE`, so on musl it
/// drops the flag and the open degrades to a plain read.
pub(crate) fn open_path(path: &Path, flags: libc::c_int) -> io::Result<OwnedFd> {
    let path = CString::new(path.as_os_str().as_bytes())?;
    let flags = flags | libc::O_PATH | libc::O_CLOEXEC;
    // SAFETY: `path` ends with a NUL, and a descriptor that is returned is
    // owned from here on.
    match unsafe { libc::open(path.as_ptr(), flags) } {
        -1 => Err(io::Error::last_os_error()),
        fd => Ok(unsafe { OwnedFd::from_raw_fd(fd) }),
    }
}

/// Open `path` beneath `dir` without following a symlink or crossing a mount.
///
/// An empty path is `dir` itself.
pub(crate) fn open_within(dir: &File, path: &Path, flags: libc::c_int) -> io::Result<OwnedFd> {
    let path = if path.as_os_str().is_empty() {
        Path::new(".")
    } else {
        path
    };
    let waits = match flags & libc::O_PATH {
        0 => libc::O_NONBLOCK,
        _ => 0,
    };
    openat2(
        dir.as_fd(),
        path,
        flags | libc::O_NOFOLLOW | waits,
        RESOLVE_BENEATH | RESOLVE_NO_SYMLINKS | RESOLVE_NO_MAGICLINKS | RESOLVE_NO_XDEV,
    )
}

/// What [`walk`] came to.
pub(super) enum Found<'a> {
    /// An entry, before anything beneath it.
    Entry(&'a Node),
    /// A directory, after everything beneath it.
    Finished,
    /// An entry that could not be opened, or a directory that could not be
    /// listed. Nothing is known beneath it.
    Unreadable(io::Error),
}

/// Where in a tree [`walk`] is.
pub(super) struct Place<'a> {
    /// The directory holding the entry.
    pub parent: &'a File,
    /// The entry's name in it.
    pub name: &'a OsStr,
    /// The entry's path from where the walk started.
    pub path: &'a Path,
}

/// Visit everything beneath `dir` in the order of the names, stopping at the
/// first error `visit` returns.
///
/// `at` is the path of `dir` itself, and leads the path of every entry.
pub(super) fn walk(
    dir: &File,
    at: &Path,
    visit: &mut dyn FnMut(Place<'_>, Found<'_>) -> io::Result<()>,
) -> io::Result<()> {
    walk_names(dir, names(dir)?, at, visit)
}

fn walk_names(
    dir: &File,
    listed: Vec<OsString>,
    at: &Path,
    visit: &mut dyn FnMut(Place<'_>, Found<'_>) -> io::Result<()>,
) -> io::Result<()> {
    for name in listed {
        let path = at.join(&name);
        let place = || Place {
            parent: dir,
            name: &name,
            path: &path,
        };
        let node = match open_within(dir, Path::new(&name), libc::O_PATH).and_then(Node::of) {
            Ok(node) => node,
            Err(error) => {
                visit(place(), Found::Unreadable(error))?;
                continue;
            }
        };
        visit(place(), Found::Entry(&node))?;
        if !node.is_dir() {
            continue;
        }
        let inner = if path.as_os_str().len() < libc::PATH_MAX as usize {
            node.directory()
                .and_then(|inner| names(&inner).map(|listed| (inner, listed)))
        } else {
            Err(io::Error::from_raw_os_error(libc::ENAMETOOLONG))
        };
        drop(node);
        match inner {
            Ok((inner, listed)) => {
                walk_names(&inner, listed, &path, visit)?;
                visit(place(), Found::Finished)?;
            }
            Err(error) => visit(place(), Found::Unreadable(error))?,
        }
    }
    Ok(())
}

/// The names in `dir`, in order, each with what it is unless the filesystem
/// does not say.
pub(crate) fn entries(dir: &File) -> io::Result<Vec<(OsString, Option<FileType>)>> {
    let mut entries = std::fs::read_dir(format!("/proc/self/fd/{}", dir.as_raw_fd()))?
        .map(|entry| entry.map(|entry| (entry.file_name(), entry.file_type().ok())))
        .collect::<io::Result<Vec<_>>>()?;
    entries.sort_by(|(one, _), (other, _)| one.cmp(other));
    Ok(entries)
}

/// The names in `dir`, in order.
pub(crate) fn names(dir: &File) -> io::Result<Vec<OsString>> {
    let mut names = std::fs::read_dir(format!("/proc/self/fd/{}", dir.as_raw_fd()))?
        .map(|entry| entry.map(|entry| entry.file_name()))
        .collect::<io::Result<Vec<_>>>()?;
    names.sort();
    Ok(names)
}
