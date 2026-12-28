//! Taking changes out of the upper directory of an overlay that is not mounted.

use std::collections::HashSet;
use std::ffi::CString;
use std::fs::File;
use std::io;
use std::os::fd::AsRawFd;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};

use super::commit::set_permissions;
use super::layer::{ChangeSet, DIRECTORY_PERMISSIONS};
use super::tree::{Node, open_within};

/// Have every directory that is `gone` from `changes` and still holds something
/// be what the project has there, so that the rest lies over that.
pub(crate) fn level(
    upper: &File,
    project: &File,
    changes: &ChangeSet,
    gone: &HashSet<PathBuf>,
) -> io::Result<()> {
    let left = changes.without(gone);
    for entry in left.entries.iter().filter(|e| gone.contains(&e.path)) {
        let dir = open(upper, &entry.path)?;
        let mode = dir.metadata()?.mode() & DIRECTORY_PERMISSIONS;
        set_permissions(&dir, mode | 0o700)?;
        let path = CString::new(format!("/proc/self/fd/{}", dir.as_raw_fd()))?;
        let name = c"user.overlay.opaque";
        if unsafe { libc::removexattr(path.as_ptr(), name.as_ptr()) } != 0 {
            let error = io::Error::last_os_error();
            if error.raw_os_error() != Some(libc::ENODATA) {
                return Err(error);
            }
        }
        let real = match Node::find(project, &entry.path) {
            Err(error) if matches!(error.raw_os_error(), Some(libc::ELOOP | libc::ENOTDIR)) => None,
            real => real?.filter(Node::is_dir),
        };
        let wanted = real.map_or(mode, |real| real.meta.mode() & DIRECTORY_PERMISSIONS);
        set_permissions(&dir, wanted)?;
    }
    Ok(())
}

/// Move everything else that is `gone` from `changes` into `aside`, one entry
/// after the other and each whole.
pub(crate) fn take_out(
    upper: &File,
    changes: &ChangeSet,
    gone: &HashSet<PathBuf>,
    aside: &File,
) -> io::Result<()> {
    let left = changes.without(gone);
    let left: HashSet<&Path> = left.entries.iter().map(|e| e.path.as_path()).collect();
    let mut moved: Option<&Path> = None;
    for (number, entry) in changes.entries.iter().enumerate() {
        let path = entry.path.as_path();
        if left.contains(path) || moved.is_some_and(|moved| path.starts_with(moved)) {
            continue;
        }
        let (Some(parent), Some(name)) = (path.parent(), path.file_name()) else {
            continue;
        };
        let parent = open(upper, parent)?;
        let mode = parent.metadata()?.mode() & DIRECTORY_PERMISSIONS;
        set_permissions(&parent, mode | 0o700)?;
        if let Some(node) = Node::find(&parent, Path::new(name))?.filter(Node::is_dir) {
            set_permissions(&node.file, 0o700)?;
        }
        let (name, to) = (
            CString::new(name.as_bytes())?,
            CString::new(number.to_string())?,
        );
        let (from, into) = (parent.as_raw_fd(), aside.as_raw_fd());
        let renamed = unsafe { libc::renameat(from, name.as_ptr(), into, to.as_ptr()) };
        let renamed = match renamed {
            0 => Ok(()),
            _ => Err(io::Error::last_os_error()),
        };
        set_permissions(&parent, mode)?;
        renamed?;
        moved = Some(path);
    }
    Ok(())
}

fn open(dir: &File, path: &Path) -> io::Result<File> {
    open_within(dir, path, libc::O_PATH | libc::O_DIRECTORY).map(File::from)
}
