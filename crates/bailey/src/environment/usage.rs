//! Measuring and deleting what a program wrote into the store.

use std::collections::{BTreeSet, HashSet};
use std::ffi::{CString, OsStr, OsString};
use std::fs::{self, File};
use std::io;
use std::os::fd::{AsRawFd, OwnedFd};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::Path;

use crate::backend::idmap::Range;
use crate::workspace::layer::shown;
use crate::workspace::open_directory;
use crate::workspace::tree::{Node, names, open_path, open_within};

/// How a directory of the user's own is named before its mode is looked at.
const OWN: libc::c_int = libc::O_DIRECTORY | libc::O_NOFOLLOW;

/// The bytes on disk of everything in `dirs`.
///
/// What cannot be opened, or is gone before it is, counts as nothing.
pub(crate) fn measure(dirs: &[&Path]) -> io::Result<u64> {
    let mut seen = HashSet::new();
    let mut bytes = 0;
    for dir in dirs {
        visit(dir, &mut |node| {
            let meta = &node.meta;
            if meta.nlink() < 2 || meta.is_dir() || seen.insert((meta.dev(), meta.ino())) {
                bytes += meta.blocks() * 512;
            }
            true
        })?;
    }
    Ok(bytes)
}

/// Whether something in `dirs` may belong to another user than this one, or
/// cannot be looked at.
pub(super) fn has_others(dirs: &[&Path]) -> bool {
    let own = unsafe { libc::geteuid() };
    let foreign =
        |meta: &fs::Metadata| meta.uid() != own || (meta.is_dir() && meta.mode() & 0o500 != 0o500);
    let mut found = false;
    for dir in dirs {
        found |= dir.symlink_metadata().is_ok_and(|meta| foreign(&meta));
        found |= visit(dir, &mut |node| {
            found |= foreign(&node.meta);
            true
        })
        .is_err();
    }
    found
}

/// The inodes of what in `dir` belongs to an id of `range`, `dir`
/// itself included. What is beneath such a directory, or one of `kept`, is left
/// out.
pub(super) fn foreign(dir: &Path, range: Range, kept: &BTreeSet<u64>) -> io::Result<BTreeSet<u64>> {
    let mut found = BTreeSet::new();
    let mut look = |node: &Node| {
        let is_kept = kept.contains(&node.meta.ino());
        let is_foreign = is_foreign(&node.meta, range) != (false, false);
        if is_foreign && !is_kept {
            found.insert(node.meta.ino());
        }
        !is_foreign && !is_kept
    };
    if look(&Node::of(open_path(dir, OWN)?)?) {
        visit(dir, &mut look)?;
    }
    Ok(found)
}

/// Whether the user and the group of a file are ids of `range`.
fn is_foreign(meta: &fs::Metadata, range: Range) -> (bool, bool) {
    (range.uids.has(meta.uid()), range.gids.has(meta.gid()))
}

/// Give the user what [`foreign`] finds in `dir`, with all beneath it. The
/// kernel takes the set-user-id bit off a file on the way.
pub(super) fn give_back(dir: &Path, range: Range, kept: &BTreeSet<u64>) -> io::Result<()> {
    let own = unsafe { (libc::geteuid(), libc::getegid()) };
    let mut failed = 0;
    let mut first = None;
    let mut give = |node: &Node| {
        if kept.contains(&node.meta.ino()) {
            return false;
        }
        let (user, group) = is_foreign(&node.meta, range);
        if !user && !group {
            return true;
        }
        let file = node.file.as_raw_fd();
        let uid = if user { own.0 } else { libc::uid_t::MAX };
        let gid = if group { own.1 } else { libc::gid_t::MAX };
        let given = unsafe { libc::fchownat(file, c"".as_ptr(), uid, gid, libc::AT_EMPTY_PATH) };
        if given != 0 {
            let error = io::Error::last_os_error();
            let path = fs::read_link(format!("/proc/self/fd/{file}"));
            failed += 1;
            first.get_or_insert((path.unwrap_or_default(), error));
        }
        true
    };
    if !give(&Node::of(open_path(dir, OWN)?)?) {
        return Ok(());
    }
    let unopened = visit(dir, &mut give)?;
    if let Some((path, error)) = first {
        let others = match failed - 1 {
            0 => String::new(),
            others => format!(" and {others} more"),
        };
        return Err(io::Error::other(format!(
            "{}{others}: {error}",
            shown(&path)
        )));
    }
    if unopened > 0 {
        return Err(io::Error::other(format!(
            "what is in {unopened} directories that could not be opened"
        )));
    }
    Ok(())
}

/// Delete `dir` and everything in it, whatever its directories allow, unless
/// something is mounted there. Nothing being there is what was asked for.
pub(crate) fn erase(dir: &Path) -> io::Result<()> {
    let root = match open_path(dir, OWN).and_then(|named| let_in(named, 0o700)) {
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(()),
        root => root?,
    };
    let listed = names(&root)?;
    let mut levels = vec![(OsString::new(), root, listed)];
    while let Some((_, within, left)) = levels.last_mut() {
        if let Some(name) = left.pop() {
            match unlink(within, &name, 0) {
                Err(error) if error.raw_os_error() == Some(libc::EISDIR) => {
                    let inner =
                        let_in(open_within(within, Path::new(&name), libc::O_PATH)?, 0o700)?;
                    let listed = names(&inner)?;
                    levels.push((name, inner, listed));
                }
                removed => removed?,
            }
        } else if let Some((name, ..)) = levels.pop()
            && let Some((_, parent, _)) = levels.last()
        {
            unlink(parent, &name, libc::AT_REMOVEDIR)?;
        }
    }
    fs::remove_dir(dir)
}

/// Remove `name` from `dir`. One that is gone already is no error.
fn unlink(dir: &File, name: &OsStr, flags: libc::c_int) -> io::Result<()> {
    let name = CString::new(name.as_bytes())?;
    if unsafe { libc::unlinkat(dir.as_raw_fd(), name.as_ptr(), flags) } == 0 {
        return Ok(());
    }
    match io::Error::last_os_error() {
        error if error.kind() == io::ErrorKind::NotFound => Ok(()),
        error => Err(error),
    }
}

/// Open the directory of the user's own at `dir`, letting them in first if its
/// mode keeps them out: an agent may change the modes of the project's root and
/// of its home.
pub(super) fn open_own(dir: &Path) -> io::Result<File> {
    let_in(open_path(dir, OWN)?, 0o500)
}

/// Open the directory that `named` names for reading. Its owner gets every
/// permission first if its mode lacks one of `needed`.
fn let_in(named: OwnedFd, needed: u32) -> io::Result<File> {
    let named = File::from(named);
    let mode = named.metadata()?.mode() & 0o7777;
    if mode & needed != needed {
        let path = format!("/proc/self/fd/{}", named.as_raw_fd());
        fs::set_permissions(path, fs::Permissions::from_mode(mode | 0o700))?;
    }
    open_within(&named, Path::new(""), libc::O_DIRECTORY).map(File::from)
}

/// Visit everything beneath `dir` without following a symlink or crossing a
/// mount, in no more than one open directory for each level. What is in a
/// directory is visited if `seen` says so. Returns how many could not be opened,
/// without those that another user keeps closed.
fn visit(dir: &Path, seen: &mut dyn FnMut(&Node) -> bool) -> io::Result<usize> {
    let root = match open_directory(dir) {
        Err(error) if error.kind() == io::ErrorKind::PermissionDenied => return Ok(0),
        root => root?,
    };
    let listed = names(&root)?;
    let mut unopened = 0;
    let mut levels: Vec<(File, Vec<OsString>)> = vec![(root, listed)];
    while let Some((dir, left)) = levels.last_mut() {
        let Some(name) = left.pop() else {
            levels.pop();
            continue;
        };
        let found = open_within(dir, Path::new(&name), libc::O_PATH).and_then(Node::of);
        let inner = match found {
            Ok(node) if !seen(&node) || !node.is_dir() => continue,
            Ok(node) => node.directory(),
            Err(error) => Err(error),
        };
        match inner.and_then(|inner| Ok((names(&inner)?, inner))) {
            Ok((listed, inner)) => levels.push((inner, listed)),
            Err(error) => unopened += usize::from(!is_expected(&error)),
        }
    }
    Ok(unopened)
}

/// Whether `error` says that a name is gone, leads onto another mount, or is
/// closed to the caller.
fn is_expected(error: &io::Error) -> bool {
    matches!(
        error.raw_os_error(),
        Some(libc::ENOENT | libc::EXDEV | libc::EACCES)
    )
}

#[cfg(test)]
mod tests {
    use std::os::unix::fs::{PermissionsExt, symlink};

    use super::*;

    #[test]
    fn a_file_with_two_names_counts_once() {
        let dir = tempfile::tempdir().unwrap();
        fs::write(dir.path().join("one"), vec![1; 1 << 20]).unwrap();
        let before = measure(&[dir.path()]).unwrap();
        assert!(before >= 1 << 20, "{before}");
        fs::hard_link(dir.path().join("one"), dir.path().join("two")).unwrap();
        assert_eq!(measure(&[dir.path()]).unwrap(), before);
    }

    #[test]
    fn what_a_symlink_names_is_not_counted_or_deleted() {
        let outside = tempfile::tempdir().unwrap();
        fs::write(outside.path().join("big"), vec![1; 1 << 20]).unwrap();
        let dir = tempfile::tempdir().unwrap();
        let store = dir.path().join("store");
        fs::create_dir(&store).unwrap();
        symlink(outside.path(), store.join("link")).unwrap();
        assert!(measure(&[&store]).unwrap() < 1 << 20);
        erase(&store).unwrap();
        assert!(!store.exists());
        assert!(outside.path().join("big").exists());
    }

    #[test]
    fn a_directory_closed_to_its_owner_is_deleted() {
        let dir = tempfile::tempdir().unwrap();
        let store = dir.path().join("store");
        let closed = store.join("work/closed");
        fs::create_dir_all(&closed).unwrap();
        fs::write(closed.join("file"), "").unwrap();
        for mode in [0o500, 0] {
            fs::set_permissions(&closed, fs::Permissions::from_mode(mode)).unwrap();
        }
        erase(&store).unwrap();
        assert!(!store.exists());
    }
}
