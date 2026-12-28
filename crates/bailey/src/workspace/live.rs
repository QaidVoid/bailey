//! The layer of a run that is on the disk, from before the target starts.
//!
//! It is in the store of kept layers, under a name that is not listed, and a
//! lock says that something of the run is still there. One that nothing holds
//! belongs to a bailey that was killed, and becomes a kept layer.

use std::fs::{self, File};
use std::io;
use std::os::fd::{AsFd, AsRawFd, RawFd};
use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use super::layer::ChangeSet;
use super::store::{self, Record, State};
use super::{Baseline, RawPath, open_project, read_layer};
use crate::backend::isolation;
use crate::environment::usage;
use crate::registry::names_inode;

/// What the name of a run's layer starts with.
const LIVE: &str = ".live-";

/// The layer of a run that is going on.
#[derive(Debug)]
pub(super) struct Live {
    pub id: String,
    dir: PathBuf,
    lock: File,
}

/// What settling the layer needs to know once the run's bailey is gone.
#[derive(Serialize, Deserialize)]
struct Begun {
    baseline: Baseline,
    target: RawPath,
    cap: u64,
    denied: Vec<RawPath>,
}

impl Live {
    /// Make an empty layer for a run of `target` over the project of
    /// `baseline`.
    pub(super) fn begin(
        baseline: &Baseline,
        target: &Path,
        cap: u64,
        denied: &[PathBuf],
    ) -> io::Result<Self> {
        let root = store::prepare()?;
        store::sweep(&root);
        adopt(&root);
        let id = store::new_id(&baseline.project);
        let incoming = store::incoming(&root, &id);
        let make = |dir: &Path| fs::DirBuilder::new().mode(0o700).create(dir);
        make(&incoming)?;
        let filled = (|| {
            let dir = File::open(&incoming)?;
            isolation::keeps_user_attributes(dir.as_fd()).map_err(|error| {
                io::Error::other(format!(
                    "the filesystem of `{}` does not keep user extended attributes, which a \
                     layer needs: {error}",
                    root.display()
                ))
            })?;
            let begun = Begun {
                baseline: baseline.clone(),
                target: RawPath(target.to_path_buf()),
                cap,
                denied: denied.iter().cloned().map(RawPath).collect(),
            };
            fs::write(incoming.join("run.json"), serde_json::to_vec(&begun)?)?;
            for dir in ["upper", "work"] {
                make(&incoming.join(dir))?;
            }
            let mode = fs::Permissions::from_mode(baseline.mode);
            fs::set_permissions(incoming.join("upper"), mode)?;
            let lock = File::options()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .open(incoming.join("lock"))?;
            if !take(&lock)? {
                return Err(io::ErrorKind::WouldBlock.into());
            }
            let dir = root.join(format!("{LIVE}{id}"));
            fs::rename(&incoming, &dir)?;
            Ok((dir, lock))
        })();
        match filled {
            Ok((dir, lock)) => Ok(Self { id, dir, lock }),
            Err(error) => {
                let _ = usage::erase(&incoming);
                Err(error)
            }
        }
    }

    /// The descriptor that is to stay open for as long as anything can write to
    /// the layer.
    pub(super) fn lock(&self) -> RawFd {
        self.lock.as_raw_fd()
    }

    pub(super) fn dir(&self) -> &Path {
        &self.dir
    }

    /// Where the changes are.
    pub(super) fn upper(&self) -> PathBuf {
        self.dir.join("upper")
    }

    /// How to mount the project over it.
    pub(super) fn mount(&self) -> isolation::Layer {
        isolation::Layer::Disk {
            upper: self.upper(),
            work: self.dir.join("work"),
        }
    }

    /// The bytes it takes on the disk.
    pub(super) fn used(&self) -> io::Result<u64> {
        usage::measure(&[&self.upper()])
    }

    /// Have it be a kept layer, as `record` says.
    pub(super) fn keep(&self, record: &Record) -> io::Result<()> {
        store::turn_into(&self.dir, &self.id, &self.upper(), record)?;
        let kept = self.dir.with_file_name(&self.id);
        for left in ["run.json", "lock"] {
            let _ = fs::remove_file(kept.join(left));
        }
        let _ = usage::erase(&kept.join("work"));
        Ok(())
    }

    /// Delete what is left of it.
    pub(super) fn remove(&self) -> io::Result<()> {
        store::drop_whole(&self.dir, &self.id)
    }
}

/// Take `lock` for this process, or return whether another holds it.
fn take(lock: &File) -> io::Result<bool> {
    if unsafe { libc::flock(lock.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } == 0 {
        return Ok(true);
    }
    match io::Error::last_os_error() {
        error if error.kind() == io::ErrorKind::WouldBlock => Ok(false),
        error => Err(error),
    }
}

/// Keep what runs whose bailey was killed left in the store at `root`.
pub(super) fn adopt(root: &Path) {
    for entry in fs::read_dir(root).into_iter().flatten().flatten() {
        let name = entry.file_name();
        let Some(id) = name.to_str().and_then(|name| name.strip_prefix(LIVE)) else {
            continue;
        };
        if let Err(error) = adopt_one(root, id, &entry.path()) {
            eprintln!("bailey: warning: the layer of the run `{id}`: {error}");
        }
    }
}

fn adopt_one(root: &Path, id: &str, dir: &Path) -> io::Result<()> {
    let path = dir.join("lock");
    let lock = match File::options().write(true).open(&path) {
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(()),
        lock => lock?,
    };
    if !take(&lock)? || !names_inode(&path, &lock).unwrap_or(false) {
        return Ok(());
    }
    let live = Live {
        id: id.to_owned(),
        dir: dir.to_path_buf(),
        lock,
    };
    if store::complete(dir, id)? {
        return Ok(());
    }
    if live.upper().symlink_metadata().is_ok() {
        match store::find_only(root, id) {
            Ok(layer) if layer.files().is_none() => layer.move_files(&live.upper())?,
            Ok(_) => {}
            Err(error) if error.kind() == io::ErrorKind::NotFound => keep(&live)?,
            Err(error) => return Err(error),
        }
    }
    live.remove()
}

/// Put the layer of an interrupted run into the store, if it changes anything.
fn keep(live: &Live) -> io::Result<()> {
    let begun = fs::read(live.dir.join("run.json"))
        .and_then(|text| Ok(serde_json::from_slice::<Begun>(&text)?))
        .map_err(|error| {
            io::Error::new(
                error.kind(),
                format!(
                    "what the run began with cannot be read: {error}. Its changes are in `{}`, \
                     which stays until you delete it",
                    live.dir.display()
                ),
            )
        })?;
    let denied: Vec<PathBuf> = begun.denied.into_iter().map(|path| path.0).collect();
    let (upper, mut changes): (File, ChangeSet) = read_layer(&File::open(&live.dir)?, &denied)?;
    let project = open_project(&begun.baseline).ok();
    changes.compare(project.as_ref(), &upper, &begun.baseline)?;
    if changes.differing().next().is_none() {
        return Ok(());
    }
    let ended = upper.metadata()?.ctime().unsigned_abs();
    let size = (live.used()?, begun.cap);
    let mut record = Record::new(&begun.baseline, &begun.target.0, size, changes);
    record.kept = std::time::Duration::from_secs(ended);
    record.state = State::Kept;
    record.interrupted = true;
    live.keep(&record)
}
