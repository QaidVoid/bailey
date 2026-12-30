//! What an environment that works on the project itself leaves there.
//!
//! Its keeper settles this once it stopped: the files of containers go to the
//! user, and the files that run by themselves are compared with those at the
//! start. The user is told at the next occasion.

use std::collections::{BTreeMap, BTreeSet};
use std::fs::File;
use std::io;
use std::os::unix::fs::MetadataExt;
use std::path::Path;
use std::time::SystemTime;

use serde::{Deserialize, Serialize};

use super::store::{Environment, Lock, Record, Run, lock_giving};
use super::usage;
use crate::backend::idmap::{GIVER, lend};
use crate::workspace::automatic::Automatic;
use crate::workspace::layer::shown;
use crate::workspace::moment;
use crate::workspace::open_directory;

/// What the record of a live environment holds about its project.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub(super) struct Live {
    /// Whether it was started and not settled since.
    is_due: bool,
    /// The files that ran by themselves when it was started.
    files: Automatic,
    /// Those that changed since, which the user was not told yet.
    changed: BTreeSet<String>,
    /// The closed paths of the project, as they were when it was started.
    covered: BTreeMap<String, Identity>,
    /// Those that were replaced since, which the user was not told yet.
    replaced: BTreeSet<String>,
    /// The inodes of what belonged to ids of containers before it was started,
    /// which stays as it is with all beneath.
    foreign: BTreeSet<u64>,
    /// The inodes of what its own containers left and could not be given.
    left: BTreeSet<u64>,
    /// Why, and what that is.
    strays: Option<String>,
}

/// The inode of a file and when it was made, which tells a new file from the
/// one it replaced. The device may have another number after a reboot.
type Identity = (u64, Option<SystemTime>);

fn identity(path: &Path) -> io::Result<Identity> {
    let meta = path.symlink_metadata()?;
    Ok((meta.ino(), meta.created().ok()))
}

/// Note what is in the project of `record` before it is started, and that it is.
pub(super) fn begin(environment: &Environment, record: &mut Record) -> anyhow::Result<()> {
    record.run = Run::Starting;
    if !record.flags.live {
        return Ok(environment.write(record)?);
    }
    let _giving = lock_giving()?;
    moment()?;
    let files = Automatic::of(&project_of(record)?);
    let project = &record.baseline.project;
    let mut foreign = match record.range {
        Some(range) => usage::foreign(project, range, &BTreeSet::new())?,
        None => BTreeSet::new(),
    };
    foreign.retain(|inode| !record.live.left.contains(inode));
    let closed = record.denied().into_iter().filter_map(|path| {
        let path = project.join(path);
        let identity = identity(&path).ok()?;
        Some((path.into_os_string().into_string().ok()?, identity))
    });
    let covered = closed.collect();
    record.live = Live {
        is_due: true,
        files,
        covered,
        foreign,
        left: std::mem::take(&mut record.live.left),
        strays: record.live.strays.take(),
        ..Live::default()
    };
    Ok(environment.write(record)?)
}

/// The directory of the project, unless another one is at its path now.
fn project_of(record: &Record) -> io::Result<File> {
    check_project(record)?;
    open_directory(&record.baseline.project)
}

fn check_project(record: &Record) -> io::Result<()> {
    match record.baseline.project.symlink_metadata()?.ino() == record.baseline.inode {
        true => Ok(()),
        false => Err(io::Error::other(
            "another directory is at the path of the project now",
        )),
    }
}

/// Do what is due once the environment of `record` has stopped.
pub(super) fn settle(environment: &Environment, record: &mut Record) {
    let is_due = std::mem::take(&mut record.live.is_due);
    if is_due || record.live.strays.is_some() {
        let given = give_back(environment, record);
        record.live.left = match (&given, record.range) {
            (Err(_), Some(range)) => {
                let project = &record.baseline.project;
                usage::foreign(project, range, &record.live.foreign).unwrap_or_default()
            }
            _ => BTreeSet::new(),
        };
        record.live.strays = given.err().map(|error| format!("{error:#}"));
    }
    if is_due {
        let (changed, replaced) = (changed(record), replaced(record));
        record.live.changed.extend(changed);
        record.live.replaced.extend(replaced);
    }
}

/// Give the user what containers left in the project. While another
/// environment works on it as well, that may be in use there and is left.
fn give_back(environment: &Environment, record: &Record) -> anyhow::Result<()> {
    let Some(range) = record.range else {
        return Ok(());
    };
    check_project(record)?;
    let project = &record.baseline.project;
    let kept = &record.live.foreign;
    let _giving = lock_giving()?;
    if let Some(other) = other_user(environment, project)? {
        let name = &environment.name;
        anyhow::ensure!(
            usage::foreign(project, range, kept)?.is_empty(),
            "the environment `{other}` works there too, so they stay until it has stopped and \
             `bailey env stop {name}` is run or `{name}` is entered"
        );
        return Ok(());
    }
    lend(Some(range), &GIVER, || {
        usage::give_back(project, range, kept)?;
        Ok(0)
    })?;
    Ok(())
}

/// A live environment beside this one that has containers and runs on a
/// directory that holds `project` or is in it. The caller holds the lock that
/// each takes before it starts.
fn other_user(environment: &Environment, project: &Path) -> anyhow::Result<Option<String>> {
    for other in Environment::all()? {
        let Ok(theirs) = other.read() else {
            continue;
        };
        let dir = &theirs.baseline.project;
        let shares = theirs.flags.live
            && theirs.flags.containers
            && (dir.starts_with(project) || project.starts_with(dir));
        if other.name == environment.name || !shares {
            continue;
        }
        let runs = match &theirs.run {
            Run::Running(holder) => holder.open().is_some(),
            Run::Starting => other.try_take(Lock::Life)?.is_none(),
            Run::Stopped(_) => false,
        };
        if runs {
            return Ok(Some(other.name));
        }
    }
    Ok(None)
}

/// The files that run by themselves and changed since the start, each as it is
/// shown.
fn changed(record: &Record) -> Vec<String> {
    match project_of(record) {
        Ok(project) => Automatic::of(&project).changed_since(&record.live.files),
        Err(error) => vec![format!(
            "{}  [not searched: {error}]",
            shown(&record.baseline.project)
        )],
    }
}

/// The closed paths where another file is than at the start, or none.
fn replaced(record: &Record) -> Vec<String> {
    let covered = record.live.covered.iter();
    covered
        .filter(|(path, then)| identity(Path::new(path)).ok().as_ref() != Some(then))
        .map(|(path, _)| path.clone())
        .collect()
}

/// Tell the user what is left in the project of `environment`. What it did once
/// it stopped is told once, and as long as it runs, what it did so far.
pub(super) fn tell(environment: &Environment) -> anyhow::Result<()> {
    if let Some((_life, mut record)) = environment.hold_stopped()? {
        let before = record.live.clone();
        settle(environment, &mut record);
        tell_settled(&mut record);
        if record.live != before {
            environment.write(&record)?;
        }
        return Ok(());
    }
    let record = environment.read()?;
    if record.flags.live && matches!(&record.run, Run::Running(holder) if holder.open().is_some()) {
        tell_changed(changed(&record));
        tell_replaced(replaced(&record));
    }
    Ok(())
}

/// Tell what [`settle`] found, and forget what is to be told once.
pub(super) fn tell_settled(record: &mut Record) {
    tell_changed(std::mem::take(&mut record.live.changed));
    tell_replaced(std::mem::take(&mut record.live.replaced));
    if let Some(strays) = &record.live.strays {
        eprintln!("bailey: files that containers left in the project are not yours: {strays}");
    }
}

/// Tell which paths may have been open, since the kernel takes a cover away
/// with the file it is on.
fn tell_replaced(paths: impl IntoIterator<Item = String>) {
    for path in paths {
        eprintln!(
            "bailey: {} was replaced or removed since the environment started, so the policy no \
             longer closed it there; it does again from the next start",
            shown(Path::new(&path))
        );
    }
}

fn tell_changed(files: impl IntoIterator<Item = String>) {
    let mut files = files.into_iter().peekable();
    if files.peek().is_some() {
        eprintln!(
            "bailey: changed in the project since the environment started, and run on this \
             machine by themselves:"
        );
    }
    for file in files {
        eprintln!("  {file}");
    }
}

impl Live {
    /// What still belongs to ids of containers, and why.
    pub(super) fn strays(&self) -> Option<&str> {
        self.strays.as_deref()
    }
}
