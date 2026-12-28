//! Taking a part of what a layer changes, and since when each path is based on
//! the project.

use std::collections::{HashMap, HashSet};
use std::fs::File;
use std::io;
use std::path::{Component, Path, PathBuf};

use serde::{Deserialize, Serialize};

use super::RawPath;
use super::layer::{ChangeSet, Difference, Entry, Kind, shown};
use super::tree::{Found, walk};

/// The changes a command is about, by paths within the project.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct Parts {
    /// Only what is at or beneath these, or everything when there are none.
    pub only: Vec<PathBuf>,
    /// Nothing at or beneath these.
    pub except: Vec<PathBuf>,
    /// Where the layer's version is taken although the project changed too.
    pub theirs: Vec<PathBuf>,
}

impl Parts {
    /// Whether every change is meant.
    pub(crate) fn is_everything(&self) -> bool {
        self.only.is_empty() && self.except.is_empty()
    }

    /// Whether the layer's version of `path` was asked for.
    pub(super) fn takes(&self, path: &Path) -> bool {
        at_or_beneath(path, &self.theirs)
    }

    fn has(&self, path: &Path) -> bool {
        (self.only.is_empty() || at_or_beneath(path, &self.only))
            && !at_or_beneath(path, &self.except)
    }
}

fn at_or_beneath(path: &Path, dirs: &[PathBuf]) -> bool {
    dirs.iter().any(|dir| path.starts_with(dir))
}

/// The path within `project` that the user means by `path`, which is relative
/// to `here` when that is in the project, and to the project otherwise.
pub(crate) fn within_project(project: &Path, here: &Path, path: &Path) -> Result<PathBuf, String> {
    let base = if here.starts_with(project) {
        here
    } else {
        project
    };
    let mut full = PathBuf::new();
    for part in base.join(path).components() {
        match part {
            Component::ParentDir => {
                full.pop();
            }
            Component::CurDir => {}
            part => full.push(part),
        }
    }
    full.strip_prefix(project)
        .map(Path::to_path_buf)
        .map_err(|_| format!("`{}` is not in {}", shown(path), shown(project)))
}

/// Whether applying `entry` changes everything beneath it at once.
fn is_whole(entry: &Entry) -> bool {
    entry.removes()
        && matches!(entry.difference, Some(difference) if difference != Difference::Added)
}

impl ChangeSet {
    /// The changes of `parts`, with the directories above them. One of those
    /// that was not named is only applied where the project does not have it.
    pub(crate) fn select(&self, parts: &Parts) -> Result<Self, String> {
        self.check(parts)?;
        let mut next: Option<&Path> = None;
        let mut entries = Vec::new();
        for entry in self.entries.iter().rev() {
            let chosen = parts.has(&entry.path);
            if !chosen && !next.is_some_and(|next| next.starts_with(&entry.path)) {
                continue;
            }
            next = Some(&entry.path);
            let mut entry = entry.clone();
            if !chosen && entry.difference != Some(Difference::Added) {
                entry.difference = None;
            }
            entries.push(entry);
        }
        entries.reverse();
        Ok(Self {
            entries,
            written: self.written,
        })
    }

    fn check(&self, parts: &Parts) -> Result<(), String> {
        let differing = || self.differing();
        for path in parts.only.iter().chain(&parts.except) {
            if let Some(whole) = differing().find(|entry| {
                is_whole(entry) && entry.path != *path && path.starts_with(&entry.path)
            }) {
                return Err(format!(
                    "`{}` is not a change of its own, since all of `{}` was replaced or deleted; \
                     name that",
                    shown(path),
                    shown(&whole.path)
                ));
            }
            if !differing().any(|entry| entry.path.starts_with(path)) {
                return Err(format!("nothing at `{}` was changed", shown(path)));
            }
        }
        for path in &parts.theirs {
            if path.as_os_str().is_empty() {
                return Err(
                    "`--theirs` needs the path of a file or directory in the project".into(),
                );
            }
            if !differing().any(|entry| {
                parts.has(&entry.path)
                    && (entry.path.starts_with(path)
                        || is_whole(entry) && path.starts_with(&entry.path))
            }) {
                return Err(format!("nothing selected at `{}` was changed", shown(path)));
            }
        }
        if !differing().any(|entry| parts.has(&entry.path)) {
            return Err("nothing that was changed is selected".into());
        }
        Ok(())
    }

    /// The paths that a commit of this writes.
    pub(crate) fn written_paths(&self) -> HashSet<PathBuf> {
        self.applied()
            .filter(|(_, differs)| *differs)
            .map(|(entry, _)| entry.path.clone())
            .collect()
    }

    /// The paths of everything that dropping `parts` takes out. A new directory
    /// stays when something in it does.
    pub(crate) fn dropped_paths(&self, parts: &Parts) -> Result<HashSet<PathBuf>, String> {
        self.check(parts)?;
        let mut stays: Option<&Path> = None;
        let mut dropped = HashSet::new();
        for entry in self.entries.iter().rev() {
            let holds = stays.is_some_and(|stays| stays.starts_with(&entry.path));
            if parts.has(&entry.path) && !(holds && entry.difference == Some(Difference::Added)) {
                dropped.insert(entry.path.clone());
            } else {
                stays = Some(&entry.path);
            }
        }
        Ok(dropped)
    }

    /// What is left once `gone` is taken out. A directory that still holds
    /// something stays, as one that changes nothing itself.
    pub(crate) fn without(&self, gone: &HashSet<PathBuf>) -> Self {
        let mut next: Option<&Path> = None;
        let mut entries = Vec::new();
        for entry in self.entries.iter().rev() {
            let holds = next.is_some_and(|next| next.starts_with(&entry.path));
            let is_gone = gone.contains(&entry.path);
            if is_gone && !holds && !entry.path.as_os_str().is_empty() {
                continue;
            }
            next = Some(&entry.path);
            let mut entry = entry.clone();
            if is_gone {
                entry.kind = Kind::Directory { replaces: false };
                entry.copied = false;
                entry.difference = None;
                entry.replaces = false;
            }
            entries.push(entry);
        }
        entries.reverse();
        Self {
            entries,
            written: self.written,
        }
    }
}

/// Since when what a layer has at each path is based on the project's.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(transparent)]
pub(crate) struct Moments(Vec<Known>);

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct Known {
    path: RawPath,
    since: (i64, i64),
    /// Whether nothing was at the path then, whatever overlayfs recorded.
    new: bool,
}

impl Moments {
    /// Note `period` for every path in `upper` that is not known, and forget
    /// those that are not there any more.
    pub(crate) fn renew(&mut self, upper: &File, period: (i64, i64)) -> io::Result<()> {
        let mut known = self.by_path();
        let mut renewed = Vec::new();
        walk(upper, Path::new(""), &mut |place, found| {
            let listed = renewed
                .last()
                .is_some_and(|last: &Known| last.path.0 == place.path);
            if !matches!(found, Found::Finished) && !listed {
                let entry = known.remove(place.path);
                renewed.push(entry.unwrap_or_else(|| Known {
                    path: RawPath(place.path.to_path_buf()),
                    since: period,
                    new: false,
                }));
            }
            Ok(())
        })?;
        self.0 = renewed;
        Ok(())
    }

    /// Tell the entries of `changes`, where those that are not known appeared
    /// in `period`.
    pub(super) fn tell(&self, changes: &mut ChangeSet, period: (i64, i64)) {
        let mut known = self.by_path();
        for entry in &mut changes.entries {
            if entry.path.as_os_str().is_empty() {
                continue;
            }
            let moment = known.remove(entry.path.as_path());
            entry.since = Some(moment.as_ref().map_or(period, |known| known.since));
            entry.copied &= !moment.is_some_and(|known| known.new);
        }
    }

    /// The moments of the entries of `changes`, after they were compared with
    /// the project.
    pub(crate) fn of(changes: &ChangeSet) -> Self {
        let known = changes.entries.iter().filter_map(|entry| {
            Some(Known {
                path: RawPath(entry.path.clone()),
                since: entry.since?,
                new: entry.difference == Some(Difference::Added) && !entry.copied,
            })
        });
        Self(known.collect())
    }

    fn by_path(&self) -> HashMap<PathBuf, Known> {
        let known = self.0.iter().cloned();
        known.map(|known| (known.path.0.clone(), known)).collect()
    }
}
