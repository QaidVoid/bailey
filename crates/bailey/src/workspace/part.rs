//! Taking a part of what a layer changes, and since when each path is based on
//! the project.

use std::collections::{HashMap, HashSet};
use std::fs::File;
use std::io;
use std::os::unix::fs::MetadataExt;
use std::path::{Component, Path, PathBuf};

use serde::{Deserialize, Serialize};

use super::RawPath;
use super::commit::set_permissions;
use super::ignored::Ignored;
use super::layer::{
    ChangeSet, DIRECTORY_PERMISSIONS, Difference, Entry, Hidden, Kind, Refusal, entry, shown,
};
use super::tree::{Found, open_within, walk};

/// The changes a command is about, by paths within the project.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct Parts {
    /// Only what is at or beneath these, or everything when there are none.
    pub only: Vec<PathBuf>,
    /// Nothing at or beneath these.
    pub except: Vec<PathBuf>,
    /// Where the layer's version is taken although the project changed too.
    pub theirs: Vec<PathBuf>,
    /// Nothing of this either, unless `only` names it.
    pub ignored: Ignored,
}

impl Parts {
    /// Every change but the `ignored` ones.
    pub(crate) fn without(ignored: Ignored) -> Self {
        Self {
            ignored,
            ..Self::default()
        }
    }

    /// Whether every change is meant.
    pub(crate) fn is_everything(&self) -> bool {
        !self.names_some() && self.ignored.paths.is_empty()
    }

    /// Whether the user said which changes are meant.
    pub(crate) fn names_some(&self) -> bool {
        !self.only.is_empty() || !self.except.is_empty()
    }

    /// Whether the layer's version of `path` was asked for.
    pub(super) fn takes(&self, path: &Path) -> bool {
        at_or_beneath(path, &self.theirs)
    }

    /// Whether `path` is one of these.
    pub(crate) fn has(&self, path: &Path) -> bool {
        self.names(path) && !self.leaves_out(path) && !self.ignored.leading.contains(path)
    }

    /// Whether `path` would be one of these if it were not ignored.
    pub(crate) fn leaves_out(&self, path: &Path) -> bool {
        self.names(path) && self.ignored.covers(path) && !self.names_ignored(path)
    }

    fn names(&self, path: &Path) -> bool {
        (self.only.is_empty() || at_or_beneath(path, &self.only))
            && !at_or_beneath(path, &self.except)
    }

    /// Whether `only` names `path` or something above it that is ignored too.
    fn names_ignored(&self, path: &Path) -> bool {
        self.only
            .iter()
            .any(|named| path.starts_with(named) && self.ignored.covers(named))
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
pub(super) fn is_whole(entry: &Entry) -> bool {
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
            hidden: self.hidden.clone(),
        })
    }

    /// These without what is `ignored`.
    pub(crate) fn leaving_out(&self, ignored: &Ignored) -> Self {
        let is_left =
            |entry: &&Entry| ignored.covers(&entry.path) || ignored.leading.contains(&entry.path);
        let entries = self.entries.iter().filter(|entry| !is_left(entry));
        Self {
            entries: entries.cloned().collect(),
            written: self.written,
            hidden: self.hidden.clone(),
        }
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

    /// The paths that a commit of this settles: those it writes, and those of
    /// what no project can have, such as a socket.
    pub(crate) fn settled_paths(&self) -> HashSet<PathBuf> {
        let unsupported = self
            .refused()
            .filter(|entry| entry.refusal == Some(Refusal::Unsupported));
        let mut settled = self.written_paths();
        settled.extend(unsupported.map(|entry| entry.path.clone()));
        settled
    }

    /// The paths of `parts` that only hide what the project has: those that are
    /// the same there, and directories of the layer's own that stay for what is
    /// ignored in them.
    pub(crate) fn hiding_paths(&self, parts: &Parts) -> HashSet<PathBuf> {
        let hiding = self.entries.iter().filter(|entry| {
            let is_same = entry.difference.is_none() && parts.has(&entry.path);
            let is_leading =
                parts.names(&entry.path) && parts.ignored.leading.contains(&entry.path);
            entry.refusal.is_none() && entry.removes() && (is_same || is_leading)
        });
        hiding.map(|entry| entry.path.clone()).collect()
    }

    /// Note `moment` for the entries at `paths`.
    pub(crate) fn rebase(&mut self, paths: &HashSet<PathBuf>, moment: (i64, i64)) {
        for entry in &mut self.entries {
            if paths.contains(&entry.path) {
                entry.since = Some(moment);
            }
        }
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
            hidden: self.hidden.clone(),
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
    /// Whether it was a directory that shows what the project has in it.
    merged: bool,
}

impl Known {
    /// Since when what is at the path now is based on the project. A directory
    /// that stopped showing the project's in `period`, so that it is not
    /// `merged` now, hides what that had until then.
    fn since(&self, merged: bool, period: (i64, i64)) -> (i64, i64) {
        match self.merged && !merged {
            true => period,
            false => self.since,
        }
    }
}

/// Whether `entry` shows what the project has in it, when nothing above it hides
/// that.
fn is_merged(entry: &Entry) -> bool {
    entry.kind == Kind::Directory { replaces: false }
}

/// The directories of `changes` that show what the project has in them.
fn merged(changes: &ChangeSet) -> HashSet<PathBuf> {
    let mut hiding: Option<&Path> = None;
    let mut merged = HashSet::new();
    for entry in &changes.entries {
        if hiding.is_some_and(|hiding| entry.path.starts_with(hiding)) {
            continue;
        }
        if is_merged(entry) {
            merged.insert(entry.path.clone());
        } else {
            hiding = Some(&entry.path);
        }
    }
    merged
}

impl Moments {
    /// Note `period` for every path in `upper` that is not known, and forget
    /// those that are not there any more. One is still known where a directory
    /// above it was replaced or deleted since, or cannot be listed.
    pub(crate) fn renew(&mut self, upper: &File, period: (i64, i64)) -> io::Result<()> {
        let mut renewal = Renewal {
            period,
            known: self.by_path(),
            renewed: Vec::new(),
            hiding: HashSet::new(),
        };
        renewal.renewed.extend(renewal.known.remove(Path::new("")));
        renewal.note(upper, Path::new(""))?;
        let hiding = renewal.hiding;
        let hidden = renewal.known.into_values().filter(|known| {
            let mut above = known.path.0.ancestors().skip(1);
            above.any(|above| hiding.contains(above))
        });
        self.0 = renewal.renewed;
        self.0.extend(hidden);
        Ok(())
    }

    /// Tell the entries of `changes`, where those that are not known appeared
    /// in `period`.
    pub(super) fn tell(&self, changes: &mut ChangeSet, period: (i64, i64)) {
        let mut known = self.by_path();
        let merged = merged(changes);
        for entry in &mut changes.entries {
            let moment = known.remove(entry.path.as_path());
            if entry.path.as_os_str().is_empty() {
                entry.since = moment.map(|known| known.since);
                continue;
            }
            let is_merged = merged.contains(&entry.path);
            let since = moment.as_ref().map(|known| known.since(is_merged, period));
            entry.since = Some(since.unwrap_or(period));
            entry.copied &= !moment.is_some_and(|known| known.new);
        }
        let hidden = known
            .into_iter()
            .map(|(path, Known { since, merged, .. })| {
                let hidden = Hidden { since, merged };
                (path, hidden)
            });
        changes.hidden = hidden.collect();
    }

    /// The moments of the entries of `changes`, after they were compared with
    /// the project.
    pub(crate) fn of(changes: &ChangeSet) -> Self {
        let merged = merged(changes);
        let entries = changes.entries.iter().filter_map(|entry| {
            Some(Known {
                path: RawPath(entry.path.clone()),
                since: entry.since?,
                new: entry.difference == Some(Difference::Added) && !entry.copied,
                merged: merged.contains(&entry.path),
            })
        });
        let hidden = changes.hidden.iter().map(|(path, hidden)| Known {
            path: RawPath(path.clone()),
            since: hidden.since,
            new: false,
            merged: hidden.merged,
        });
        Self(entries.chain(hidden).collect())
    }

    /// Forget the paths that are `gone` from the layer. The directories in
    /// `left` that still hold something are the project's as of `moment`.
    pub(crate) fn settle(&mut self, gone: &HashSet<PathBuf>, left: &ChangeSet, moment: (i64, i64)) {
        let left: HashSet<&Path> = left.entries.iter().map(|e| e.path.as_path()).collect();
        let is_gone = |known: &Known| gone.contains(&known.path.0);
        self.0
            .retain(|known| !is_gone(known) || left.contains(known.path.0.as_path()));
        for known in self.0.iter_mut().filter(|known| is_gone(known)) {
            known.since = moment;
            known.new = false;
            known.merged = true;
        }
    }

    fn by_path(&self) -> HashMap<PathBuf, Known> {
        let known = self.0.iter().cloned();
        known.map(|known| (known.path.0.clone(), known)).collect()
    }
}

struct Renewal {
    period: (i64, i64),
    /// What was known, less what was found again.
    known: HashMap<PathBuf, Known>,
    renewed: Vec<Known>,
    /// The paths beneath which the layer does not show what is known.
    hiding: HashSet<PathBuf>,
}

impl Renewal {
    fn note(&mut self, dir: &File, at: &Path) -> io::Result<()> {
        walk(dir, at, &mut |place, found| {
            match found {
                Found::Entry(node) => {
                    let entry = entry(place.path.to_path_buf(), node);
                    let known = self.known.remove(place.path);
                    let mut above = place.path.ancestors().skip(1);
                    let merged = is_merged(&entry) && !above.any(|it| self.hiding.contains(it));
                    if !merged {
                        self.hiding.insert(entry.path.clone());
                    }
                    let since = known.as_ref().map(|known| known.since(merged, self.period));
                    self.renewed.push(Known {
                        since: since.unwrap_or(self.period),
                        new: known.is_some_and(|known| known.new),
                        merged,
                        path: RawPath(entry.path),
                    });
                }
                Found::Unreadable(_) if self.note_closed(place.parent, place.path).is_err() => {
                    self.hiding.insert(place.path.to_path_buf());
                }
                _ => {}
            }
            Ok(())
        })
    }

    /// Note what is in the directory at `path`, which its mode keeps even its
    /// owner from listing. It keeps that mode.
    fn note_closed(&mut self, parent: &File, path: &Path) -> io::Result<()> {
        let name = Path::new(path.file_name().unwrap_or_default());
        let named = open_within(parent, name, libc::O_PATH | libc::O_DIRECTORY)?.into();
        let mode = File::metadata(&named)?.mode() & DIRECTORY_PERMISSIONS;
        if mode & 0o500 == 0o500 {
            return Err(io::ErrorKind::PermissionDenied.into());
        }
        set_permissions(&named, mode | 0o700)?;
        let noted = open_within(&named, Path::new(""), libc::O_DIRECTORY)
            .and_then(|dir| self.note(&dir.into(), path));
        set_permissions(&named, mode)?;
        noted
    }
}
