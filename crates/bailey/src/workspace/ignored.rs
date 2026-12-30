//! What the ignore files of a project keep out of it.

use std::collections::{HashMap, HashSet};
use std::fs::File;
use std::io::{self, Read};
use std::path::{Path, PathBuf};

use ignore::Match;
use ignore::gitignore::{Gitignore, GitignoreBuilder};

use super::Baseline;
use super::layer::{ChangeSet, Difference, Kind, shown};
use super::part::{Parts, is_whole};
use super::tree::{Node, open_within};

/// How large an ignore file may be before it is taken to say nothing.
const LONGEST: u64 = 256 * 1024;

/// How many ignored paths are named before the rest are counted.
const NAMED: usize = 5;

/// The directories of a version control system. No rule is about them, though
/// jj keeps a file in its own that ignores all of it.
const HISTORY: &[&str] = &[".git", ".jj"];

/// What the rules keep out of the project.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct Ignored {
    /// The paths that are ignored, without those beneath another one.
    pub paths: HashSet<PathBuf>,
    /// The directories that differ from the project's only because they lead to
    /// one of these, or because the project's changed.
    pub leading: HashSet<PathBuf>,
}

impl Ignored {
    /// What `changes` holds of it.
    ///
    /// The rules are those a session sees: what the layer in `upper` has, and
    /// what `project` has where that shows through. Where a directory was
    /// replaced, what the project has in it goes away with it, so nothing that
    /// takes the place of that is ignored.
    pub(crate) fn find(
        project: Option<&File>,
        baseline: &Baseline,
        upper: &File,
        changes: &ChangeSet,
    ) -> Self {
        let hiding = changes.entries.iter().filter(|entry| entry.removes());
        let mut rules = Rules {
            project,
            upper,
            hiding: hiding.map(|entry| entry.path.as_path()).collect(),
            read: HashMap::new(),
        };
        let paths = rules.matching(changes);
        let mut found = Self {
            paths,
            leading: HashSet::new(),
        };
        let (mut kept, mut left): (Option<&Path>, Option<&Path>) = (None, None);
        for entry in changes.entries.iter().rev() {
            let path = entry.path.as_path();
            let leads_to = |to: Option<&Path>| to.is_some_and(|to| to.starts_with(path));
            if found.paths.contains(path) {
                left = Some(path);
            }
            if entry.difference.is_none() || found.covers(path) {
                continue;
            }
            let is_changed = || match entry.difference {
                Some(Difference::Added) => false,
                _ => !rules
                    .real(path)
                    .is_some_and(|real| real.changed_since(entry.since(baseline))),
            };
            if leads_to(left) && !leads_to(kept) && !is_whole(entry) && !is_changed() {
                found.leading.insert(path.to_path_buf());
            } else {
                kept = Some(path);
            }
        }
        found
    }

    /// Whether `path` is ignored or beneath a path that is.
    pub(super) fn covers(&self, path: &Path) -> bool {
        !self.paths.is_empty() && path.ancestors().any(|above| self.paths.contains(above))
    }
}

/// How many of `changes` the rules keep out of `parts`, and where.
pub(crate) fn told(changes: &ChangeSet, parts: &Parts) -> Option<String> {
    let count = changes
        .differing()
        .filter(|entry| parts.leaves_out(&entry.path))
        .count();
    if count == 0 {
        return None;
    }
    let names: Vec<String> = changes
        .entries
        .iter()
        .filter(|entry| parts.ignored.paths.contains(&entry.path) && parts.leaves_out(&entry.path))
        .map(|entry| match entry.kind {
            Kind::Directory { .. } => format!("{}/", shown(&entry.path)),
            _ => shown(&entry.path),
        })
        .collect();
    let more = match names.len().saturating_sub(NAMED) {
        0 => String::new(),
        more => format!(" and {more} more"),
    };
    let names = names[..names.len().min(NAMED)].join(", ");
    let paths = if count == 1 { "path" } else { "paths" };
    Some(format!("{count} ignored {paths}, at {names}{more}"))
}

struct Rules<'a> {
    project: Option<&'a File>,
    upper: &'a File,
    /// The paths of the layer beneath which nothing of the project's shows.
    hiding: HashSet<&'a Path>,
    /// The rules of each ignore file that was looked for.
    read: HashMap<PathBuf, Option<Gitignore>>,
}

impl Rules<'_> {
    fn matching(&mut self, changes: &ChangeSet) -> HashSet<PathBuf> {
        let mut found = HashSet::new();
        let mut decided: Option<(&Path, bool)> = None;
        let mut whole: Option<&Path> = None;
        for entry in &changes.entries {
            let path = entry.path.as_path();
            let within = |above: Option<&Path>| above.is_some_and(|above| path.starts_with(above));
            if !within(decided.map(|(above, _)| above)) {
                let real = self.real(path);
                let is_dir = match entry.kind {
                    Kind::Directory { .. } => true,
                    Kind::Deletion => real.as_ref().is_some_and(Node::is_dir),
                    _ => false,
                };
                let stays = !(within(whole) && real.is_some());
                decided = self.ignore(path, is_dir).then_some((path, stays));
                if is_whole(entry) && !within(whole) {
                    whole = Some(path);
                }
            }
            if let Some((above, true)) = decided
                && entry.difference.is_some()
                && !found.contains(above)
            {
                found.insert(above.to_path_buf());
            }
        }
        found
    }

    /// Whether `path` is ignored where nothing above it is. The rules of the
    /// nearest directory that has one for it decide.
    fn ignore(&mut self, path: &Path, is_dir: bool) -> bool {
        let is_history = |name| HISTORY.iter().any(|history| name == *history);
        if path.as_os_str().is_empty() || path.iter().any(is_history) {
            return false;
        }
        let files = path
            .ancestors()
            .skip(1)
            .map(|dir| (dir, dir.join(".gitignore")))
            .chain([(Path::new(""), PathBuf::from(".git/info/exclude"))]);
        for (dir, file) in files {
            let Some(rules) = self.rules(file) else {
                continue;
            };
            let Ok(within) = path.strip_prefix(dir) else {
                continue;
            };
            match rules.matched(within, is_dir) {
                Match::Ignore(_) => return true,
                Match::Whitelist(_) => return false,
                Match::None => {}
            }
        }
        false
    }

    fn rules(&mut self, file: PathBuf) -> Option<&Gitignore> {
        if !self.read.contains_key(&file) {
            let rules = self.text(&file).and_then(|text| parse(&text));
            self.read.insert(file.clone(), rules);
        }
        self.read[&file].as_ref()
    }

    fn text(&self, file: &Path) -> Option<String> {
        match Node::find(self.upper, file) {
            Ok(Some(node)) if node.meta.is_file() => read(self.upper, file).ok()?,
            Ok(None) if !file.ancestors().any(|above| self.hiding.contains(above)) => {
                read(self.project?, file).ok()?
            }
            _ => None,
        }
    }

    fn real(&self, path: &Path) -> Option<Node> {
        Node::find(self.project?, path).ok()?
    }
}

/// What the regular file at `path` beneath `dir` says, unless it is too long.
fn read(dir: &File, path: &Path) -> io::Result<Option<String>> {
    let file = File::from(open_within(dir, path, libc::O_RDONLY)?);
    if !file.metadata()?.is_file() {
        return Ok(None);
    }
    let mut bytes = Vec::new();
    file.take(LONGEST + 1).read_to_end(&mut bytes)?;
    let fits = bytes.len() as u64 <= LONGEST;
    Ok(fits.then(|| String::from_utf8_lossy(&bytes).into_owned()))
}

/// `pattern` with the braces escaped that stand for themselves to git and for a
/// choice to the matcher.
fn with_plain_braces(pattern: &str) -> String {
    let mut plain = String::with_capacity(pattern.len());
    let mut is_escaped = false;
    let mut class = None;
    for letter in pattern.chars() {
        if class.is_none() && !is_escaped && matches!(letter, '{' | '}') {
            plain.push('\\');
        }
        plain.push(letter);
        class = match (class, letter) {
            _ if is_escaped => class.map(|_| Class::Within),
            (None, '[') => Some(Class::Begun),
            (Some(Class::Begun), '!' | '^') => Some(Class::Begun),
            (Some(Class::Within), ']') | (None, _) => None,
            _ => Some(Class::Within),
        };
        is_escaped = letter == '\\' && !is_escaped;
    }
    plain
}

/// Where in a set such as `[a-z]` a pattern is. One that begins with a `]` holds
/// that.
#[derive(Clone, Copy)]
enum Class {
    Begun,
    Within,
}

/// The rules in `text`, without the lines that are none.
fn parse(text: &str) -> Option<Gitignore> {
    let mut rules = GitignoreBuilder::new("");
    for line in text.trim_start_matches('\u{feff}').lines() {
        let _ = rules.add_line(None, &with_plain_braces(line));
    }
    rules.build().ok()
}
