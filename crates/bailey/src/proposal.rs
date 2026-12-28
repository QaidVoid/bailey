//! What a policy would have to grant for the accesses it did not.

use std::collections::{BTreeMap, BTreeSet};
use std::net::IpAddr;
use std::path::{Path, PathBuf};

use crate::event::{AccessKind, Resource};
use crate::reconcile::{Finding, followed, is_system_path, never_generated_under_home};

/// How many entries a directory needs before a grant names it rather than them.
const COALESCE_AT: usize = 3;

/// What a proposal looks at outside the findings.
pub(crate) struct Host<'a> {
    pub home: Option<&'a Path>,
    pub exists: &'a dyn Fn(&Path) -> bool,
    /// Finds a secret in a directory.
    pub secret_in: &'a dyn Fn(&Path) -> Option<String>,
    /// The paths that are left for a person to judge, so that no grant of a
    /// directory may cover them.
    pub judged: BTreeSet<PathBuf>,
}

/// The grants that a set of findings asks for.
#[derive(Debug, Default)]
pub(crate) struct Proposal {
    pub read: Grants,
    pub write: Grants,
    pub execute: Grants,
    pub connects: BTreeSet<(Option<IpAddr>, u16)>,
    pub bind_ports: BTreeSet<u16>,
    /// The paths no grant is proposed for.
    pub withheld: Vec<(PathBuf, Withheld)>,
    /// Whether a terminal was used, which a run provides itself.
    pub uses_terminal: bool,
}

/// Why no grant is proposed for a path.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Withheld {
    /// It is the home, something above it, or a secret.
    Never,
    /// The path has to be created, in a directory that is not to be granted.
    CreatedIn(PathBuf, String),
}

impl std::fmt::Display for Withheld {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Never => f.write_str("a grant of it would cover your home or a secret"),
            Self::CreatedIn(dir, reason) => write!(
                f,
                "it has to be created in `{}`, which {reason}",
                dir.display()
            ),
        }
    }
}

/// Paths to grant for one kind of access.
#[derive(Debug, Default)]
pub(crate) struct Grants {
    /// Each path to grant, with the accesses it stands for.
    pub paths: BTreeMap<PathBuf, BTreeSet<PathBuf>>,
    /// Whether a directory stands for several paths in it.
    pub is_merged: bool,
}

impl Proposal {
    /// What to grant for `findings`. Those that are denied or unresolved are
    /// left out, since no grant helps them.
    pub(crate) fn of(findings: &[Finding], host: &Host) -> Self {
        let mut proposal = Self::default();
        let paths = |finding: &Finding| match &finding.resource {
            Resource::Path(path) => Some(path.clone()),
            Resource::Net { .. } => None,
        };
        let open = || findings.iter().filter(|it| !it.unresolved && !it.denied);
        let created: BTreeSet<PathBuf> = open()
            .filter(|finding| finding.kind == AccessKind::Write)
            .filter_map(paths)
            .filter(|path| !(host.exists)(path))
            .collect();
        for finding in open() {
            let path = match (&finding.kind, &finding.resource) {
                (_, Resource::Path(path)) => path,
                (AccessKind::Bind, Resource::Net { port, .. }) => {
                    proposal.bind_ports.insert(*port);
                    continue;
                }
                // DNS belongs to the resolver, and the config refuses an egress
                // rule for port 53.
                (_, Resource::Net { port: 53, .. }) => continue,
                // A mapped address leaves as an IPv4 packet, so the rule names
                // its IPv4 form.
                (_, Resource::Net { host, port }) => {
                    let host = host.as_deref().and_then(|host| host.parse::<IpAddr>().ok());
                    let host = host.map(|host| host.to_canonical());
                    proposal.connects.insert((host, *port));
                    continue;
                }
            };
            // A pseudo-terminal is named per session, so a policy naming one is
            // stale as soon as the terminal closes.
            if path.starts_with("/dev/pts") {
                proposal.uses_terminal = true;
                continue;
            }
            let grants = match finding.kind {
                AccessKind::Read => &mut proposal.read,
                AccessKind::Write => &mut proposal.write,
                _ => &mut proposal.execute,
            };
            let made_in = match &finding.made_in {
                None if created.contains(path) => host.above(path),
                made_in => made_in.as_deref(),
            };
            match host.place(path, made_in) {
                Ok(place) => {
                    let observed = grants.paths.entry(place).or_default();
                    observed.insert(path.clone());
                }
                Err(reason) => {
                    let withheld = (path.clone(), reason);
                    if !proposal.withheld.contains(&withheld) {
                        proposal.withheld.push(withheld);
                    }
                }
            }
        }
        for grants in [
            &mut proposal.read,
            &mut proposal.write,
            &mut proposal.execute,
        ] {
            grants.merge(host);
        }
        proposal
    }
}

impl Host<'_> {
    /// The nearest directory above `path` that exists.
    fn above<'a>(&self, path: &'a Path) -> Option<&'a Path> {
        let mut above = path.ancestors().skip(1);
        above.find(|dir| (self.exists)(dir))
    }

    /// The path to grant for `path`, which is `made_in` where it has to be
    /// created there.
    fn place(&self, path: &Path, made_in: Option<&Path>) -> Result<PathBuf, Withheld> {
        let is_never = |path: &Path| never_generated_under_home(path, self.home);
        if is_never(path) || is_never(&followed(path)) {
            return Err(Withheld::Never);
        }
        let Some(dir) = made_in else {
            return Ok(path.to_path_buf());
        };
        let refused = if !self.may_name(dir) || is_system_path(dir) {
            "is too wide to grant".to_owned()
        } else if let Some(reason) = self.held_back_in(dir) {
            reason
        } else {
            return Ok(dir.to_path_buf());
        };
        Err(Withheld::CreatedIn(dir.to_path_buf(), refused))
    }

    /// Why a grant of `dir` must not stand for what lies in it.
    fn held_back_in(&self, dir: &Path) -> Option<String> {
        let judged = self.judged.iter();
        let beneath = judged.filter_map(|path| path.strip_prefix(dir).ok());
        let named = beneath.map(|rest| rest.display().to_string());
        let secret = named
            .filter(|rest| !rest.is_empty())
            .chain((self.secret_in)(dir))
            .next();
        let is_judged = || self.judged.contains(dir);
        secret
            .map(|secret| format!("holds `{secret}`"))
            .or_else(|| is_judged().then(|| "is left for you to judge".to_owned()))
    }

    /// Whether a directory is specific enough to name in a grant.
    ///
    /// The home directory and anything above it are never the answer: a grant
    /// on the home is the thing this tool exists to avoid, and arriving at one
    /// by accumulation would be the worst way to get there.
    fn may_name(&self, dir: &Path) -> bool {
        dir.components().count() >= 3 && !never_generated_under_home(dir, self.home)
    }
}

impl Grants {
    /// The accessed paths that do not exist.
    pub(crate) fn created(&self, exists: &dyn Fn(&Path) -> bool) -> Vec<&PathBuf> {
        let observed = self.paths.values().flatten();
        observed.filter(|path| !exists(path)).collect()
    }

    /// Replace many paths in one directory with the directory itself.
    ///
    /// A trace of a real program is thousands of files: one run of a coding
    /// agent read 1,760, of which 192 sat in a single directory of syntax
    /// definitions. A grant per file is unreadable, and a policy nobody reads
    /// gets replaced by something far wider. bailey's grants are hierarchies,
    /// so the useful answer is the directory.
    ///
    /// This grants more than was observed, which is the trade: wide enough to
    /// read, narrow enough to mean something. It stops where a directory has
    /// fewer than [`COALESCE_AT`] entries, which keeps it from walking up to
    /// the home, and at one that holds a secret or a path left to be judged.
    fn merge(&mut self, host: &Host) {
        loop {
            let mut by_parent: BTreeMap<PathBuf, Vec<PathBuf>> = BTreeMap::new();
            for path in self.paths.keys() {
                let parent = path.parent().unwrap_or(path);
                let children = by_parent.entry(parent.to_path_buf()).or_default();
                children.push(path.clone());
            }
            by_parent.retain(|parent, children| {
                children.len() >= COALESCE_AT
                    && host.may_name(parent)
                    && host.held_back_in(parent).is_none()
            });
            if by_parent.is_empty() {
                break;
            }
            self.is_merged = true;
            for (parent, children) in by_parent {
                self.replace(children, parent);
            }
        }
        let covered: Vec<(PathBuf, PathBuf)> = self
            .paths
            .keys()
            .filter_map(|path| {
                let above = path.ancestors().skip(1);
                let top = above.filter(|dir| self.paths.contains_key(*dir)).last();
                Some((path.clone(), top?.to_path_buf()))
            })
            .collect();
        for (path, dir) in covered {
            self.replace(vec![path], dir);
        }
    }

    fn replace(&mut self, paths: Vec<PathBuf>, dir: PathBuf) {
        let observed: BTreeSet<PathBuf> = paths
            .iter()
            .filter_map(|path| self.paths.remove(path))
            .flatten()
            .collect();
        self.paths.entry(dir).or_default().extend(observed);
    }
}
