//! Copy-on-write work on a project directory.
//!
//! A run whose policy names a workspace overlay sees the project as it is, and
//! writes into a layer kept apart from it. This module decides whether such a
//! run may start, reads the layer once every process of the run is gone, and
//! commits, drops or keeps what it holds.

use std::collections::HashSet;
use std::fs::File;
use std::io::{self, IsTerminal};
use std::os::fd::OwnedFd;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::backend::BackendError;
use crate::backend::enforce::{Exit, Summary, to_host_path};
use crate::backend::isolation;
use crate::backend::world::World;
use crate::policy::{Access, FsRule, OnExit, Policy};
pub(crate) use commit::DeferredSignals;
use commit::{Conflict, Stopped, apply, conflicts, open_project};
use layer::{ChangeSet, Difference, Entry, Kind, LISTED, shown, size};
use store::{Layer, Record, State};

mod commit;
pub(crate) mod layer;
pub(crate) mod review;
pub(crate) mod store;
pub(crate) mod tree;

/// The cap on a run's layer when the policy sets none, in bytes.
pub const DEFAULT_DISK_BYTES: u64 = 1 << 30;

/// The project directory as it was when the run started, which is what a
/// commit is checked against.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Baseline {
    /// The canonical path of the project.
    #[serde(with = "raw_path")]
    pub project: PathBuf,
    /// The device it was on.
    pub device: u64,
    /// Its inode.
    pub inode: u64,
    /// Its permissions and its sticky bit.
    pub mode: u32,
    /// When the run started, in seconds and nanoseconds since the Unix epoch.
    pub started: (i64, i64),
}

impl Baseline {
    /// Note what `project` is like now.
    pub(crate) fn of(project: &Path) -> io::Result<Self> {
        use nix::time::{ClockId, clock_gettime};

        let mut asked = clock_gettime(ClockId::CLOCK_REALTIME)?;
        let started = loop {
            let now = clock_gettime(ClockId::CLOCK_REALTIME_COARSE)?;
            if now > asked {
                break now;
            }
            std::thread::sleep(std::time::Duration::from_millis(1));
            asked = asked.min(clock_gettime(ClockId::CLOCK_REALTIME)?);
        };
        let meta = std::fs::symlink_metadata(project)?;
        if !meta.is_dir() {
            return Err(io::ErrorKind::NotADirectory.into());
        }
        Ok(Self {
            project: project.to_path_buf(),
            device: meta.dev(),
            inode: meta.ino(),
            mode: meta.mode() & 0o1777,
            started: (started.tv_sec(), started.tv_nsec()),
        })
    }
}

/// Where the target of a run sees each grant of `policy` that reaches a view
/// of the project at `path`, and the host path it comes from.
fn views<'a>(
    policy: &'a Policy,
    path: &'a Path,
) -> impl Iterator<Item = (&'a FsRule, PathBuf)> + 'a {
    policy.filesystem.iter().filter_map(move |rule| {
        let rest = path.strip_prefix(&rule.path).ok()?;
        Some((rule, rule.visible().join(rest)))
    })
}

/// The grant that would have kept the target from writing the project, when
/// one covers it and none lets it write.
pub fn overridden(policy: &Policy, project: &Path) -> Option<PathBuf> {
    let covering: Vec<&FsRule> = views(policy, project).map(|(rule, _)| rule).collect();
    if covering
        .iter()
        .any(|rule| rule.access.contains(Access::WRITE))
    {
        return None;
    }
    covering.last().map(|rule| rule.path.clone())
}

/// What the user is told when the overlay widens the grant on `granted`.
pub fn override_note(project: &Path, granted: &Path) -> String {
    format!(
        "the policy grants {} without write, and the workspace overlay makes {} \
         writable inside the sandbox; a commit will write it on the host",
        granted.display(),
        project.display()
    )
}

/// `policy` with its overlay readable and writable, at the place the project
/// is seen.
///
/// Execute is not implied: whether the project's files may run is a decision
/// of the policy's own.
pub(crate) fn with_implied_grant(policy: &Policy, project: &Path) -> Policy {
    let mut policy = policy.clone();
    let visible = views(&policy, project)
        .map(|(_, visible)| visible)
        .last()
        .filter(|visible| visible != project);
    match policy
        .filesystem
        .iter_mut()
        .find(|rule| rule.path == project)
    {
        Some(rule) => rule.access |= Access::READ | Access::WRITE,
        None => {
            policy.filesystem.push(FsRule {
                path: project.to_path_buf(),
                access: Access::READ | Access::WRITE,
                at: visible,
            });
            policy.filesystem.sort_by(|a, b| a.path.cmp(&b.path));
        }
    }
    policy
}

/// What the user is told when kept layers are within a target's reach.
///
/// An isolated run covers the store, and only a target that may mount can take
/// the cover down. Nothing covers it in a run without isolation.
pub(crate) fn exposure(policy: &Policy, isolated: bool, nested: bool) -> Option<String> {
    if nested || (isolated && !policy.self_fuse) {
        return None;
    }
    let root = resolved(&store::root()?);
    let reached = policy.filesystem.iter().any(|rule| {
        let granted = resolved(&rule.path);
        root.starts_with(&granted) || granted.starts_with(&root)
    });
    if !reached {
        return None;
    }
    if isolated {
        return Some(format!(
            "warning: the policy grants {}, where changes from earlier runs are kept, and a \
             target that may mount can uncover them",
            root.display()
        ));
    }
    store::list()
        .is_ok_and(|layers| !layers.is_empty())
        .then(|| {
            format!(
                "warning: the policy grants {}, where changes from earlier runs are kept, and \
                 without isolation the target can read and alter them",
                root.display()
            )
        })
}

/// What the user is told when `project` holds a group the sandbox has no number
/// for, which keeps the kernel from copying what has it.
pub(crate) fn group_note(project: &Path) -> Option<String> {
    let meta = std::fs::metadata(project).ok()?;
    (meta.gid() != unsafe { libc::getegid() }).then(|| {
        format!(
            "warning: {} belongs to a group that is not your own primary one, and the target \
             cannot change the files and directories in it that do",
            project.display()
        )
    })
}

/// What a run provides that decides whether an overlay can hold.
#[derive(Debug, Clone, Copy)]
pub(crate) struct Host {
    /// Whether the run asked for namespace isolation.
    pub isolate: bool,
    /// Whether this process is itself inside a bailey sandbox.
    pub nested: bool,
    /// Whether the host lets the caller create user namespaces.
    pub userns: bool,
}

/// Refuse an overlay that could not hold, naming the reason.
///
/// Everything here is decided before the run sets anything up. `policy` is the
/// one that already carries the implied grant.
pub(crate) fn check(
    policy: &Policy,
    project: &Path,
    world: &World,
    host: Host,
    store: Option<&Path>,
) -> Result<(), String> {
    let shown = project.display();
    let refuse = |reason: String| Err(format!("the workspace overlay on `{shown}` {reason}"));

    if host.nested {
        return refuse(
            "cannot be mounted from inside a bailey sandbox, where a run cannot build a mount \
             namespace of its own"
                .into(),
        );
    }
    if !host.isolate {
        return refuse(
            "needs namespace isolation, without which the target would write the real \
             directory; run without --no-isolate"
                .into(),
        );
    }
    if !host.userns {
        return refuse(
            "needs unprivileged user namespaces, which this host does not provide".into(),
        );
    }
    if policy.self_fuse {
        return refuse(
            "cannot be combined with `self_fuse`: a target that may mount could take the \
             overlay down and reach the directory beneath it"
                .into(),
        );
    }
    if !project.is_dir() {
        return refuse("needs a directory, and that is not one".into());
    }
    if project == Path::new("/") {
        return refuse("would cover the whole filesystem".into());
    }
    if let Some(home) = crate::backend::world::real_home()
        && resolved(&home).starts_with(project)
    {
        return refuse(format!("would cover your home, `{}`", home.display()));
    }
    let own = world
        .home_host
        .iter()
        .map(|home| (home.as_path(), "the private home of the run"));
    let store = store
        .into_iter()
        .map(|store| (store, "the store of kept layers"));
    for (path, what) in own.chain(store) {
        let path = resolved(path);
        if path.starts_with(project) || project.starts_with(&path) {
            return refuse(format!("overlaps {what}, `{}`", path.display()));
        }
    }

    let above = |paths: &[PathBuf]| {
        paths
            .iter()
            .find(|path| {
                let path = to_host_path(policy, path);
                project.starts_with(&path) || project.starts_with(resolved(&path))
            })
            .cloned()
    };
    if let Some(path) = above(&policy.denied) {
        return refuse(format!(
            "is within `{}`, which the policy denies",
            path.display()
        ));
    }
    if let Some(path) = above(&policy.read_only) {
        return refuse(format!(
            "is within `{}`, which the policy keeps read-only, so it could change nothing",
            path.display()
        ));
    }

    let visible = visible(policy, project);
    let scratch = policy
        .resources
        .tmp_dir
        .iter()
        .filter(|_| world.private_tmp)
        .map(|dir| (dir.clone(), PathBuf::from("/tmp")));
    let grants = policy
        .filesystem
        .iter()
        .map(|rule| (rule.path.clone(), rule.visible().clone()));
    for (path, at) in grants.chain(scratch) {
        let source = match path.strip_prefix(project) {
            Ok(_) => path.clone(),
            Err(_) => resolved(&path),
        };
        let recreated = path == at && path.is_symlink() && source.is_file();
        let second_view = if recreated {
            false
        } else if let Ok(rest) = source.strip_prefix(project) {
            at != visible.join(rest)
        } else if let Ok(rest) = project.strip_prefix(&source) {
            at.join(rest) != visible
        } else {
            at.starts_with(&visible)
        };
        if second_view {
            return refuse(format!(
                "would be bypassed or covered by the grant of `{}` at `{}`",
                path.display(),
                at.display()
            ));
        }
    }
    let placed = policy
        .fuse
        .iter()
        .map(|mount| (&mount.at, "FUSE mount"))
        .chain(
            policy
                .sockets
                .iter()
                .map(|socket| (&socket.at, "socket relay")),
        );
    for (at, what) in placed {
        if at.starts_with(&visible) {
            return refuse(format!(
                "would be covered by the {what} at `{}`",
                at.display()
            ));
        }
    }
    Ok(())
}

/// Where the target sees the project.
pub(crate) fn visible(policy: &Policy, project: &Path) -> PathBuf {
    policy
        .filesystem
        .iter()
        .find(|rule| rule.path == project)
        .map_or_else(|| project.to_path_buf(), |rule| rule.visible().clone())
}

/// `path` as the kernel resolves it, up to the first part that does not exist.
pub(crate) fn resolved(path: &Path) -> PathBuf {
    path.ancestors()
        .find_map(|above| {
            let rest = path.strip_prefix(above).ok()?;
            let real = above.canonicalize().ok()?;
            Some(real.components().chain(rest.components()).collect())
        })
        .unwrap_or_else(|| path.to_path_buf())
}

/// The paths among `paths` that are in `project`, as seen from there.
pub(crate) fn within<'a>(
    project: &Path,
    paths: impl IntoIterator<Item = &'a PathBuf>,
) -> Vec<PathBuf> {
    paths
        .into_iter()
        .flat_map(|path| [path.clone(), resolved(path)])
        .filter_map(|path| path.strip_prefix(project).map(Path::to_path_buf).ok())
        .collect()
}

/// A run's hold on its workspace, from before the target starts until its
/// changes are settled.
#[derive(Debug)]
pub(crate) struct Session {
    pub baseline: Baseline,
    pub cap: u64,
    on_exit: OnExit,
    target: PathBuf,
    /// The paths within the project that the policy denies or keeps read-only.
    denied: Vec<PathBuf>,
    /// The modes of the terminal that is asked at the end.
    terminal: Option<libc::termios>,
}

impl Session {
    /// Check that the run can keep `project` apart, and note what it is like
    /// now.
    pub(crate) fn begin(
        policy: &Policy,
        project: &Path,
        target: &Path,
        denied: &[PathBuf],
        world: &World,
        host: Host,
    ) -> Result<Self, BackendError> {
        check(policy, project, world, host, store::root().as_deref())
            .map_err(BackendError::Command)?;
        let on_exit = policy.workspace.on_exit;
        if on_exit != OnExit::Discard {
            store::prepare().map_err(|error| {
                BackendError::Command(format!(
                    "the workspace overlay on `{}` has nowhere to keep its changes: {error}",
                    project.display()
                ))
            })?;
        }
        Ok(Self {
            baseline: Baseline::of(project)?,
            cap: policy.resources.disk_bytes.unwrap_or(DEFAULT_DISK_BYTES),
            on_exit,
            target: target.to_path_buf(),
            terminal: terminal_modes().filter(|_| on_exit == OnExit::Ask),
            denied: within(project, denied),
        })
    }

    /// How to mount the project over a layer in memory.
    pub(crate) fn mount(&self, policy: &Policy) -> isolation::Overlay {
        isolation::Overlay {
            project: self.baseline.project.clone(),
            visible: visible(policy, &self.baseline.project),
            identity: (self.baseline.device, self.baseline.inode),
            layer: isolation::Layer::Memory(self.cap),
        }
    }

    /// Say what the run changed, and commit, drop or keep it.
    ///
    /// `layer` is the root of the filesystem the changes are in. It is called
    /// once no process of the run is left that could still write there.
    pub(crate) fn settle(self, layer: OwnedFd, exit: &Exit, mode: Summary) -> Outcome {
        let mut outcome = Outcome {
            project: RawPath(self.baseline.project.clone()),
            size: 0,
            cap: self.cap,
            settled: Settled::Lost,
            changes: Vec::new(),
            kept: None,
            fulfilled: self.on_exit == OnExit::Discard,
        };
        if let Err(error) = self.settle_into(layer, exit, mode, &mut outcome) {
            tell!(
                "bailey: the changes to {} are lost: {error}",
                shown(&self.baseline.project)
            );
        }
        outcome
    }

    fn settle_into(
        &self,
        layer: OwnedFd,
        exit: &Exit,
        mode: Summary,
        outcome: &mut Outcome,
    ) -> io::Result<()> {
        let root = File::from(layer);
        let used = nix::sys::statvfs::fstatvfs(&root)?;
        outcome.size = (used.blocks() - used.blocks_free()) * used.fragment_size();
        let named = File::from(tree::open_within(
            &root,
            Path::new("upper"),
            libc::O_PATH | libc::O_DIRECTORY,
        )?);
        let closed = named.metadata()?.mode();
        if closed & 0o700 != 0o700 {
            commit::set_permissions(&named, closed & 0o1777 | 0o700)?;
        }
        let upper = File::from(tree::open_within(&named, Path::new(""), libc::O_DIRECTORY)?);
        let mut changes = ChangeSet::read(&upper, &self.denied)?;
        changes.entries[0].mode = closed & 0o7777;
        let project = open_project(&self.baseline);
        if project.is_err() {
            tell!(
                "bailey: warning: {} is not the directory it was when the run started, so what \
                 the target wrote there since may not be in its layer",
                shown(&self.baseline.project)
            );
        }
        changes.compare(project.ok().as_ref(), &upper, &self.baseline)?;
        outcome.changes = changes.differing().map(Listed::from).collect();
        let speaks = matches!(mode, Summary::Text | Summary::Established);
        if speaks {
            tell!(
                "bailey: workspace {}: {}, {} of {} used\n{}",
                shown(&self.baseline.project),
                changes.counts(),
                size(outcome.size),
                size(self.cap),
                changes.listing(LISTED).trim_end_matches('\n')
            );
        }
        if outcome.changes.is_empty() {
            outcome.settled = Settled::Unchanged;
            outcome.fulfilled = true;
            return Ok(());
        }

        let mut over = false;
        let action = match self.on_exit {
            OnExit::Ask if speaks && io::stdin().is_terminal() && io::stderr().is_terminal() => {
                ask(&self.baseline.project, self.terminal.as_ref())
            }
            OnExit::Ask => OnExit::Keep,
            OnExit::Commit if !exit.is_success() => OnExit::Keep,
            OnExit::Commit if changes.written > self.cap => {
                tell!(
                    "bailey: the changes were not committed: their files take {} once they are \
                     written out, which is more than the {} the layer may hold",
                    size(changes.written),
                    size(self.cap)
                );
                over = true;
                OnExit::Keep
            }
            action => action,
        };
        if action == OnExit::Discard {
            if speaks {
                tell!(
                    "bailey: dropped the changes to {}",
                    shown(&self.baseline.project)
                );
            }
            outcome.settled = Settled::Discarded;
            outcome.fulfilled = true;
            return Ok(());
        }
        let size = (outcome.size, self.cap);
        let record = Record::new(&self.baseline, &self.target, size, changes);
        let id = store::new_id(&self.baseline.project);
        if action == OnExit::Commit {
            match commit_live(&id, &record, &upper) {
                Ok(()) => {
                    outcome.settled = Settled::Committed;
                    outcome.fulfilled = true;
                    if speaks {
                        tell!(
                            "bailey: committed the changes to {}",
                            shown(&self.baseline.project)
                        );
                    } else if mode == Summary::Quiet {
                        for entry in record.changes.refused() {
                            tell!("bailey: left out: {entry}");
                        }
                    }
                    return Ok(());
                }
                Err(refused) => {
                    tell!("bailey: {refused}");
                    if let Refused::Stopped { .. } = refused {
                        outcome.settled = Settled::Partial;
                        outcome.kept = Some(id);
                        return Ok(());
                    }
                }
            }
        }
        store::add(&id, record, Some(&upper))?;
        outcome.settled = Settled::Kept;
        outcome.fulfilled = action == OnExit::Keep && !over;
        if mode != Summary::Json {
            tell!(
                "bailey: kept the changes to {} as `{id}`; review them with `bailey changes show \
                 {id}`",
                shown(&self.baseline.project)
            );
        }
        outcome.kept = Some(id);
        Ok(())
    }
}

/// The modes of the terminal on standard input, if there is one.
fn terminal_modes() -> Option<libc::termios> {
    let mut modes = unsafe { std::mem::zeroed() };
    (unsafe { libc::tcgetattr(0, &mut modes) } == 0).then_some(modes)
}

/// Ask what becomes of the changes. Anything but a clear answer keeps them.
///
/// The terminal gets the modes it had before the run, and what was typed for
/// the target is not taken for an answer.
fn ask(project: &Path, modes: Option<&libc::termios>) -> OnExit {
    use std::io::Write as _;

    reclaim_terminal();
    unsafe {
        if let Some(modes) = modes {
            libc::tcsetattr(0, libc::TCSANOW, modes);
        }
        libc::tcflush(0, libc::TCIFLUSH);
    }
    let _ = write!(
        io::stderr(),
        "bailey: commit these changes to {}? [c]ommit, [d]iscard, or keep them for later: ",
        shown(project)
    );
    let mut answer = String::new();
    if io::stdin().read_line(&mut answer).is_err() {
        return OnExit::Keep;
    }
    match answer.trim().to_ascii_lowercase().as_str() {
        "c" | "commit" => OnExit::Commit,
        "d" | "discard" => OnExit::Discard,
        _ => OnExit::Keep,
    }
}

/// Put bailey in the foreground of its terminal, if the group that was there is
/// gone. An interactive shell leaves its own there when it exits.
fn reclaim_terminal() {
    use nix::sys::signal::{SigSet, Signal};

    let front = unsafe { libc::tcgetpgrp(0) };
    let gone = || {
        let answered = unsafe { libc::kill(-front, 0) } == 0;
        !answered && io::Error::last_os_error().raw_os_error() == Some(libc::ESRCH)
    };
    if front < 0 || front > 0 && !gone() {
        return;
    }
    let mut stops = SigSet::empty();
    stops.add(Signal::SIGTTOU);
    if let Ok(before) = stops.thread_swap_mask(nix::sys::signal::SigmaskHow::SIG_BLOCK) {
        unsafe { libc::tcsetpgrp(0, libc::getpgrp()) };
        let _ = before.thread_set_mask();
    }
}

/// What became of a run's changes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub(crate) enum Settled {
    /// There were none.
    Unchanged,
    Committed,
    Discarded,
    Kept,
    /// The commit stopped part way.
    Partial,
    /// They could be neither read nor kept.
    Lost,
}

/// A change, as the JSON summary lists it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub(crate) struct Listed {
    path: RawPath,
    change: Option<Difference>,
    /// Whether what the real directory holds goes away.
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    replaced: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    to: Option<RawPath>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    marks: Vec<String>,
}

impl From<&Entry> for Listed {
    fn from(entry: &Entry) -> Self {
        let path = match entry.path.as_os_str().is_empty() {
            true => Path::new("."),
            false => &entry.path,
        };
        Self {
            path: RawPath(path.to_path_buf()),
            change: entry.difference,
            replaced: entry.replaces,
            to: match &entry.kind {
                Kind::Symlink(to) => Some(RawPath(to.clone())),
                _ => None,
            },
            marks: entry.marks(),
        }
    }
}

/// How a run's workspace was settled.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub(crate) struct Outcome {
    pub project: RawPath,
    pub size: u64,
    pub cap: u64,
    pub settled: Settled,
    pub changes: Vec<Listed>,
    /// The layer in the store, when there is one.
    #[serde(skip)]
    pub kept: Option<String>,
    /// Whether what the policy or the user asked for was done.
    #[serde(skip)]
    pub fulfilled: bool,
}

/// Why a commit was not completed.
#[derive(Debug)]
pub(crate) enum Refused {
    /// Paths of the project stand in its way. Nothing was written.
    Conflicts(PathBuf, Vec<Conflict>),
    /// It could not begin. Nothing was written.
    Failed(PathBuf, io::Error),
    /// It stopped part way, and is recorded under this name.
    Stopped {
        id: String,
        path: PathBuf,
        error: io::Error,
        applied: Vec<PathBuf>,
        left: Vec<PathBuf>,
    },
}

impl Refused {
    /// What is to be recorded of the layer.
    pub(crate) fn state(&self) -> State {
        match self {
            Self::Stopped {
                path,
                error,
                applied,
                ..
            } => State::Partial {
                applied: applied.iter().cloned().map(RawPath).collect(),
                failure: Some(format!("{}: {error}", shown(path))),
            },
            Self::Conflicts(..) | Self::Failed(..) => State::Kept,
        }
    }
}

impl std::fmt::Display for Refused {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        fn list(
            f: &mut std::fmt::Formatter<'_>,
            what: &str,
            paths: &[PathBuf],
        ) -> std::fmt::Result {
            write!(f, "\n  {what}: {}", paths.len())?;
            for path in paths.iter().take(LISTED) {
                write!(f, "\n    {}", shown(path))?;
            }
            match paths.len() {
                0..=LISTED => Ok(()),
                many => write!(f, "\n    and {} more", many - LISTED),
            }
        }

        match self {
            Self::Conflicts(project, found) => {
                write!(
                    f,
                    "the changes to {} were not committed, because it changed too:",
                    shown(project)
                )?;
                for conflict in found {
                    write!(f, "\n  {conflict}")?;
                }
                Ok(())
            }
            Self::Failed(project, error) => {
                write!(
                    f,
                    "the changes to {} were not committed: {error}",
                    shown(project)
                )
            }
            Self::Stopped {
                id,
                path,
                error,
                applied,
                left,
            } => {
                write!(
                    f,
                    "the commit stopped part way at {}: {error}; it is recorded as `{id}`",
                    shown(path)
                )?;
                list(f, "written", applied)?;
                list(f, "not written", left)
            }
        }
    }
}

/// Commit a layer that is still in memory, whose changes are in `upper`.
///
/// Its record is in the store while the project is being written, and stays
/// there with the contents when that stops part way.
fn commit_live(id: &str, record: &Record, upper: &File) -> Result<(), Refused> {
    let failed = |error| Refused::Failed(record.baseline.project.clone(), error);
    let _lock = store::lock(&record.baseline.project).map_err(failed)?;
    let _deferred = DeferredSignals::hold();
    let project = open_project(&record.baseline).map_err(failed)?;
    refuse_conflicts(&project, &record.baseline, &record.changes, upper)?;
    let mut begun = record.clone();
    begun.state = begun_state();
    let layer = store::add(id, begun, None).map_err(failed)?;
    write_project(layer, &project, upper).inspect_err(|_| {
        if let Err(error) = store::find(id).and_then(|layer| layer.add_files(upper)) {
            tell!("bailey: warning: the contents of `{id}` could not be kept: {error}");
        }
    })
}

/// Commit the kept layer called `id`.
pub(crate) fn commit_kept(id: &str) -> Result<(), Refused> {
    let failed = |project: &Path, error| Refused::Failed(project.to_path_buf(), error);
    let unlocked = store::find(id).map_err(|error| failed(Path::new(id), error))?;
    let project_path = unlocked.record.baseline.project;
    let failed = |error| failed(&project_path, error);
    let _lock = store::lock(&project_path).map_err(failed)?;
    let mut layer = store::find(id).map_err(failed)?;
    let (State::Kept, Some(files)) = (&layer.record.state, layer.files()) else {
        return Err(failed(io::Error::other(format!(
            "a commit of `{id}` began before and did not complete, so the project may already \
             hold some of the changes; compare it by hand with `bailey changes diff {id}`, then \
             drop the layer with `bailey changes discard {id}`"
        ))));
    };
    let _deferred = DeferredSignals::hold();
    let project = open_project(&layer.record.baseline).map_err(failed)?;
    refuse_conflicts(
        &project,
        &layer.record.baseline,
        &layer.record.changes,
        &files,
    )?;
    layer.record.state = begun_state();
    layer.save().map_err(failed)?;
    write_project(layer, &project, &files)
}

/// Drop the kept layer called `id`, with what a commit of it left behind.
pub(crate) fn discard_kept(id: &str) -> io::Result<()> {
    let project = store::find(id)?.record.baseline.project;
    let _lock = store::lock(&project)?;
    let layer = store::find(id)?;
    if layer.record.state != State::Kept
        && let Ok(project) = open_project(&layer.record.baseline)
    {
        commit::sweep(&project, &layer.record.changes, id);
    }
    layer.remove()
}

fn begun_state() -> State {
    State::Partial {
        applied: Vec::new(),
        failure: None,
    }
}

fn refuse_conflicts(
    project: &File,
    baseline: &Baseline,
    changes: &ChangeSet,
    files: &File,
) -> Result<(), Refused> {
    let path = &baseline.project;
    let found = conflicts(project, baseline, changes, files)
        .map_err(|error| Refused::Failed(path.clone(), error))?;
    if found.is_empty() {
        return Ok(());
    }
    Err(Refused::Conflicts(path.clone(), found))
}

/// Write what `layer` changes into the project, and take the layer out of the
/// store once that is done. The caller holds the project's lock, and the
/// record already says that a commit began.
fn write_project(mut layer: Layer, project: &File, files: &File) -> Result<(), Refused> {
    let id = layer.id.clone();
    let Err(refused) = write_changes(&id, project, &layer.record.changes, files) else {
        if let Err(error) = layer.remove() {
            tell!("bailey: warning: `{id}` is committed and could not be removed: {error}");
        }
        return Ok(());
    };
    layer.record.state = refused.state();
    if let Err(error) = layer.save() {
        tell!("bailey: warning: the record of `{id}` could not be updated: {error}");
    }
    Err(refused)
}

/// Write `changes` into the project, and wait until they are on disk.
fn write_changes(
    id: &str,
    project: &File,
    changes: &ChangeSet,
    files: &File,
) -> Result<(), Refused> {
    let mut applied = Vec::new();
    let ended = apply(project, changes, files, id, &mut applied).and_then(|()| {
        store::write_out(project).map_err(|error| Stopped {
            path: PathBuf::new(),
            error,
        })
    });
    let Err(stopped) = ended else {
        return Ok(());
    };
    let written: HashSet<&PathBuf> = applied.iter().collect();
    let left = changes
        .applied()
        .filter(|(entry, differs)| *differs && !written.contains(&entry.path))
        .map(|(entry, _)| entry.path.clone())
        .collect();
    Err(Refused::Stopped {
        id: id.to_owned(),
        path: stopped.path,
        error: stopped.error,
        applied,
        left,
    })
}

/// What the layer in `upper` changes in the project of `baseline`.
pub(crate) fn pending(
    baseline: &Baseline,
    upper: &File,
    denied: &[PathBuf],
) -> io::Result<ChangeSet> {
    let mut changes = ChangeSet::read(upper, denied)?;
    let project = open_project(baseline).ok();
    changes.compare(project.as_ref(), upper, baseline)?;
    Ok(changes)
}

/// Write `changes`, whose files are in `upper`, into the project of
/// `baseline`. `begin` runs once nothing conflicts, before the first write,
/// and is given what to record until this returns. The caller holds
/// [`DeferredSignals`] until it recorded the outcome.
pub(crate) fn commit_pending(
    id: &str,
    baseline: &Baseline,
    changes: &ChangeSet,
    upper: &File,
    begin: impl FnOnce(State) -> io::Result<()>,
) -> Result<(), Refused> {
    let failed = |error| Refused::Failed(baseline.project.clone(), error);
    let _lock = store::lock(&baseline.project).map_err(failed)?;
    let project = open_project(baseline).map_err(failed)?;
    refuse_conflicts(&project, baseline, changes, upper)?;
    begin(begun_state()).map_err(failed)?;
    write_changes(id, &project, changes, upper)
}

/// Delete what a commit called `id` left in the project when it was killed.
pub(crate) fn sweep(id: &str, baseline: &Baseline, changes: &ChangeSet) {
    if let Ok(project) = open_project(baseline) {
        commit::sweep(&project, changes, id);
    }
}

/// Open the directory at `path`, which may not be a symlink.
pub(crate) fn open_directory(path: &Path) -> io::Result<File> {
    File::options()
        .read(true)
        .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW)
        .open(path)
}

/// A path in a record.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(transparent)]
pub(crate) struct RawPath(#[serde(with = "raw_path")] pub PathBuf);

/// Paths in a record, whose names need not be text.
mod raw_path {
    use std::ffi::OsString;
    use std::os::unix::ffi::{OsStrExt, OsStringExt};
    use std::path::PathBuf;

    use serde::{Deserialize, Deserializer, Serialize, Serializer};

    #[derive(Serialize, Deserialize)]
    #[serde(untagged)]
    enum Raw {
        Text(String),
        Bytes(Vec<u8>),
    }

    pub fn serialize<S: Serializer>(path: &std::path::Path, to: S) -> Result<S::Ok, S::Error> {
        match path.to_str() {
            Some(text) => Raw::Text(text.to_owned()),
            None => Raw::Bytes(path.as_os_str().as_bytes().to_vec()),
        }
        .serialize(to)
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(from: D) -> Result<PathBuf, D::Error> {
        Ok(match Raw::deserialize(from)? {
            Raw::Text(text) => PathBuf::from(text),
            Raw::Bytes(bytes) => OsString::from_vec(bytes).into(),
        })
    }
}

#[cfg(test)]
mod tests;
