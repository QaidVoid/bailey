//! Copy-on-write work on a project directory.
//!
//! A run whose policy names a workspace overlay sees the project as it is, and
//! writes into a layer kept apart from it. This module decides whether such a
//! run may start, reads the layer once every process of the run is gone, and
//! commits, drops or keeps what it holds.

use std::collections::HashSet;
use std::fs::File;
use std::io::{self, IsTerminal};
use std::os::fd::{OwnedFd, RawFd};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};

use crate::backend::BackendError;
use crate::backend::enforce::{Exit, Summary, to_host_path};
use crate::backend::isolation;
use crate::backend::pidfd::PidFd;
use crate::backend::world::World;
use crate::launch::signals;
use crate::policy::{Access, FsRule, OnExit, Policy, Storage};
use crate::strings::shell_quoted;
pub(crate) use commit::DeferredSignals;
use commit::{Bystander, Conflict, Stake, Stopped, apply, conflicts, open_project};
use layer::{ChangeSet, Difference, Entry, Kind, LISTED, shown, size};
use live::Live;
use part::{Moments, Parts};
use store::{Layer, Record, State};

pub(crate) mod automatic;
mod commit;
pub(crate) mod ignored;
pub(crate) mod layer;
mod live;
pub(crate) mod part;
pub(crate) mod review;
pub(crate) mod shrink;
pub(crate) mod store;
pub(crate) mod tree;

/// The cap on a run's layer in memory when the policy sets none, in bytes.
pub const DEFAULT_DISK_BYTES: u64 = 1 << 30;

/// The cap on a layer on the disk when the policy sets none, in bytes.
pub(crate) const DEFAULT_STORAGE_BYTES: u64 = 20 << 30;

/// How often a run's layer on the disk is measured, at most.
const INTERVAL: Duration = Duration::from_secs(1);

/// The share of the time that measuring may take: one part in this many.
const SPARING: u32 = 10;

/// The most the layer of a run under `policy` may hold, in bytes.
pub(crate) fn cap(policy: &Policy) -> u64 {
    let default = match policy.workspace.storage {
        Storage::Memory => DEFAULT_DISK_BYTES,
        Storage::Disk => DEFAULT_STORAGE_BYTES,
    };
    policy.resources.disk_bytes.unwrap_or(default)
}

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
        let started = moment()?;
        let meta = std::fs::symlink_metadata(project)?;
        if !meta.is_dir() {
            return Err(io::ErrorKind::NotADirectory.into());
        }
        Ok(Self {
            project: project.to_path_buf(),
            device: meta.dev(),
            inode: meta.ino(),
            mode: meta.mode() & 0o1777,
            started,
        })
    }
}

/// The time as filesystems note it, which is later than that of every change
/// made before this.
pub(crate) fn moment() -> io::Result<(i64, i64)> {
    use nix::time::{ClockId, clock_gettime};

    let mut asked = clock_gettime(ClockId::CLOCK_REALTIME)?;
    loop {
        let now = clock_gettime(ClockId::CLOCK_REALTIME_COARSE)?;
        if now > asked {
            return Ok((now.tv_sec(), now.tv_nsec()));
        }
        std::thread::sleep(std::time::Duration::from_millis(1));
        asked = asked.min(clock_gettime(ClockId::CLOCK_REALTIME)?);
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
    /// The layer, when it is on the disk.
    live: Option<Live>,
}

/// Why a wait for a target returned.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Waited {
    Ended,
    /// The deadline passed.
    Late,
    /// The layer on the disk is over its cap, and holds this many bytes.
    Full(u64),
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
        let nowhere = |error| {
            BackendError::Command(format!(
                "the workspace overlay on `{}` has nowhere to keep its changes: {error}",
                project.display()
            ))
        };
        if on_exit != OnExit::Discard {
            store::prepare().map_err(nowhere)?;
        }
        let baseline = Baseline::of(project)?;
        let cap = cap(policy);
        let denied = within(project, denied);
        let live = match policy.workspace.storage {
            Storage::Memory => None,
            Storage::Disk => Some(Live::begin(&baseline, target, cap, &denied).map_err(nowhere)?),
        };
        Ok(Self {
            baseline,
            cap,
            on_exit,
            target: target.to_path_buf(),
            terminal: terminal_modes().filter(|_| on_exit == OnExit::Ask),
            denied,
            live,
        })
    }

    /// Whether the layer is in memory, and so handed over by the sandbox.
    pub(crate) fn is_in_memory(&self) -> bool {
        self.live.is_none()
    }

    /// The descriptor that the sandbox is to keep open until it ends.
    pub(crate) fn lock(&self) -> Option<RawFd> {
        self.live.as_ref().map(Live::lock)
    }

    /// Wait for `target` until `deadline`, or until the layer is over its cap.
    /// One in memory cannot be.
    pub(crate) fn wait(&self, target: &PidFd, deadline: Option<Instant>) -> io::Result<Waited> {
        let Some(live) = &self.live else {
            return Ok(match target.wait_exit(deadline)? {
                true => Waited::Ended,
                false => Waited::Late,
            });
        };
        loop {
            let began = Instant::now();
            if let Ok(used) = live.used()
                && used > self.cap
            {
                return Ok(Waited::Full(used));
            }
            let next = Instant::now() + INTERVAL.max(began.elapsed() * SPARING);
            let until = deadline.map_or(next, |deadline| deadline.min(next));
            if target.wait_exit(Some(until))? {
                return Ok(Waited::Ended);
            }
            if deadline.is_some_and(|deadline| Instant::now() >= deadline) {
                return Ok(Waited::Late);
            }
        }
    }

    /// How to mount the project over the layer.
    pub(crate) fn mount(&self, policy: &Policy) -> isolation::Overlay {
        isolation::Overlay {
            project: self.baseline.project.clone(),
            visible: visible(policy, &self.baseline.project),
            identity: (self.baseline.device, self.baseline.inode),
            layer: match &self.live {
                Some(live) => live.mount(),
                None => isolation::Layer::Memory(self.cap),
            },
        }
    }

    /// Say what the run changed, and commit, drop or keep it.
    ///
    /// `layer` is the root of the filesystem that a layer in memory is. It is
    /// called once no process of the run is left that could still write there.
    pub(crate) fn settle(self, layer: Option<OwnedFd>, exit: &Exit, mode: Summary) -> Outcome {
        let mut outcome = Outcome {
            project: RawPath(self.baseline.project.clone()),
            size: 0,
            cap: self.cap,
            settled: Settled::Lost,
            changes: Vec::new(),
            kept: None,
            fulfilled: self.on_exit == OnExit::Discard,
        };
        let settled = self.settle_into(layer, exit, mode, &mut outcome);
        let project = shown(&self.baseline.project);
        match (settled, &self.live) {
            (Ok(()), Some(live)) => {
                if let Err(error) = live.remove() {
                    tell!("bailey: warning: the layer of the run could not be deleted: {error}");
                }
            }
            (Ok(()), None) => {}
            (Err(error), None) => tell!("bailey: the changes to {project} are lost: {error}"),
            (Err(error), Some(live)) => tell!(
                "bailey: the changes to {project} could not be settled: {error}; `bailey changes \
                 list` shows them as `{}`",
                live.id
            ),
        }
        outcome
    }

    fn settle_into(
        &self,
        layer: Option<OwnedFd>,
        exit: &Exit,
        mode: Summary,
        outcome: &mut Outcome,
    ) -> io::Result<()> {
        let root = match (&self.live, layer) {
            (Some(live), _) => {
                outcome.size = live.used()?;
                open_directory(live.dir())?
            }
            (None, Some(layer)) => {
                let root = File::from(layer);
                let used = nix::sys::statvfs::fstatvfs(&root)?;
                outcome.size = (used.blocks() - used.blocks_free()) * used.fragment_size();
                root
            }
            (None, None) => return Err(io::Error::other("the sandbox did not hand it over")),
        };
        let (upper, mut changes) = read_layer(&root, &self.denied)?;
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
        let live = self.live.as_ref();
        let id = live.map_or_else(
            || store::new_id(&self.baseline.project),
            |live| live.id.clone(),
        );
        if action == OnExit::Commit {
            match commit_live(&id, &record, &upper, live) {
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
        match live {
            Some(live) => live.keep(&record)?,
            None => store::add(&id, record, Some(&upper)).map(drop)?,
        }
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

/// Open and read the changes in `upper` within `root`, letting their owner in
/// first where the target kept them out.
fn read_layer(root: &File, denied: &[PathBuf]) -> io::Result<(File, ChangeSet)> {
    let named = File::from(tree::open_within(
        root,
        Path::new("upper"),
        libc::O_PATH | libc::O_DIRECTORY,
    )?);
    let closed = named.metadata()?.mode();
    if closed & 0o700 != 0o700 {
        commit::set_permissions(&named, closed & 0o1777 | 0o700)?;
    }
    let upper = File::from(tree::open_within(&named, Path::new(""), libc::O_DIRECTORY)?);
    let mut changes = ChangeSet::read(&upper, denied)?;
    changes.entries[0].mode = closed & 0o7777;
    Ok((upper, changes))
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

    signals::reclaim_terminal();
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
    /// How to go on after a conflict, for a user whose directory is `here`.
    pub(crate) fn way_on(&self, here: &Path) -> Option<String> {
        let Self::Conflicts(project, found) = self else {
            return None;
        };
        let taken = found
            .iter()
            .find(|conflict| conflict.stake != Stake::Blocked)?;
        let named = |path: &PathBuf| {
            let path = match here == project {
                true => path.clone(),
                false => project.join(path),
            };
            path.to_str().map(shell_quoted)
        };
        let (path, change) = (named(&taken.path)?, named(&taken.change)?);
        let left = match path == change {
            true => "it",
            false => "all of that",
        };
        Some(format!(
            "add `--theirs {path}` to take the layer's version of it, or `--except {change}` to \
             leave {left} for later"
        ))
    }

    /// This as an error for the user of a command, with how to go on.
    pub(crate) fn explained(self) -> anyhow::Error {
        let here = std::env::current_dir().unwrap_or_default();
        match self.way_on(&here) {
            Some(way) => anyhow::anyhow!("{self}\n{way}"),
            None => anyhow::anyhow!("{self}"),
        }
    }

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

/// Commit the layer of a run that just ended, whose changes are in `upper`.
///
/// Its record is in the store while the project is being written, and stays
/// there with the contents when that stops part way.
fn commit_live(
    id: &str,
    record: &Record,
    upper: &File,
    live: Option<&Live>,
) -> Result<(), Refused> {
    let failed = |error| Refused::Failed(record.baseline.project.clone(), error);
    let _lock = store::lock(&record.baseline.project).map_err(failed)?;
    let _deferred = DeferredSignals::hold();
    let project = open_project(&record.baseline).map_err(failed)?;
    let everything = Parts::default();
    refuse_conflicts(
        &project,
        &record.baseline,
        &record.changes,
        upper,
        &everything,
    )?;
    let mut begun = record.clone();
    begun.state = begun_state();
    let layer = store::add(id, begun, None).map_err(failed)?;
    let changes = record.changes.clone();
    let written = write_project(layer, &project, upper, &changes, None);
    written.map(drop).inspect_err(|_| {
        let kept = store::find(id).and_then(|layer| match live {
            Some(live) => layer.move_files(&live.upper()),
            None => layer.add_files(upper),
        });
        if let Err(error) = kept {
            tell!("bailey: warning: the contents of `{id}` could not be kept: {error}");
        }
    })
}

/// Commit `parts` of the kept layer called `id`. Returns what was selected, and
/// how much is left in the layer if anything is.
pub(crate) fn commit_kept(id: &str, parts: &Parts) -> Result<(ChangeSet, Option<String>), Refused> {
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
    let changes = select(&layer.record.changes, parts).map_err(failed)?;
    let _deferred = DeferredSignals::hold();
    let project = open_project(&layer.record.baseline).map_err(failed)?;
    let baseline = &layer.record.baseline;
    let former = refuse_conflicts(&project, baseline, &changes, &files, parts)?;
    let touched = commit::bystanders(&project, baseline, &layer.record.changes, &changes);
    keep_former(baseline, &project, &former).map_err(failed)?;
    layer.record.state = begun_state();
    layer.save().map_err(failed)?;
    let left = write_project(layer, &project, &files, &changes, Some(&touched))?;
    Ok((changes, left))
}

/// The changes of `parts`, or why they cannot be told or committed.
pub(crate) fn select(changes: &ChangeSet, parts: &Parts) -> io::Result<ChangeSet> {
    let selected = match parts.is_everything() && parts.theirs.is_empty() {
        true => changes.clone(),
        false => changes.select(parts).map_err(io::Error::other)?,
    };
    if selected.written_paths().is_empty()
        && let Some(refused) = selected.refused().next()
    {
        return Err(io::Error::other(format!(
            "nothing that is selected can be committed, such as {refused}"
        )));
    }
    Ok(selected)
}

/// Keep what the project has at `paths`, which is about to be replaced, and say
/// where.
fn keep_former(baseline: &Baseline, project: &File, paths: &[PathBuf]) -> io::Result<()> {
    if paths.is_empty() {
        return Ok(());
    }
    let kept = store::keep_former(&baseline.project, project, paths).map_err(|error| {
        io::Error::new(
            error.kind(),
            format!("what the project has now could not be kept: {error}"),
        )
    })?;
    tell!(
        "bailey: what the project had there is in {}, until the next time something is replaced",
        shown(&kept)
    );
    Ok(())
}

/// Drop `parts` of the kept layer called `id`, with what a commit of it left
/// behind. Returns how much is left in the layer if anything is.
pub(crate) fn discard_kept(id: &str, parts: &Parts) -> io::Result<Option<String>> {
    let project = store::find(id)?.record.baseline.project;
    let _lock = store::lock(&project)?;
    let layer = store::find(id)?;
    if !parts.is_everything() {
        if layer.record.state != State::Kept {
            return Err(io::Error::other(format!(
                "a commit of `{id}` did not complete, so it can only be dropped as a whole"
            )));
        }
        let gone = layer.record.changes.dropped_paths(parts);
        return layer.shrink(&gone.map_err(io::Error::other)?);
    }
    if layer.record.state != State::Kept
        && let Ok(project) = open_project(&layer.record.baseline)
    {
        commit::sweep(&project, &layer.record.changes, id);
    }
    layer.remove().map(|()| None)
}

fn begun_state() -> State {
    State::Partial {
        applied: Vec::new(),
        failure: None,
    }
}

/// Refuse what conflicts, unless `parts` says that the layer's version is to be
/// taken. Returns the paths where the project's version goes away for that.
fn refuse_conflicts(
    project: &File,
    baseline: &Baseline,
    changes: &ChangeSet,
    files: &File,
    parts: &Parts,
) -> Result<Vec<PathBuf>, Refused> {
    let path = &baseline.project;
    let found = conflicts(project, baseline, changes, files)
        .map_err(|error| Refused::Failed(path.clone(), error))?;
    let (taken, standing): (Vec<_>, Vec<_>) = found
        .into_iter()
        .partition(|conflict| conflict.stake != Stake::Blocked && parts.takes(&conflict.path));
    if !standing.is_empty() {
        return Err(Refused::Conflicts(path.clone(), standing));
    }
    let replaced = taken
        .into_iter()
        .filter(|conflict| conflict.stake == Stake::Replaced);
    Ok(replaced.map(|conflict| conflict.path).collect())
}

/// Write `changes` of `layer` into the project, and take them out of the store
/// once that is done, or the whole layer where nothing is said to be `touched`.
/// The caller holds the project's lock, and the record already says that a
/// commit began. Returns how much is left in the layer.
fn write_project(
    mut layer: Layer,
    project: &File,
    files: &File,
    changes: &ChangeSet,
    touched: Option<&[Bystander]>,
) -> Result<Option<String>, Refused> {
    let id = layer.id.clone();
    let Err(refused) = write_changes(&id, project, changes, files) else {
        let settled = match touched {
            Some(touched) => {
                rebase(&mut layer.record.changes, project, touched, changes);
                layer.shrink(&changes.settled_paths())
            }
            None => layer.remove().map(|()| None),
        };
        return Ok(settled.unwrap_or_else(|error| {
            tell!("bailey: warning: `{id}` is committed and could not be removed: {error}");
            None
        }));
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

/// What the layer in `upper` changes in the project of `baseline`. What is not
/// in `moments` appeared in `period`.
pub(crate) fn pending(
    baseline: &Baseline,
    upper: &File,
    denied: &[PathBuf],
    moments: &Moments,
    period: (i64, i64),
) -> io::Result<ChangeSet> {
    let mut changes = ChangeSet::read(upper, denied)?;
    moments.tell(&mut changes, period);
    let project = open_project(baseline).ok();
    changes.compare(project.as_ref(), upper, baseline)?;
    Ok(changes)
}

/// Write `changes`, which are those of `parts` in `pending` and whose files are
/// in `upper`, into the project of `baseline`.
///
/// `begin` runs once nothing conflicts, before the first write, and is given
/// what to record until this returns. After that, `pending` says since when
/// what this touched but did not settle is based on the project. The caller
/// holds [`DeferredSignals`] until it recorded the outcome.
pub(crate) fn commit_pending(
    id: &str,
    baseline: &Baseline,
    pending: &mut ChangeSet,
    (changes, parts): (&ChangeSet, &Parts),
    upper: &File,
    begin: impl FnOnce(State, &ChangeSet) -> io::Result<()>,
) -> Result<(), Refused> {
    let failed = |error| Refused::Failed(baseline.project.clone(), error);
    let _lock = store::lock(&baseline.project).map_err(failed)?;
    let project = open_project(baseline).map_err(failed)?;
    let former = refuse_conflicts(&project, baseline, changes, upper, parts)?;
    keep_former(baseline, &project, &former).map_err(failed)?;
    let touched = commit::bystanders(&project, baseline, pending, changes);
    begin(begun_state(), pending).map_err(failed)?;
    write_changes(id, &project, changes, upper)?;
    rebase(pending, &project, &touched, changes);
    Ok(())
}

/// Have what a commit of `written` touched in `project` without settling it, and
/// the directories it wrote that `pending` still needs, be based on the project
/// as it is now.
fn rebase(pending: &mut ChangeSet, project: &File, touched: &[Bystander], written: &ChangeSet) {
    let Ok(now) = moment() else { return };
    let mut paths = commit::untouched(project, touched);
    paths.extend(written.written_paths());
    pending.rebase(&paths, now);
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
