//! Persistent environments for coding agents.
//!
//! An environment is a world bailey built for one project, which stays between
//! sessions and in which programs may create user namespaces, and so build
//! sandboxes of their own. The host stays read-only in it, and the project
//! changes only when its layer is applied, unless the user made the environment
//! a live one.

mod accept;
pub(crate) mod engine;
pub(crate) mod holder;
mod join;
mod live;
pub(crate) mod mapping;
mod owner;
mod session;
mod store;
pub(crate) mod usage;

use std::collections::HashSet;
use std::ffi::OsString;
use std::fs::{self, File};
use std::io;
use std::os::fd::{AsRawFd, RawFd};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

pub(crate) use store::Flags;
use store::{Environment, Lock, Record, Run};

use crate::backend::idmap::{OWNER, READER, Range, lend};
use crate::backend::world::{World, inside_sandbox};
use crate::backend::{isolation, random_suffix};
use crate::cli::live::{Kind, Listed};
use crate::launch::root::refuse_root;
use crate::policy::Policy;
use crate::profiles;
use crate::workspace::ignored::Ignored;
use crate::workspace::layer::{ChangeSet, shown, size};
use crate::workspace::part::{Moments, Parts};
use crate::workspace::store::State;
use crate::workspace::{self, Baseline, DeferredSignals, Host, RawPath, ignored, review, shrink};

/// How many user namespaces may exist beneath an environment's guard. Its own
/// spends one of them.
pub(crate) const NAMESPACES: u32 = 64;

/// How long to wait before looking again whether an environment changed.
const RECHECK: Duration = Duration::from_millis(10);

/// How many changes `diff` lists before it shows them.
const LISTED: usize = 50;

/// What an environment's sandbox is built on.
pub(crate) struct Place {
    /// Where the project's changes are, and the directory overlayfs prepares
    /// them in, unless the project is written itself.
    pub layer: Option<(PathBuf, PathBuf)>,
    /// The directory on the disk that is its `/tmp`, unless that is in memory.
    pub tmp: Option<PathBuf>,
    /// The device and inode of the project.
    pub identity: (u64, u64),
    /// The lock that says the environment runs.
    pub lock: RawFd,
    /// The lock its first process takes to leave.
    pub entry: RawFd,
}

/// Create an environment called `name` for the current directory.
pub(crate) fn create(name: &str, profiles: Vec<String>, flags: Flags) -> anyhow::Result<()> {
    for name in &profiles {
        profiles::source(name).map_err(|error| anyhow::anyhow!(error))?;
    }
    let project = std::env::current_dir()?.canonicalize()?;
    if project.to_str().is_none() {
        anyhow::bail!("the path of {} is not UTF-8 text", shown(&project));
    }
    let root = store::root();
    let policy = Policy {
        home: root.as_ref().map(|root| root.join(name).join("home")),
        ..Policy::default()
    };
    let host = Host {
        isolate: true,
        nested: false,
        userns: true,
    };
    let world = World::derive(Path::new("/bin/sh"), &policy, true);
    for store in [root, workspace::store::root()] {
        workspace::check(&policy, &project, &world, host, store.as_deref())
            .map_err(|reason| anyhow::anyhow!("{reason}"))?;
    }
    if flags.containers {
        range()?;
    }
    let made = Environment::create(name, Baseline::of(&project)?, profiles, flags)?;
    if let Err(refused) = session::resolve(&made, &project, &made.read()?) {
        made.remove()?;
        return Err(refused);
    }
    eprintln!(
        "bailey: created `{name}` for {}; enter it with `bailey env enter {name}`",
        shown(&project)
    );
    eprintln!("bailey: its home is {}", shown(&made.home()));
    Ok(())
}

/// Have the environment called `name` start with `flags`, and with `profiles`
/// as its base when any are given.
pub(crate) fn update(name: &str, profiles: Vec<String>, flags: Flags) -> anyhow::Result<()> {
    let (environment, _life, mut record) = hold(name)?;
    if flags.containers {
        range()?;
    }
    live::settle(&environment, &mut record);
    if flags.live && !record.flags.live {
        record = finish(&environment, record)?;
        refuse_stopped(name, &record)?;
        empty_unchanged(&environment, &mut record)?;
    }
    let ends_live = record.flags.live && !flags.live;
    record.flags = flags;
    if !profiles.is_empty() {
        record.profiles = profiles;
    }
    session::resolve(&environment, &record.baseline.project, &record)?;
    environment.write(&record)?;
    eprintln!("bailey: updated `{name}`");
    if ends_live {
        eprintln!(
            "bailey: it no longer works on the project itself, so what it changes waits for \
             `bailey env apply {name}`"
        );
    }
    Ok(())
}

/// Have the layer of `environment` hold nothing, which it refuses to while there
/// are changes in it.
fn empty_unchanged(environment: &Environment, record: &mut Record) -> anyhow::Result<()> {
    let name = &environment.name;
    lend(environment.borrowed(record), &OWNER, || {
        let upper = usage::open_own(&environment.upper())?;
        let changes = environment.pending(record, &upper)?;
        if changes.differing().next().is_some() {
            anyhow::bail!(
                "`{name}` holds changes its project does not: {}. Write them with `bailey env \
                 apply --ignored {name}` or drop them with `bailey env reset {name}` first",
                changes.counts()
            );
        }
        environment.empty_layer(record)?;
        Ok(0)
    })?;
    *record = environment.read()?;
    Ok(())
}

/// Refuse a command on the layer of an environment that has none.
fn refuse_live(name: &str, record: &Record) -> anyhow::Result<()> {
    if !record.flags.live {
        return Ok(());
    }
    anyhow::bail!(
        "`{name}` works on the project itself, so every change is in {} already",
        shown(&record.baseline.project)
    )
}

/// Run `command` in the environment called `name`, on an `own_terminal` in place
/// of the user's.
pub(crate) fn enter(
    name: &str,
    command: &[OsString],
    quiet: bool,
    own_terminal: bool,
) -> anyhow::Result<i32> {
    session::enter(&Environment::find(name)?, command, quiet, own_terminal)
}

/// The ids the containers of an environment get, tried on this host.
fn range() -> anyhow::Result<Range> {
    containers().map_err(|reason| anyhow::anyhow!("containers cannot run here: {reason}"))
}

/// The ids that containers in an environment would get, or what stands in the
/// way of having them.
pub(crate) fn containers() -> Result<Range, String> {
    let range = Range::of_caller()?;
    range.probe().map(|()| range)
}

/// Refuse a caller that no environment is for.
pub(crate) fn refuse_caller() -> anyhow::Result<()> {
    refuse_root()?;
    if inside_sandbox() {
        anyhow::bail!("environments cannot be used from inside a sandbox");
    }
    Ok(())
}

/// Whether an environment is called `name`.
pub(crate) fn exists(name: &str) -> bool {
    Environment::find(name).is_ok()
}

/// Every environment's name, with the project it is for.
pub(crate) fn projects() -> anyhow::Result<Vec<(String, PathBuf)>> {
    let environments = Environment::all()?.into_iter();
    Ok(environments
        .filter_map(|environment| {
            let record = environment.read().ok()?;
            Some((environment.name, record.baseline.project))
        })
        .collect())
}

/// The environment whose project is the current directory or the nearest one
/// above it.
pub(crate) fn here() -> anyhow::Result<String> {
    let current = std::env::current_dir()?.canonicalize()?;
    let projects = projects()?;
    for dir in current.ancestors() {
        let names: Vec<&str> = projects
            .iter()
            .filter(|(_, project)| project == dir)
            .map(|(name, _)| name.as_str())
            .collect();
        match names.as_slice() {
            [] => {}
            [name] => return Ok((*name).to_owned()),
            several => anyhow::bail!(
                "several environments are for {}, so name one: {}",
                shown(dir),
                several.join(", ")
            ),
        }
    }
    anyhow::bail!(
        "no environment is for {} or a directory above it; make one with `bailey env create`",
        shown(&current)
    )
}

/// The name an environment for the current directory gets when none is given.
pub(crate) fn name_here() -> anyhow::Result<String> {
    let current = std::env::current_dir()?.canonicalize()?;
    crate::registry::name_from(&current).ok_or_else(|| {
        anyhow::anyhow!(
            "no name can be made from {}; give one with `bailey env create NAME`",
            shown(&current)
        )
    })
}

/// The environments that were started with the shared cache `name`, and whether
/// each runs.
pub(crate) fn using_cache(name: &str) -> anyhow::Result<Vec<(String, bool)>> {
    let mut using = Vec::new();
    for environment in Environment::all()? {
        let Ok(record) = environment.read() else {
            continue;
        };
        let caches = record
            .launch
            .iter()
            .flat_map(|launch| &launch.policy.caches);
        if caches.into_iter().any(|cache| cache.name == name) {
            let runs = matches!(&record.run, Run::Running(holder) if holder.open().is_some());
            using.push((environment.name, runs));
        }
    }
    Ok(using)
}

/// The environments that run.
pub(crate) fn running() -> anyhow::Result<Vec<Listed>> {
    let mut running = Vec::new();
    for environment in Environment::all()? {
        let Ok(record) = environment.read() else {
            continue;
        };
        let Run::Running(holder) = &record.run else {
            continue;
        };
        if holder.open().is_some() {
            running.push(Listed {
                kind: Kind::Environment,
                name: environment.name,
                pid: holder.init.pid,
                target_pid: None,
                started: holder.init.started()?,
                deadline: None,
                isolated: Some(true),
                command: Vec::new(),
                cwd: record.baseline.project.to_string_lossy().into_owned(),
            });
        }
    }
    Ok(running)
}

/// Print every environment.
pub(crate) fn list() -> anyhow::Result<()> {
    let environments = Environment::all()?;
    if environments.is_empty() {
        println!("there are no environments");
        return Ok(());
    }
    let width = environments
        .iter()
        .map(|environment| environment.name.len())
        .max()
        .unwrap_or(0)
        .max(4);
    println!(
        "{:<width$}  {:<8}  {:<24}  PROJECT",
        "NAME", "STATE", "DISK (SOFT CAP)"
    );
    for environment in environments {
        let (state, record) = match look(&environment) {
            Ok(seen) => seen,
            Err(error) => {
                eprintln!("bailey: warning: {error}");
                continue;
            }
        };
        let (used, cap) = match &record.usage {
            Some(usage) => (size(usage.bytes), usage.cap),
            None => ("not measured".to_owned(), record.cap()),
        };
        println!(
            "{:<width$}  {state:<8}  {:<24}  {}",
            environment.name,
            format!("{used} of {}", size(cap)),
            shown(&record.baseline.project)
        );
        if record.flags.containers {
            println!("{:<width$}  containers can run in it", "");
        }
        if record.flags.live {
            println!("{:<width$}  works on the project itself", "");
        }
        if let Some(strays) = record.live.strays() {
            println!(
                "{:<width$}  files of containers are left in it: {strays}",
                ""
            );
        }
        if let Run::Stopped(reason) = &record.run
            && state == "stopped"
        {
            println!("{:<width$}  {reason}", "");
        }
        if record.apply != State::Kept {
            println!("{:<width$}  an apply of it stopped part way", "");
        }
    }
    Ok(())
}

/// Whether `environment` runs, and what its record says. It is `stopping` once
/// its first process is gone and something of it is left.
fn look(environment: &Environment) -> anyhow::Result<(&'static str, Record)> {
    if let Some((_life, record)) = environment.hold_stopped()? {
        return Ok(("stopped", record));
    }
    let record = environment.read()?;
    let state = match &record.run {
        Run::Running(holder) if holder.open().is_some() => "running",
        Run::Starting => "starting",
        Run::Running(_) => "stopping",
        Run::Stopped(_) => "stopped",
    };
    Ok((state, record))
}

/// How long a command that needs a stopped environment waits for one that is
/// about to end, as after its last session on a busy machine.
const ENDING: Duration = Duration::from_secs(2);

/// Hold `name` while it is stopped, refusing while it runs.
fn hold(name: &str) -> anyhow::Result<(Environment, File, Record)> {
    let environment = Environment::find(name)?;
    let patience = Instant::now() + ENDING;
    loop {
        if let Some((life, record)) = environment.hold_stopped()? {
            return Ok((environment, life, record));
        }
        let (state, record) = look(&environment)?;
        if matches!(state, "running" | "starting") && Instant::now() > patience {
            anyhow::bail!("`{name}` is running; stop it first with `bailey env stop {name}`");
        }
        if let Run::Running(holder) = &record.run
            && let Some(init) = holder.open()
        {
            let _ = init.signal(libc::SIGCHLD);
        }
        std::thread::sleep(RECHECK);
    }
}

/// Print what the environment called `name` would change in its project, with
/// `program` as the `diff` to compare files with. What the project ignores is
/// only counted unless it is `wanted`.
pub(crate) fn diff(name: &str, program: &Path, wanted: bool) -> anyhow::Result<()> {
    let environment = Environment::find(name)?;
    let record = environment.read()?;
    refuse_live(name, &record)?;
    if environment.is_dropped() {
        println!("{}: nothing", shown(&record.baseline.project));
        return Ok(());
    }
    lend(environment.borrowed(&record), &READER, || {
        let upper = usage::open_own(&environment.upper())?;
        let pending = environment.pending(&record, &upper)?;
        let parts = match wanted {
            true => Parts::default(),
            false => Parts::without(ignored(&record, &upper, &pending)),
        };
        let changes = pending.leaving_out(&parts.ignored);
        println!("{}: {}", shown(&record.baseline.project), changes.counts());
        print!("{}", changes.listing(LISTED));
        if let Some(told) = ignored::told(&pending, &parts) {
            println!("  left out: {told}; `--ignored` shows them");
        }
        let project = review::open_project(&record.baseline)?;
        review::differences(&project, &changes, &upper, program)?;
        Ok(0)
    })?;
    Ok(())
}

/// The project of the environment called `name`, whose layer a command is about.
pub(crate) fn project(name: &str) -> anyhow::Result<PathBuf> {
    let record = Environment::find(name)?.read()?;
    refuse_live(name, &record)?;
    Ok(record.baseline.project)
}

/// What of `changes` the project of `record` ignores.
fn ignored(record: &Record, upper: &File, changes: &ChangeSet) -> Ignored {
    let project = review::open_project(&record.baseline).ok();
    Ignored::find(project.as_ref(), &record.baseline, upper, changes)
}

/// Write `parts` of the changes of the environment called `name` to its project.
/// What the project ignores stays in the layer unless it is `wanted` or named.
pub(crate) fn apply(name: &str, mut parts: Parts, wanted: bool) -> anyhow::Result<()> {
    let (environment, _life, record) = hold(name)?;
    let _deferred = DeferredSignals::hold();
    let mut record = finish(&environment, record)?;
    refuse_stopped(name, &record)?;
    let range = environment.borrowed(&record);
    let is_unchanged = lend(range, &READER, || {
        let upper = usage::open_own(&environment.upper())?;
        let baseline = record.baseline.clone();
        let mut pending = environment.pending(&record, &upper)?;
        if !wanted {
            parts.ignored = ignored(&record, &upper, &pending);
        }
        let told = ignored::told(&pending, &parts);
        let hiding = pending.hiding_paths(&parts);
        if let Some(told) = &told
            && !pending.differing().any(|entry| parts.has(&entry.path))
        {
            if !parts.only.is_empty() {
                anyhow::bail!("nothing is selected but {told}; `--ignored` applies them");
            }
            eprintln!("bailey: nothing to apply but {told}; `--ignored` applies them");
            record.apply = to_take_out(hiding);
            environment.write(&record)?;
            return Ok(0);
        }
        let changes = workspace::select(&pending, &parts)?;
        eprint!("{}", changes.automatic());
        let chosen = (&changes, &parts);
        let begin = |begun, pending: &ChangeSet| {
            environment.write_moments(&Moments::of(pending))?;
            record.apply = begun;
            environment.write(&record)
        };
        let applied =
            workspace::commit_pending(name, &baseline, &mut pending, chosen, &upper, begin);
        if let Err(refused) = applied {
            record.apply = refused.state();
            environment.write(&record)?;
            return Err(refused.explained());
        }
        environment.write_moments(&Moments::of(&pending))?;
        let mut settled = changes.settled_paths();
        settled.extend(hiding);
        let is_unchanged = settled.is_empty() && parts.is_everything();
        record.apply = to_take_out(settled);
        environment.write(&record)?;
        for entry in changes.refused() {
            eprintln!("bailey: left out: {entry}");
        }
        let part = match parts.names_some() {
            true => "a part of ",
            false => "",
        };
        eprintln!(
            "bailey: applied {part}`{name}` to {}: {}",
            shown(&baseline.project),
            changes.written_counts()
        );
        if let Some(told) = told {
            eprintln!("bailey: left out: {told}; `--ignored` applies them");
        }
        Ok(u64::from(is_unchanged))
    })?;
    let mut record = environment.read()?;
    if is_unchanged == 0 {
        return match record.apply {
            State::Kept => Ok(()),
            _ => settle(&environment, record).map(drop),
        };
    }
    lend(environment.borrowed(&record), &OWNER, || {
        environment.empty_layer(&mut record)?;
        Ok(0)
    })?;
    Ok(())
}

/// Refuse to go on with the environment called `name` after an apply of it that
/// stopped before everything was written.
fn refuse_stopped(name: &str, record: &Record) -> anyhow::Result<()> {
    if record.apply == State::Kept {
        return Ok(());
    }
    anyhow::bail!(
        "an apply of `{name}` began before and did not complete, so the project may already \
         hold some of the changes; compare it with `bailey env diff {name}`, then drop them \
         with `bailey env reset {name}`"
    )
}

/// The state of a layer whose changes at `paths` are done with, for [`finish`]
/// to take them out.
fn to_take_out(paths: HashSet<PathBuf>) -> State {
    if paths.is_empty() {
        return State::Kept;
    }
    State::Partial {
        applied: paths.into_iter().map(RawPath).collect(),
        failure: None,
    }
}

/// Complete what a step that ended early began, and say so. An apply that
/// stopped before everything was written stays as it is. Returns the record
/// after that. The caller holds [`Lock::Life`].
fn finish(environment: &Environment, record: Record) -> anyhow::Result<Record> {
    let is_settled = match &record.apply {
        State::Partial {
            applied,
            failure: None,
        } => applied.is_empty(),
        _ => true,
    };
    if is_settled && !environment.is_dropped() {
        return Ok(record);
    }
    eprintln!(
        "bailey: completing an apply or reset of `{}` that was interrupted",
        environment.name
    );
    settle(environment, record)
}

/// Take out of the layer what an apply wrote or a reset is to drop, as `record`
/// says. Returns the record after that. The caller holds [`Lock::Life`].
fn settle(environment: &Environment, mut record: Record) -> anyhow::Result<Record> {
    let gone: HashSet<PathBuf> = match &record.apply {
        State::Partial {
            applied,
            failure: None,
        } => applied.iter().map(|path| path.0.clone()).collect(),
        _ => HashSet::new(),
    };
    let is_dropped = environment.is_dropped();
    lend(environment.borrowed(&record), &OWNER, || {
        if is_dropped {
            environment.empty_layer(&mut record)?;
            return Ok(0);
        }
        let upper = usage::open_own(&environment.upper())?;
        let changes = environment.pending(&record, &upper)?;
        take_out(environment, &mut record, &upper, &changes, &gone)?;
        Ok(0)
    })?;
    environment.read()
}

/// Take the paths that are `gone` from `changes` out of the layer, whose
/// directory is `upper`, and say what is left. The record says which they are
/// until that is done.
fn take_out(
    environment: &Environment,
    record: &mut Record,
    upper: &File,
    changes: &ChangeSet,
    gone: &HashSet<PathBuf>,
) -> anyhow::Result<()> {
    let project = review::open_project(&record.baseline)?;
    let now = workspace::moment()?;
    shrink::level(upper, &project, changes, gone)?;
    environment.aside(|aside| shrink::take_out(upper, changes, gone, aside))?;
    let mut moments = environment.moments()?;
    moments.settle(gone, &changes.without(gone), now);
    environment.write_moments(&moments)?;
    let left = environment.pending(record, upper)?;
    if left.differing().next().is_none() {
        return Ok(environment.empty_layer(record)?);
    }
    let left = left.leaving_out(&ignored(record, upper, &left));
    if left.differing().next().is_some() {
        eprintln!(
            "bailey: still pending in `{}`: {}",
            environment.name,
            left.counts()
        );
    }
    Ok(environment.settled(record)?)
}

/// Drop `parts` of the project changes of the environment called `name`.
pub(crate) fn reset(name: &str, parts: &Parts) -> anyhow::Result<()> {
    let (environment, _life, mut record) = hold(name)?;
    if !parts.is_everything() {
        record = finish(&environment, record)?;
    }
    if !parts.is_everything() && record.apply != State::Kept {
        anyhow::bail!(
            "an apply of `{name}` did not complete, so its changes can only be dropped as a whole"
        );
    }
    lend(environment.borrowed(&record), &OWNER, || {
        if !parts.is_everything() {
            let upper = usage::open_own(&environment.upper())?;
            let changes = environment.pending(&record, &upper)?;
            let gone = changes.dropped_paths(parts).map_err(anyhow::Error::msg)?;
            record.apply = to_take_out(gone.clone());
            environment.write(&record)?;
            take_out(&environment, &mut record, &upper, &changes, &gone)?;
            return Ok(0);
        }
        sweep(&environment, &record);
        environment.empty_layer(&mut record)?;
        Ok(0)
    })?;
    let what = match parts.is_everything() {
        true => "the project changes",
        false => "a part of the project changes",
    };
    eprintln!("bailey: dropped {what} of `{name}`");
    Ok(())
}

/// Delete what an apply that was killed left in the project.
fn sweep(environment: &Environment, record: &Record) {
    if record.apply != State::Kept
        && let Ok(upper) = usage::open_own(&environment.upper())
        && let Ok(changes) = environment.pending(record, &upper)
    {
        workspace::sweep(&environment.name, &record.baseline, &changes);
    }
}

/// End every process of the environment called `name`. Returns whether it ran.
pub(crate) fn stop(name: &str) -> anyhow::Result<bool> {
    let environment = Environment::find(name)?;
    if environment.hold_stopped()?.is_some() {
        live::tell(&environment)?;
        return Ok(false);
    }
    let start = environment.take(Lock::Start)?;
    let running = match &environment.read()?.run {
        Run::Running(holder) => holder.open(),
        _ => None,
    };
    let _start = environment.still_there(Lock::Start, start)?;
    let Some(init) = running else {
        drop(environment.take(Lock::Life)?);
        return Ok(false);
    };
    match init.signal(libc::SIGKILL) {
        Err(error) if error.raw_os_error() != Some(libc::ESRCH) => return Err(error.into()),
        _ => {}
    }
    drop(environment.take(Lock::Life)?);
    eprintln!("bailey: stopped `{name}`");
    live::tell(&environment)?;
    Ok(true)
}

/// Delete the environment called `name`. Project changes that were not applied
/// go with it only when `force` is given.
pub(crate) fn remove(name: &str, force: bool) -> anyhow::Result<()> {
    let (environment, _life, mut record) = hold(name)?;
    live::settle(&environment, &mut record);
    let range = environment.borrowed(&record);
    if let Some(range) = range
        && let Err(error) = range.probe()
    {
        let otherwise = match range.is_assigned() {
            true => String::new(),
            false => format!(
                ". If they are gone for good, `sudo rm -r {}` deletes it, with every change that \
                 was not applied",
                shown(environment.dir())
            ),
        };
        anyhow::bail!(
            "files in `{name}` may belong to the ids its containers had, which you cannot have \
             now: {error}{otherwise}"
        );
    }
    lend(range, &OWNER, || {
        remove_held(environment, &mut record, force).map(|()| 0)
    })?;
    Ok(())
}

fn remove_held(environment: Environment, record: &mut Record, force: bool) -> anyhow::Result<()> {
    let name = environment.name.clone();
    let mut unasked = None;
    let changes = match environment.is_dropped() {
        true => Ok(ChangeSet::default()),
        false => usage::open_own(&environment.upper()).and_then(|upper| {
            let pending = environment.pending(record, &upper)?;
            let parts = Parts::without(ignored(record, &upper, &pending));
            unasked = ignored::told(&pending, &parts);
            Ok(pending.leaving_out(&parts.ignored))
        }),
    };
    let holds = match &changes {
        Ok(changes) if changes.differing().next().is_none() => None,
        Ok(changes) => Some(format!(
            "changes its project does not: {}",
            changes.counts()
        )),
        Err(error) => Some(format!("changes that cannot be read: {error}")),
    };
    if let Some(holds) = &holds
        && !force
    {
        anyhow::bail!(
            "`{name}` holds {holds}. Look at them with `bailey env diff {name}` and write them \
             with `bailey env apply {name}`, or drop them with `bailey env remove --force {name}`"
        );
    }
    sweep(&environment, record);
    environment.remove()?;
    eprintln!("bailey: removed `{name}`");
    if let Some(holds) = holds {
        eprintln!("bailey: it held {holds}");
    }
    live::tell_settled(record);
    if let Some(told) = unasked {
        eprintln!("bailey: it held {told}");
    }
    Ok(())
}

/// Whether this host can hold an environment whose storage is in the directory
/// for them, or what stands in the way.
pub(crate) fn probe() -> Result<(), String> {
    let failed = |error: io::Error| format!("the store: {error}");
    let root = store::root().ok_or("neither XDG_STATE_HOME nor a home is known")?;
    let near = root.ancestors().find(|dir| dir.is_dir());
    let near = near.ok_or("the store has no directory to be in")?;
    probe_in(near)
        .map_err(failed)?
        .map_err(|reason| format!("in {}: {reason}", near.display()))
}

fn probe_in(dir: &Path) -> io::Result<Result<(), String>> {
    let tried = dir.join(format!(".bailey-probe-{}", random_suffix()));
    fs::create_dir(&tried)?;
    let answer = isolation::probe_environment(&tried, NAMESPACES);
    usage::erase(&tried)?;
    Ok(answer)
}

/// Point the standard streams of this process at nothing.
fn silence() -> io::Result<()> {
    let nothing = fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open("/dev/null")?;
    for stream in 0..3 {
        if unsafe { libc::dup2(nothing.as_raw_fd(), stream) } < 0 {
            return Err(io::Error::last_os_error());
        }
    }
    Ok(())
}

/// Close every descriptor of this process but its standard streams and `kept`.
fn keep_only(kept: &[RawFd]) -> io::Result<()> {
    let mut kept: Vec<libc::c_uint> = kept.iter().map(|fd| *fd as libc::c_uint).collect();
    kept.sort_unstable();
    let mut first = 3;
    for last in kept.into_iter().map(Some).chain([None]) {
        let end = last.map_or(libc::c_uint::MAX, |last| last - 1);
        if first <= end && unsafe { libc::syscall(libc::SYS_close_range, first, end, 0) } != 0 {
            return Err(io::Error::last_os_error());
        }
        first = last.map_or(first, |last| last + 1);
    }
    Ok(())
}

#[cfg(test)]
mod gates;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_store_that_cannot_keep_a_layer_is_named() {
        if !isolation::available() {
            return crate::test_support::skip("needs user namespaces");
        }
        let kernfs = Path::new("/proc/self");
        assert!(probe_in(kernfs).is_err());
        let gone = Path::new("/nonexistent");
        let said = isolation::probe_environment(gone, NAMESPACES).unwrap_err();
        assert!(said.starts_with("the store: "), "{said}");
    }
}
