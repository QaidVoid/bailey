//! Where environments are kept, and the locks and the record of each.

use std::fmt;
use std::fs::{self, DirBuilder, File, OpenOptions};
use std::io::{self, Write};
use std::os::fd::AsFd;
use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::time::Duration;

use anyhow::Context;
use serde::{Deserialize, Deserializer, Serialize};

use super::live::Live;
use super::{owner, usage};
use crate::backend::idmap::{OWNER, Range, lend};
use crate::backend::pidfd::PidFd;
use crate::backend::random_suffix;
use crate::cli::flags::{GRANTS, NetworkArgs, PolicyArgs};
use crate::hooks::Hooks;
use crate::policy::Policy;
use crate::registry::{self, Process, check_name, flock, names_inode};
use crate::workspace::layer::ChangeSet;
use crate::workspace::part::Moments;
use crate::workspace::store::{State, make_private, state_dir, sync_directory};
use crate::workspace::tree::names;
use crate::workspace::{self, Baseline};

/// The record format this build reads and writes.
const VERSION: u32 = 1;

/// What the name of an environment that is being deleted starts with.
const REMOVED: &str = ".removed-";

/// The file that holds the [`Moments`] of the layer.
const MOMENTS: &str = "moments.json";

/// What is known about an environment.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(super) struct Record {
    pub version: u32,
    /// The project, as it was when the layer was last empty.
    pub baseline: Baseline,
    /// The profiles the command line named. A record from before there could be
    /// several holds one name.
    #[serde(alias = "profile", deserialize_with = "one_or_several")]
    pub profiles: Vec<String>,
    /// What the command line adds to the profile and the config files.
    #[serde(default)]
    pub flags: Flags,
    pub run: Run,
    /// Whether an apply of the layer stopped part way.
    pub apply: State,
    pub usage: Option<Usage>,
    pub launch: Option<Launch>,
    /// The ids beside the user's own that files of its storage may belong to,
    /// once it was started with them.
    #[serde(default)]
    pub range: Option<Range>,
    /// When it was last started, as filesystems note the time.
    #[serde(default)]
    pub period: Option<(i64, i64)>,
    /// What it left in the project it works on, when it is a live one.
    #[serde(default)]
    pub live: Live,
}

fn one_or_several<'de, D: Deserializer<'de>>(record: D) -> Result<Vec<String>, D::Error> {
    #[derive(Deserialize)]
    #[serde(untagged)]
    enum Names {
        One(String),
        Several(Vec<String>),
    }
    Ok(match Names::deserialize(record)? {
        Names::One(name) => vec![name],
        Names::Several(names) => names,
    })
}

/// What the command line asked of an environment, kept for each start.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct Flags {
    /// The config file that was named.
    #[serde(default)]
    pub config: Option<NamedConfig>,
    /// The grants, as a config layer above every file.
    pub grants: Option<String>,
    pub network: NetworkArgs,
    /// Whether container engines are to work in it.
    #[serde(default)]
    pub containers: bool,
    /// Whether the project is written itself, in place of a layer over it.
    #[serde(default)]
    pub live: bool,
}

/// A config file as it was when the user named it.
///
/// It applies without being trusted, so a later start does not read the file
/// again: what ran in the environment may have changed it since.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct NamedConfig {
    pub path: PathBuf,
    pub text: String,
}

impl Flags {
    pub(crate) fn of(args: PolicyArgs, containers: bool, live: bool) -> anyhow::Result<Self> {
        let config = args.config.map(|path| {
            let text = fs::read_to_string(&path)
                .with_context(|| format!("`{}` cannot be read", path.display()))?;
            let path = std::path::absolute(path)?;
            anyhow::Ok(NamedConfig { path, text })
        });
        Ok(Self {
            config: config.transpose()?,
            grants: args.quick_grants.layer()?,
            network: args.network,
            containers,
            live,
        })
    }

    /// The layers these flags describe, as `(label, toml)` pairs.
    pub(super) fn layers(&self) -> Vec<(&'static str, String)> {
        let grants = self.grants.clone().map(|text| (GRANTS, text));
        grants.into_iter().chain(self.network.layers()).collect()
    }
}

/// Whether an environment runs, as far as its record knows.
///
/// Only its lock says so for certain.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub(super) enum Run {
    Starting,
    Running(Holder),
    Stopped(Reason),
}

/// What the sessions of a running environment join.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(super) struct Holder {
    pub init: Process,
    /// The `cgroup.procs` of the environment's cgroup, when it has one.
    pub cgroup: Option<PathBuf>,
    /// The network every session has, as nested runs read it.
    pub network: String,
}

impl Holder {
    /// A handle to the holder, unless it is gone.
    pub(super) fn open(&self) -> Option<PidFd> {
        let init = PidFd::open(self.init.pid).ok()?;
        (Process::of(&init).ok()? == self.init).then_some(init)
    }
}

/// Why an environment is not running.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub(super) enum Reason {
    Created,
    Ended,
    Stopped,
    Abandoned,
    Failed,
    OverCap,
}

impl fmt::Display for Reason {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Created => "never started",
            Self::Ended => "its last process ended",
            Self::Stopped => "it was stopped",
            Self::Abandoned => "it ended without the process that kept it",
            Self::Failed => "it could not be started",
            Self::OverCap => "it was over its disk cap",
        })
    }
}

/// How much storage an environment used.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub(super) struct Usage {
    pub bytes: u64,
    /// When it was measured, since the Unix epoch.
    pub measured: Duration,
    /// The most it might be then.
    pub cap: u64,
}

/// What an environment was last started with, which every session of it gets.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(super) struct Launch {
    pub policy: Policy,
    pub hooks: Hooks,
    pub shell: PathBuf,
}

impl Record {
    /// Record that the storage was `bytes` just now.
    pub(super) fn measured(&mut self, bytes: u64) {
        self.usage = Some(Usage {
            bytes,
            measured: now(),
            cap: self.cap(),
        });
    }

    pub(super) fn cap(&self) -> u64 {
        self.launch
            .as_ref()
            .and_then(|launch| launch.policy.resources.disk_bytes)
            .unwrap_or(workspace::DEFAULT_STORAGE_BYTES)
    }

    fn period(&self) -> (i64, i64) {
        self.period.unwrap_or(self.baseline.started)
    }

    /// The paths of the project that the policy denies or keeps read-only.
    pub(super) fn denied(&self) -> Vec<PathBuf> {
        let kept = self.launch.iter().flat_map(|launch| {
            let policy = &launch.policy;
            policy.denied.iter().chain(&policy.read_only)
        });
        crate::workspace::within(&self.baseline.project, kept)
    }
}

/// A directory in the store.
#[derive(Debug, Clone)]
pub(super) struct Environment {
    pub name: String,
    dir: PathBuf,
}

impl Environment {
    /// Create an environment called `name` for the project of `baseline`.
    pub(super) fn create(
        name: &str,
        baseline: Baseline,
        profiles: Vec<String>,
        flags: Flags,
    ) -> anyhow::Result<Self> {
        check_name(name).map_err(|reason| anyhow::anyhow!("`{name}` cannot be used: {reason}"))?;
        let root = prepare()?;
        sweep();
        let made = Self {
            name: name.to_owned(),
            dir: root.join(name),
        };
        let incoming = Self {
            name: name.to_owned(),
            dir: root.join(format!(".incoming-{}", random_suffix())),
        };
        let written = incoming.fill(baseline, profiles, flags).and_then(|()| {
            if made.dir.symlink_metadata().is_ok() {
                return Err(io::ErrorKind::DirectoryNotEmpty.into());
            }
            fs::rename(&incoming.dir, &made.dir)
        });
        let Err(error) = written else {
            return Ok(made);
        };
        let _ = fs::remove_dir_all(&incoming.dir);
        if error.kind() == io::ErrorKind::DirectoryNotEmpty {
            anyhow::bail!("an environment called `{name}` already exists; choose another name");
        }
        anyhow::bail!("`{name}` could not be created: {error}")
    }

    fn fill(&self, baseline: Baseline, profiles: Vec<String>, flags: Flags) -> io::Result<()> {
        make_private(&self.dir)?;
        crate::backend::isolation::keeps_user_attributes(File::open(&self.dir)?.as_fd()).map_err(
            |error| {
                io::Error::other(format!(
                    "the filesystem of `{}` does not keep user extended attributes, which the \
                     project's layer needs: {error}",
                    self.dir.display()
                ))
            },
        )?;
        for lock in [Lock::Life, Lock::Entry, Lock::Start] {
            self.lock_options()
                .create_new(true)
                .open(self.lock_path(lock))?;
        }
        private_dir(&self.home())?;
        self.empty_tmp()?;
        self.make_layer(&baseline)?;
        self.write(&Record {
            version: VERSION,
            baseline,
            profiles,
            flags,
            run: Run::Stopped(Reason::Created),
            apply: State::Kept,
            usage: None,
            launch: None,
            range: None,
            period: None,
            live: Live::default(),
        })
    }

    /// Make an empty layer. It is there once all of it is.
    fn make_layer(&self, baseline: &Baseline) -> io::Result<()> {
        let mode = fs::metadata(&baseline.project)?.mode() & 0o1777;
        let next = self.dir.join("upper.next");
        usage::erase(&next)?;
        private_dir(&self.work())?;
        private_dir(&next)?;
        fs::set_permissions(&next, fs::Permissions::from_mode(mode))?;
        fs::rename(&next, self.upper())
    }

    /// The environment called `name`.
    pub(super) fn find(name: &str) -> anyhow::Result<Self> {
        let unknown = || anyhow::anyhow!("no environment is called `{name}`");
        check_name(name).map_err(|_| unknown())?;
        let dir = root().ok_or_else(unknown)?.join(name);
        if !dir.join("record.json").is_file() {
            return Err(unknown());
        }
        Ok(Self {
            name: name.to_owned(),
            dir,
        })
    }

    /// Every environment, by name.
    pub(super) fn all() -> io::Result<Vec<Self>> {
        let entries = match root().map(fs::read_dir) {
            None => return Ok(Vec::new()),
            Some(Err(error)) if error.kind() == io::ErrorKind::NotFound => return Ok(Vec::new()),
            Some(entries) => entries?,
        };
        let mut names = entries
            .map(|entry| entry.map(|entry| entry.file_name()))
            .collect::<io::Result<Vec<_>>>()?;
        names.sort();
        Ok(names
            .iter()
            .filter_map(|name| Self::find(name.to_str()?).ok())
            .collect())
    }

    /// Where the project's changes are.
    pub(super) fn upper(&self) -> PathBuf {
        self.dir.join("upper")
    }

    /// The directory overlayfs prepares changes in.
    pub(super) fn work(&self) -> PathBuf {
        self.dir.join("work")
    }

    /// What every session sees at `/tmp`.
    pub(super) fn tmp(&self) -> PathBuf {
        self.dir.join("tmp")
    }

    /// The home of every session.
    pub(super) fn home(&self) -> PathBuf {
        self.dir.join("home")
    }

    /// What was said while the environment was last started.
    pub(super) fn log(&self) -> PathBuf {
        self.dir.join("log")
    }

    fn lock_path(&self, lock: Lock) -> PathBuf {
        self.dir.join(match lock {
            Lock::Life => "lock",
            Lock::Entry => "entry",
            Lock::Start => "start",
        })
    }

    fn lock_options(&self) -> OpenOptions {
        let mut options = OpenOptions::new();
        options
            .read(true)
            .write(true)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW);
        options
    }

    /// Open a lock without taking it.
    pub(super) fn open(&self, lock: Lock) -> io::Result<File> {
        self.lock_options().open(self.lock_path(lock))
    }

    /// Take `lock` for this process alone, or return `None` when it is held.
    pub(super) fn try_take(&self, lock: Lock) -> io::Result<Option<File>> {
        let file = self.open(lock)?;
        if !try_flock(&file, libc::LOCK_EX)? {
            return Ok(None);
        }
        self.still_there(lock, file).map(Some)
    }

    /// Take `lock` for this process alone, waiting for it.
    pub(super) fn take(&self, lock: Lock) -> io::Result<File> {
        let file = self.open(lock)?;
        flock(&file, libc::LOCK_EX)?;
        self.still_there(lock, file)
    }

    /// Take `lock` beside others that share it, waiting for it.
    pub(super) fn share(&self, lock: Lock) -> io::Result<File> {
        let file = self.open(lock)?;
        flock(&file, libc::LOCK_SH)?;
        self.still_there(lock, file)
    }

    /// Return `file` if it still is the lock of the environment by this name.
    pub(super) fn still_there(&self, lock: Lock, file: File) -> io::Result<File> {
        if names_inode(&self.lock_path(lock), &file)? {
            return Ok(file);
        }
        Err(io::Error::other(format!(
            "the environment `{}` was removed meanwhile",
            self.name
        )))
    }

    /// Hold the environment while it is stopped, and set its record right if
    /// that still says it runs. Returns `None` while it is held elsewhere.
    pub(super) fn hold_stopped(&self) -> anyhow::Result<Option<(File, Record)>> {
        let Some(life) = self.try_take(Lock::Life)? else {
            return Ok(None);
        };
        let mut record = self.read()?;
        if !matches!(record.run, Run::Stopped(_)) {
            record.run = Run::Stopped(Reason::Abandoned);
            if let Err(error) = self.write(&record) {
                tell!("bailey: warning: {error}");
            }
        }
        Ok(Some((life, record)))
    }

    pub(super) fn read(&self) -> anyhow::Result<Record> {
        #[derive(Deserialize)]
        struct Versioned {
            version: u32,
        }

        let failed = |error: &dyn fmt::Display| {
            anyhow::anyhow!("the record of `{}` cannot be read: {error}", self.name)
        };
        let text = fs::read(self.dir.join("record.json")).map_err(|error| failed(&error))?;
        let Versioned { version } =
            serde_json::from_slice(&text).map_err(|error| failed(&error))?;
        if version != VERSION {
            return Err(failed(&format!(
                "it has version {version}, and this bailey reads {VERSION}"
            )));
        }
        serde_json::from_slice(&text).map_err(|error| failed(&error))
    }

    /// Replace the record. The caller holds [`Lock::Life`].
    pub(super) fn write(&self, record: &Record) -> io::Result<()> {
        self.publish("record.json", &serde_json::to_vec(record)?)
            .map_err(|error| {
                io::Error::new(
                    error.kind(),
                    format!("the record of `{}` cannot be written: {error}", self.name),
                )
            })
    }

    /// Put a file called `name` that holds `text` in the place of the last one.
    fn publish(&self, name: &str, text: &[u8]) -> io::Result<()> {
        let fresh = self.dir.join(format!(".{name}.{}", random_suffix()));
        let written = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&fresh)
            .and_then(|mut file| {
                file.write_all(text)?;
                file.sync_all()
            })
            .and_then(|()| fs::rename(&fresh, self.dir.join(name)))
            .and_then(|()| sync_directory(&self.dir));
        written.inspect_err(|_| {
            let _ = fs::remove_file(&fresh);
        })
    }

    /// Whether the layer was dropped and there is no new one yet.
    pub(super) fn is_dropped(&self) -> bool {
        let upper = self.upper().symlink_metadata();
        upper.is_err_and(|error| error.kind() == io::ErrorKind::NotFound)
    }

    /// Since when each path of the layer is based on the project, as far as
    /// that was noted.
    pub(super) fn moments(&self) -> io::Result<Moments> {
        match fs::read(self.dir.join(MOMENTS)) {
            Ok(text) => Ok(serde_json::from_slice(&text)?),
            Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(Moments::default()),
            Err(error) => Err(error),
        }
    }

    pub(super) fn write_moments(&self, moments: &Moments) -> io::Result<()> {
        self.publish(MOMENTS, &serde_json::to_vec(moments)?)
    }

    /// Note that what the sessions change from now on is based on the project
    /// as it is now. The caller holds [`Lock::Life`] and writes `record`.
    pub(super) fn begin_period(&self, record: &mut Record) -> io::Result<()> {
        let mut moments = self.moments()?;
        moments.renew(&usage::open_own(&self.upper())?, record.period())?;
        self.write_moments(&moments)?;
        record.period = Some(workspace::moment()?);
        Ok(())
    }

    /// What the layer, whose directory is `upper`, changes in the project.
    pub(super) fn pending(&self, record: &Record, upper: &File) -> io::Result<ChangeSet> {
        workspace::pending(
            &record.baseline,
            upper,
            &record.denied(),
            &self.moments()?,
            record.period(),
        )
    }

    /// Run `take` with an empty directory beside the layer, and delete that
    /// with all it holds then.
    pub(super) fn aside(&self, take: impl FnOnce(&File) -> io::Result<()>) -> io::Result<()> {
        let aside = self.dir.join("aside");
        usage::erase(&aside)?;
        private_dir(&aside)?;
        let taken = take(&File::open(&aside)?);
        taken.and(usage::erase(&aside))
    }

    /// The range of `record`, unless this host does not lend it and nothing in
    /// the storage needs it.
    pub(super) fn borrowed(&self, record: &Record) -> Option<Range> {
        let needed = || usage::has_others(&[&self.upper(), &self.home(), &self.tmp()]);
        record
            .range
            .filter(|range| range.probe().is_ok() || needed())
    }

    /// Where its storage is.
    pub(super) fn dir(&self) -> &Path {
        &self.dir
    }

    /// Drop what `/tmp` holds. The caller holds [`Lock::Life`].
    pub(super) fn empty_tmp(&self) -> io::Result<()> {
        usage::erase(&self.tmp())?;
        private_dir(&self.tmp())?;
        fs::set_permissions(self.tmp(), fs::Permissions::from_mode(0o1777))
    }

    /// Have a layer that holds nothing start from the project as it is now, so
    /// that what changed in the project before is no conflict. The caller holds
    /// [`Lock::Life`].
    pub(super) fn renew_layer(&self, record: &mut Record) -> io::Result<()> {
        let upper = usage::open_own(&self.upper())?;
        if record.apply != State::Kept || !names(&upper)?.is_empty() {
            return Ok(());
        }
        let changes = self.pending(record, &upper)?;
        if changes.differing().next().is_some() {
            return Ok(());
        }
        self.fresh_layer(record)
    }

    /// Have the layer hold nothing. What it held goes away at once, so that no
    /// part of it is left when this ends early.
    fn fresh_layer(&self, record: &mut Record) -> io::Result<()> {
        let project = &record.baseline.project;
        let baseline = Baseline::of(project).map_err(|error| {
            io::Error::new(error.kind(), format!("`{}`: {error}", project.display()))
        })?;
        let there = |done: io::Result<()>| match done {
            Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(()),
            done => done,
        };
        let aside = self.dir.join("aside");
        usage::erase(&aside)?;
        there(fs::rename(self.upper(), &aside))?;
        there(fs::remove_file(self.dir.join(MOMENTS)))?;
        usage::erase(&self.work())?;
        self.make_layer(&baseline)?;
        record.period = None;
        record.baseline = baseline;
        usage::erase(&aside)
    }

    /// Drop the project's changes, so that the layer starts from the project
    /// as it is now. The caller holds [`Lock::Life`].
    pub(super) fn empty_layer(&self, record: &mut Record) -> io::Result<()> {
        self.fresh_layer(record)?;
        self.settled(record)
    }

    /// Record that the layer is whole, and how much there is now.
    pub(super) fn settled(&self, record: &mut Record) -> io::Result<()> {
        record.apply = State::Kept;
        record.usage = None;
        if let Ok(bytes) = owner::measure(self, None) {
            record.measured(bytes);
        }
        self.write(record)
    }

    /// Delete everything the environment has. The caller holds [`Lock::Life`].
    pub(super) fn remove(self) -> io::Result<()> {
        let leaving = self
            .dir
            .with_file_name(format!("{REMOVED}{}", random_suffix()));
        fs::rename(&self.dir, &leaving)?;
        usage::erase(&leaving).map_err(|error| {
            let left = leaving.display();
            io::Error::new(
                error.kind(),
                format!("`{left}` could not be deleted: {error}"),
            )
        })?;
        sweep();
        Ok(())
    }
}

/// Delete what an unfinished removal left.
fn sweep() {
    for entry in root()
        .map(fs::read_dir)
        .into_iter()
        .flatten()
        .flatten()
        .flatten()
    {
        if entry
            .file_name()
            .as_encoded_bytes()
            .starts_with(REMOVED.as_bytes())
        {
            let dir = entry.path();
            if usage::erase(&dir).is_err() && Range::entered().is_none() {
                let _ = lend(Range::of_caller().ok(), &OWNER, || {
                    usage::erase(&dir)?;
                    Ok(0)
                });
            }
        }
    }
}

/// The locks of an environment.
#[derive(Debug, Clone, Copy)]
pub(super) enum Lock {
    /// Held for as long as anything of the environment runs.
    Life,
    /// Shared by whoever is about to join, and taken by the holder to leave.
    Entry,
    /// Held while the environment is being started.
    Start,
}

/// Apply `operation` to `file`, or return whether another holds it.
pub(super) fn try_flock(file: &File, operation: i32) -> io::Result<bool> {
    match flock(file, operation | libc::LOCK_NB) {
        Ok(()) => Ok(true),
        Err(error) if error.kind() == io::ErrorKind::WouldBlock => Ok(false),
        Err(error) => Err(error),
    }
}

/// Seconds since the Unix epoch, as a record keeps them.
fn now() -> Duration {
    Duration::from_secs(registry::unix_time(std::time::SystemTime::now()))
}

fn private_dir(path: &Path) -> io::Result<()> {
    DirBuilder::new().mode(0o700).create(path)
}

/// The directory environments are in, whether or not it exists.
pub(super) fn root() -> Option<PathBuf> {
    state_dir().map(|state| state.join("envs"))
}

/// Hold what every environment takes before it gives files of a project to the
/// user, and before one starts that may leave such files.
pub(super) fn lock_giving() -> io::Result<File> {
    let lock = OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(false)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW)
        .open(prepare()?.join(".giving"))?;
    flock(&lock, libc::LOCK_EX)?;
    Ok(lock)
}

fn prepare() -> io::Result<PathBuf> {
    let root =
        root().ok_or_else(|| io::Error::other("neither XDG_STATE_HOME nor a home is known"))?;
    make_private(&root)?;
    Ok(root)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_record_with_one_profile_is_read() {
        #[derive(Deserialize)]
        struct Named {
            #[serde(alias = "profile", deserialize_with = "one_or_several")]
            profiles: Vec<String>,
        }
        for (text, held) in [
            (r#"{"profile":"ai-agent"}"#, &["ai-agent"][..]),
            (r#"{"profiles":["rust","node"]}"#, &["rust", "node"]),
        ] {
            let named: Named = serde_json::from_str(text).unwrap();
            assert_eq!(named.profiles, held);
        }
    }

    #[test]
    fn a_policy_survives_being_recorded() {
        let resolved = crate::config::resolve_with_bases(
            &[(
                "test",
                r#"
[filesystem]
read = ["/usr"]
connect = ["/run/service.sock"]
deny = ["/usr/share/secret"]
[network]
egress_allow = [{ host = "example.com", port = 443 }]
[resources]
memory = "1GiB"
[env]
set = { KEY = "value" }
[hooks]
pre_launch = ["true"]
"#,
                crate::config::Origin::Explicit,
            )],
            Path::new("/bin/sh"),
            None,
            &[],
        )
        .unwrap();
        let launch = Launch {
            policy: resolved.policy,
            hooks: resolved.hooks,
            shell: "/bin/sh".into(),
        };
        let text = serde_json::to_vec(&launch).unwrap();
        assert_eq!(serde_json::from_slice::<Launch>(&text).unwrap(), launch);
        assert_eq!(launch.hooks.pre_launch, ["true"]);
    }
}
