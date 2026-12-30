//! Caches that several sandboxes share.
//!
//! Each is a directory of bailey's own, which appears beneath the home of every
//! sandbox whose policy names it. Whoever uses one holds its lock, so that it is
//! not emptied meanwhile.

use std::fs::{self, DirBuilder, File, OpenOptions};
use std::io;
use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};
use std::time::Duration;

use anyhow::Context as _;

use crate::backend::idmap::{OWNER, READER, Range, lend};
use crate::backend::random_suffix;
use crate::environment::usage;
use crate::policy::{Access, Policy};
use crate::registry::{self, check_name, flock, try_flock};
use crate::workspace::layer::size;
use crate::workspace::store::{make_private, state_dir};

/// The most that all caches may take when the policy does not say.
pub(crate) const DEFAULT_BYTES: u64 = 20 << 30;

/// How long a measurement of all caches is gone by.
const FRESH: Duration = Duration::from_secs(600);

/// A cache in the store.
#[derive(Debug)]
pub(crate) struct Cache {
    pub name: String,
    dir: PathBuf,
}

/// A cache that a sandbox shows for as long as `lock` is held.
#[derive(Debug)]
pub(crate) struct Shown {
    /// Its directory in the store.
    pub files: PathBuf,
    /// Where the target sees it.
    pub at: PathBuf,
    /// What the policy grants at that place.
    pub access: Access,
    pub lock: File,
}

/// Hold the caches that `policy` names, each made if it is not there, unless
/// all of them take more than they may.
pub(crate) fn hold(policy: &Policy) -> anyhow::Result<Vec<Shown>> {
    if policy.caches.is_empty() {
        return Ok(Vec::new());
    }
    let held = policy.caches.iter().map(|named| {
        let name = &named.name;
        let taken = Cache::prepare(name).and_then(|cache| {
            let lock = cache.lock()?;
            flock(&lock, libc::LOCK_SH)?;
            Ok((cache, lock))
        });
        let (cache, lock) = taken.with_context(|| {
            format!(
                "cannot use the shared cache `{name}`, which `bailey cache clear {name}` resets"
            )
        })?;
        Ok(Shown {
            files: cache.files(),
            at: named.at.clone(),
            access: Access::empty(),
            lock,
        })
    });
    let held = held.collect::<anyhow::Result<Vec<_>>>()?;
    let cap = policy.resources.cache_bytes.unwrap_or(DEFAULT_BYTES);
    if measured()? > cap {
        let used = measure()?;
        anyhow::ensure!(
            used <= cap,
            "the shared caches use {}, which is over their cap of {}. `bailey cache list` shows \
             each, `bailey cache clear NAME` empties one, and `[resources] caches` raises the cap",
            size(used),
            size(cap)
        );
    }
    Ok(held)
}

/// What all caches take, as it was measured a short while ago or is now.
fn measured() -> anyhow::Result<u64> {
    let note = prepare()?.join(NOTE);
    let recent = fs::metadata(&note)
        .and_then(|meta| meta.modified())
        .is_ok_and(|time| time.elapsed().is_ok_and(|age| age < FRESH));
    let noted = fs::read_to_string(&note)
        .ok()
        .and_then(|text| text.parse().ok());
    match noted.filter(|_| recent) {
        Some(bytes) => Ok(bytes),
        None => measure(),
    }
}

/// The file that notes what all caches took.
const NOTE: &str = ".measured";

/// Measure all caches, and note the sum.
fn measure() -> anyhow::Result<u64> {
    let mut sum = 0;
    for cache in all()? {
        sum += cache.measure()?;
    }
    let root = prepare()?;
    let fresh = root.join(format!("{NOTE}.{}", random_suffix()));
    fs::write(&fresh, sum.to_string())?;
    fs::rename(&fresh, root.join(NOTE))?;
    Ok(sum)
}

fn prepare() -> io::Result<PathBuf> {
    let root =
        root().ok_or_else(|| io::Error::other("neither XDG_STATE_HOME nor a home is known"))?;
    make_private(&root)?;
    Ok(root)
}

fn root() -> Option<PathBuf> {
    state_dir().map(|state| state.join("caches"))
}

/// Every cache, by name.
pub(crate) fn all() -> io::Result<Vec<Cache>> {
    let entries = match root().map(fs::read_dir) {
        None => return Ok(Vec::new()),
        Some(Err(error)) if error.kind() == io::ErrorKind::NotFound => return Ok(Vec::new()),
        Some(entries) => entries?,
    };
    let mut caches = Vec::new();
    for entry in entries {
        let entry = entry?;
        if let Ok(name) = entry.file_name().into_string()
            && check_name(&name).is_ok()
        {
            let dir = entry.path();
            caches.push(Cache { name, dir });
        }
    }
    caches.sort_by(|one, other| one.name.cmp(&other.name));
    Ok(caches)
}

impl Cache {
    fn prepare(name: &str) -> io::Result<Self> {
        let cache = Self {
            name: name.to_owned(),
            dir: prepare()?.join(name),
        };
        make_private(&cache.dir)?;
        cache.make_files()?;
        usage::open_own(&cache.files())?;
        Ok(cache)
    }

    /// The cache called `name`, if there is one.
    pub(crate) fn find(name: &str) -> anyhow::Result<Self> {
        let found = all()?.into_iter().find(|cache| cache.name == name);
        found.ok_or_else(|| anyhow::anyhow!("no cache is called `{name}`"))
    }

    fn files(&self) -> PathBuf {
        self.dir.join("files")
    }

    fn make_files(&self) -> io::Result<()> {
        match DirBuilder::new().mode(0o700).create(self.files()) {
            Err(error) if error.kind() != io::ErrorKind::AlreadyExists => Err(error),
            _ => Ok(()),
        }
    }

    fn lock(&self) -> io::Result<File> {
        OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW)
            .open(self.dir.join("lock"))
    }

    /// The bytes it takes on the disk. What only the ids of containers can read
    /// counts where the caller can have those ids.
    pub(crate) fn measure(&self) -> anyhow::Result<u64> {
        let files = self.files();
        if !files.try_exists()? {
            return Ok(0);
        }
        let measure = || Ok(usage::measure(&[&files])?);
        let range = container_ids(&files).filter(|_| Range::entered().is_none());
        lend(range, &READER, measure).or_else(|_| measure())
    }

    /// The runs that hold it, by the name `bailey ps` gives them.
    pub(crate) fn runs(&self) -> anyhow::Result<Vec<String>> {
        let inode = self.lock()?.metadata()?.ino().to_string();
        let locks = fs::read_to_string("/proc/locks")?;
        let holder = |line: &str| {
            let fields: Vec<&str> = line.split_whitespace().collect();
            let [_, "FLOCK", _, _, pid, file, ..] = fields[..] else {
                return None;
            };
            let is_this = file.rsplit(':').next() == Some(inode.as_str());
            is_this.then(|| pid.parse::<u32>().ok()).flatten()
        };
        let holders: Vec<u32> = locks.lines().filter_map(holder).collect();
        let runs = registry::list()?.into_iter();
        let runs = runs.filter(|run| holders.contains(&run.record.owner.pid));
        Ok(runs.map(|run| run.name).collect())
    }

    /// Delete all it holds. Returns whether nothing used it, without which it
    /// stays as it is.
    pub(crate) fn clear(&self) -> anyhow::Result<bool> {
        if !try_flock(&self.lock()?, libc::LOCK_EX)? {
            return Ok(false);
        }
        let files = self.files();
        lend(container_ids(&files), &OWNER, || {
            usage::erase(&files)?;
            Ok(0)
        })?;
        self.make_files()?;
        measure()?;
        Ok(true)
    }
}

/// The ids that the user's containers have, if something in `files` may belong to
/// one.
fn container_ids(files: &Path) -> Option<Range> {
    let has_others = usage::has_others(&[files]);
    has_others.then(|| Range::of_caller().ok()).flatten()
}

/// `path` as the user writes it, with `~` for their home.
pub(crate) fn beneath_home(path: &Path) -> String {
    let home = crate::backend::world::real_home();
    match home.and_then(|home| path.strip_prefix(home).ok().map(Path::to_path_buf)) {
        Some(rest) => format!("~/{}", rest.display()),
        None => path.display().to_string(),
    }
}

/// What a session that shows the caches of `policy` is told, or nothing.
pub(crate) fn announcement(policy: &Policy) -> Option<String> {
    let caches = policy.caches.iter();
    let caches: Vec<String> = caches
        .map(|cache| format!("{} at {}", cache.name, beneath_home(&cache.at)))
        .collect();
    (!caches.is_empty()).then(|| {
        format!(
            "shared caches: {}; every sandbox that names one can change what is in it",
            caches.join(", ")
        )
    })
}
