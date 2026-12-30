//! Finding the layers, and reading each as it is written.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};

use serde::Deserialize;

use crate::config::values::absolute;
use crate::config::{ConfigError, Origin, Source};
use crate::policy::{OnExit, Storage};
use crate::profiles;
use crate::trust::Store;

/// Filename of a per-directory config layer.
pub(super) const CONFIG_NAME: &str = "bailey.toml";

/// A parsed config layer paired with the directory its relative paths resolve
/// against.
pub(super) struct Layer {
    pub(super) path: PathBuf,
    pub(super) base: PathBuf,
    /// How this layer was found, which decides whether it may bind
    /// credentials or name an audit log.
    pub(super) origin: Origin,
    pub(super) raw: RawLayer,
}

impl Layer {
    /// Whether it is a profile that comes with bailey. Its denials take back
    /// parts of its own grants, and both name the same optional variables.
    pub(super) fn is_bundled(&self) -> bool {
        self.path.to_string_lossy().starts_with(profiles::BUNDLED)
    }
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct RawLayer {
    /// The profiles a config file adds beneath itself.
    #[serde(default)]
    pub(super) profiles: Vec<String>,
    #[serde(default)]
    pub(super) filesystem: RawFs,
    pub(super) network: Option<RawNetwork>,
    #[serde(default)]
    pub(super) device: Vec<RawDevice>,
    pub(super) resources: Option<RawResources>,
    #[serde(default)]
    pub(super) workspace: RawWorkspace,
    pub(super) hooks: Option<RawHooks>,
    pub(super) env: Option<RawEnv>,
    pub(super) home: Option<String>,
    /// The shared caches, each with its place or `false` to drop it.
    #[serde(default)]
    pub(super) caches: BTreeMap<String, RawCache>,
    #[serde(default)]
    pub(super) fuse: Vec<RawFuse>,
    /// The self-serve FUSE switch. A top-level key, since [[fuse]] owns the
    /// table name for its entries.
    #[serde(default)]
    pub(super) self_fuse: Option<bool>,
    #[serde(default)]
    pub(super) socket: Vec<RawSocket>,
    #[serde(default)]
    pub(super) forward: Vec<RawForward>,
    /// HTTP-level rules for the built-in egress broker.
    #[serde(default)]
    pub(super) http: RawHttp,
    /// Which targets a profile claims. Parsed only so that a profile carrying
    /// the key is still a valid config layer; the value is read by
    /// `profiles::for_target`, from the file rather than from here.
    #[serde(default)]
    #[allow(dead_code)]
    applies_to: Vec<String>,
}

/// An entry of the `[caches]` table.
#[derive(Debug, Clone, Deserialize)]
#[serde(untagged)]
pub(super) enum RawCache {
    Named(bool),
    At(String),
}

/// The `[http]` table: interception, rules, credential bindings and the audit
/// log for the built-in egress broker.
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct RawHttp {
    /// Hosts the broker intercepts: exact names or `*.suffix`.
    #[serde(default)]
    pub(super) intercept: Vec<String>,
    #[serde(default)]
    pub(super) allow: Vec<RawHttpRule>,
    #[serde(default)]
    pub(super) deny: Vec<RawHttpRule>,
    #[serde(default)]
    pub(super) credential: Vec<RawCredential>,
    /// The append-only JSONL audit log. Caller's own config only, which
    /// resolution enforces rather than the parser.
    pub(super) log: Option<String>,
}

/// One `[[http.allow]]` or `[[http.deny]]` entry.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct RawHttpRule {
    pub(super) host: String,
    pub(super) port: Option<u16>,
    #[serde(default)]
    pub(super) methods: Vec<String>,
    pub(super) path: Option<String>,
}

/// One `[[http.credential]]` entry.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct RawCredential {
    pub(super) host: String,
    /// `bearer`, or `header:NAME` naming the header the value goes in.
    pub(super) auth: String,
    /// `env:NAME`, `file:PATH` or `fd:N`.
    pub(super) source: String,
}

/// One FUSE mount bailey performs itself, placed at `at` for the target.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct RawFuse {
    /// Shell command that performs the mount, run as the caller with
    /// `BAILEY_MOUNTPOINT` naming the host directory to mount onto.
    pub(super) mount: String,
    /// Where the mount appears to the target.
    pub(super) at: String,
}

/// One desktop service socket relayed into the sandbox.
///
/// Either a named `service` or an explicit `host` and `at`, never both: a
/// service's paths are chosen by bailey, and a custom socket's are chosen by
/// the config.
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct RawSocket {
    /// A named service: `wayland`, `x11`, `pulse`, or `dbus`.
    pub(super) service: Option<String>,
    /// The host socket to relay, when naming a custom one.
    pub(super) host: Option<String>,
    /// Where the target sees it, when naming a custom one. Defaults to the
    /// host path, since a custom socket usually keeps its own name.
    pub(super) at: Option<String>,
}

/// One host TCP port the target may reach on loopback.
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct RawForward {
    /// The port the target dials inside the sandbox.
    pub(super) port: u16,
    /// The host port the connection lands on. Defaults to `port`.
    pub(super) host_port: Option<u16>,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct RawEnv {
    #[serde(default)]
    pub(super) reset: bool,
    #[serde(default)]
    pub(super) pass: Vec<String>,
    #[serde(default)]
    pub(super) deny: Vec<String>,
    #[serde(default)]
    pub(super) set: BTreeMap<String, String>,
    /// Directories to look programs up in before the usual ones.
    #[serde(default)]
    pub(super) path: Vec<String>,
}

/// One entry in a grant list.
///
/// Written as a plain path, or as a table naming where the path should appear
/// to the target: `{ path = "/srv/project", at = "/workspace" }`.
#[derive(Debug, Clone, Deserialize)]
#[serde(untagged)]
pub(super) enum RawGrant {
    Path(String),
    Relocated { path: String, at: String },
}

impl RawGrant {
    pub(super) fn path(&self) -> &str {
        match self {
            RawGrant::Path(path) => path,
            RawGrant::Relocated { path, .. } => path,
        }
    }

    pub(super) fn at(&self) -> Option<&str> {
        match self {
            RawGrant::Path(_) => None,
            RawGrant::Relocated { at, .. } => Some(at),
        }
    }
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct RawFs {
    #[serde(default)]
    pub(super) reset: bool,
    #[serde(default)]
    pub(super) read: Vec<RawGrant>,
    #[serde(default)]
    pub(super) write: Vec<RawGrant>,
    #[serde(default)]
    pub(super) execute: Vec<RawGrant>,
    /// Pathname UNIX sockets, or literal directories of them, the target may
    /// connect to. Expanded more strictly than the other grants, because a
    /// widened result here is a door into another program.
    #[serde(default)]
    pub(super) connect: Vec<String>,
    #[serde(default)]
    pub(super) deny: Vec<String>,
    #[serde(default)]
    pub(super) read_only: Vec<String>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct RawNetwork {
    pub(super) egress: Option<String>,
    #[serde(default)]
    pub(super) egress_allow: Vec<RawEgressRule>,
    #[serde(default)]
    pub(super) egress_deny: Vec<RawDenyRule>,
    /// Whether the run may ask DNS questions: auto, allow, or deny.
    pub(super) dns: Option<String>,
    /// How a run with allowed egress picks its namespace.
    pub(super) mode: Option<String>,
    /// The egress broker a run is held to, as `ADDR:PORT`.
    pub(super) broker: Option<String>,
    #[serde(default)]
    pub(super) bind_ports: Vec<u16>,
    #[serde(default)]
    pub(super) publish_ports: Vec<u16>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct RawEgressRule {
    pub(super) host: String,
    pub(super) port: Option<u16>,
    /// `tcp` or `udp`, defaulting to `tcp`.
    pub(super) protocol: Option<String>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct RawDenyRule {
    pub(super) host: String,
    pub(super) port: Option<u16>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct RawDevice {
    pub(super) path: String,
    pub(super) access: String,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct RawResources {
    pub(super) memory: Option<String>,
    pub(super) address_space: Option<String>,
    pub(super) pids_max: Option<u64>,
    pub(super) open_files: Option<u64>,
    pub(super) cpu_percent: Option<u32>,
    pub(super) file_max: Option<String>,
    pub(super) tmp_size: Option<String>,
    pub(super) shm_size: Option<String>,
    pub(super) tmp_dir: Option<String>,
    pub(super) disk: Option<String>,
    pub(super) caches: Option<String>,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct RawWorkspace {
    pub(super) overlay: Option<String>,
    pub(super) on_exit: Option<OnExit>,
    pub(super) storage: Option<Storage>,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct RawHooks {
    /// Retracts every hook a lower layer contributed, before this layer's
    /// own are added.
    #[serde(default)]
    pub(super) reset: bool,
    #[serde(default)]
    pub(super) pre_launch: Vec<String>,
    #[serde(default)]
    pub(super) post_exit: Vec<String>,
    /// Accepted so an existing config gets an explanation rather than a parse
    /// error. The hook was removed because nothing could ever trigger it.
    #[serde(default)]
    pub(super) on_violation: Vec<String>,
}

/// Discover the config layers for `target`, lowest precedence first.
///
/// Per-directory files are collected by walking up from both the target's
/// directory and the working directory, because the target's directory alone is
/// useless when the target is an interpreter under a system path. The union is
/// ordered by path depth so that a more specific directory always wins, and a
/// file found by both walks contributes once.
///
/// A file found by a walk arrived with whatever is in that directory, so it
/// carries the trust decision the user made about it, and contributes nothing
/// until they have made one. The global config and an explicit `--config` are
/// the user's own, and need no record.
pub(super) fn discover(target: &Path, explicit: Option<&Path>) -> Vec<Source> {
    let mut sources = Vec::new();

    // Inside a sandbox, HOME is the private home the confined target writes
    // to, so a config found there was planted by the thing being confined.
    // Its hooks would run here, as the caller, before any confinement exists.
    // The trust store makes the same refusal.
    let global = if crate::backend::world::inside_sandbox() {
        None
    } else {
        global_config_path().filter(|global| global.is_file())
    };
    if let Some(global) = global {
        // No trust record is needed for a file in your own config directory,
        // but that argument is about who wrote it, and says nothing about who
        // can write it now. The exposure check refuses one the caller does
        // not own, or that anyone else can write.
        let rejected = crate::trust::exposure_of(&global);
        sources.push(Source {
            path: global,
            origin: Origin::Global,
            rejected,
            verified: None,
        });
    }

    let mut walked: Vec<(usize, u8, PathBuf, Origin)> = Vec::new();
    let mut chains = vec![(target_dir(target), Origin::Target)];
    if let Ok(cwd) = std::env::current_dir() {
        chains.push((cwd, Origin::WorkingDir));
    }
    for (start, origin) in chains {
        // Later chains win ties at equal depth.
        let tiebreak = u8::from(origin == Origin::WorkingDir);
        for dir in start.ancestors() {
            let candidate = dir.join(CONFIG_NAME);
            if candidate.is_file() {
                walked.push((dir.components().count(), tiebreak, candidate, origin));
            }
        }
    }
    walked.sort_by_key(|entry| (entry.0, entry.1));

    let mut seen = BTreeSet::new();
    let mut store = None;
    for (_, _, path, origin) in walked {
        if seen.insert(path.clone()) {
            let store = store.get_or_insert_with(Store::load);
            let (rejected, verified) = store.check_read(&path);
            let verified = rejected.is_none().then_some(verified);
            sources.push(Source {
                path,
                origin,
                rejected,
                verified,
            });
        }
    }

    if let Some(explicit) = explicit {
        let explicit = absolute(explicit);
        let named = file_identity(&explicit);
        sources.retain(|source| {
            source.path != explicit && (named.is_none() || file_identity(&source.path) != named)
        });
        sources.push(Source {
            path: explicit,
            origin: Origin::Explicit,
            rejected: None,
            verified: None,
        });
    }

    sources
}

/// The device and inode of the file at `path`, which has them under any name.
fn file_identity(path: &Path) -> Option<(u64, u64)> {
    use std::os::unix::fs::MetadataExt;

    let meta = std::fs::metadata(path).ok()?;
    Some((meta.dev(), meta.ino()))
}

pub(super) fn parse_layer(
    label: &str,
    text: &str,
    base: &Path,
    origin: Origin,
) -> Result<Layer, ConfigError> {
    let path = PathBuf::from(label);
    let raw: RawLayer = toml::from_str(text).map_err(|source| ConfigError::Parse {
        path: path.clone(),
        source,
    })?;
    Ok(Layer {
        path,
        base: base.to_path_buf(),
        origin,
        raw,
    })
}

/// Parse a discovered layer from the bytes its trust decision was made against.
///
/// A file the user supplied on the command line was never trust-checked, so it
/// has no verified bytes and is read here instead.
pub(super) fn load_verified_layer(source: &Source) -> Result<Layer, ConfigError> {
    match &source.verified {
        Some(bytes) => parse_layer_bytes(&source.path, bytes, source.origin),
        None => load_layer(&source.path, source.origin),
    }
}

/// Parse `text` as a layer attributed to `path`.
pub(super) fn parse_layer_bytes(
    path: &Path,
    text: &[u8],
    origin: Origin,
) -> Result<Layer, ConfigError> {
    let text = String::from_utf8_lossy(text);
    let raw: RawLayer = toml::from_str(&text).map_err(|source| ConfigError::Parse {
        path: path.to_path_buf(),
        source,
    })?;
    let base = path
        .parent()
        .map(Path::to_path_buf)
        .unwrap_or_else(|| PathBuf::from("/"));
    Ok(Layer {
        path: path.to_path_buf(),
        base,
        origin,
        raw,
    })
}

pub(super) fn load_layer(path: &Path, origin: Origin) -> Result<Layer, ConfigError> {
    let path = absolute(path);
    let text = fs::read_to_string(&path).map_err(|source| ConfigError::Read {
        path: path.clone(),
        source,
    })?;
    let raw: RawLayer = toml::from_str(&text).map_err(|source| ConfigError::Parse {
        path: path.clone(),
        source,
    })?;
    let base = path
        .parent()
        .map(Path::to_path_buf)
        .unwrap_or_else(|| PathBuf::from("/"));
    Ok(Layer {
        path,
        base,
        origin,
        raw,
    })
}

pub(super) fn target_dir(target: &Path) -> PathBuf {
    let target = absolute(target);
    target
        .parent()
        .map(Path::to_path_buf)
        .unwrap_or_else(|| PathBuf::from("/"))
}

/// Where the global config lives, or `None` when the environment names no
/// directory bailey is willing to read it from.
///
/// A relative value is refused rather than resolved: it would be read from the
/// working directory, so the project a run is launched from would supply a
/// layer discovery applies with no trust record. `$XDG_CONFIG_HOME` is ignored
/// rather than treated as unset, per the XDG spec, so a relative value names no
/// global config at all instead of falling back to `$HOME/.config`.
pub(super) fn global_config_path() -> Option<PathBuf> {
    if let Some(xdg) = std::env::var_os("XDG_CONFIG_HOME")
        && !xdg.is_empty()
    {
        let dir = Path::new(&xdg);
        if !dir.is_absolute() {
            eprintln!(
                "bailey: warning: ignoring a relative XDG_CONFIG_HOME `{}`: a relative \
                 path would be read from the working directory, which the project being \
                 run controls",
                dir.display()
            );
            return None;
        }
        return Some(dir.join("bailey").join("config.toml"));
    }
    let home = std::env::var_os("HOME")?;
    if !Path::new(&home).is_absolute() {
        eprintln!(
            "bailey: warning: ignoring a relative HOME `{}`: a relative path would be \
             read from the working directory, which the project being run controls",
            Path::new(&home).display()
        );
        return None;
    }
    Some(
        Path::new(&home)
            .join(".config")
            .join("bailey")
            .join("config.toml"),
    )
}
