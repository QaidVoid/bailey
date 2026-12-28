//! Cascading configuration discovery, merge, and resolution.
//!
//! Configuration is expressed in TOML across three layers of increasing
//! precedence:
//!
//! 1. a global config (`$XDG_CONFIG_HOME/bailey/config.toml`),
//! 2. zero or more per-directory `bailey.toml` files discovered by walking
//!    upward from the target, outermost first, and
//! 3. an optional explicit per-invocation config.
//!
//! Layers merge deterministically into a single [`Resolved`] value holding a
//! [`Policy`] and its [`Hooks`]. Filesystem and device grants accumulate
//! additively; a layer may clear accumulated filesystem grants with
//! `filesystem.reset = true`. A `filesystem.deny` entry retracts a grant of the
//! same path and records a denial, so that a path nested beneath a surviving
//! grant is still refused. Scalar settings from a later layer override earlier
//! ones.
//!
//! A per-directory file contributes only once the user has trusted it, since it
//! may have arrived with the code being confined. See [`crate::trust`].

mod merge;
mod read;
#[cfg(test)]
mod tests;
mod validate;
mod values;

pub(crate) use validate::check_http_broker;
pub use values::expand_flag_path;
pub(crate) use values::{expand_connect_entry, normalize_lexical};

use std::path::{Path, PathBuf};

use crate::config::merge::merge;
use crate::config::read::{
    discover, global_config_path, load_layer, load_verified_layer, parse_layer, target_dir,
};
use crate::config::values::absolute;
use crate::hooks::Hooks;
use crate::policy::Policy;
use crate::profiles;
use crate::trust::Rejected;

/// An error from discovering, parsing, or resolving configuration.
#[derive(Debug, thiserror::Error)]
pub enum ConfigError {
    /// A config file could not be read.
    #[error("failed to read config `{path}`: {source}")]
    Read {
        /// Path that could not be read.
        path: PathBuf,
        /// Underlying I/O error.
        #[source]
        source: std::io::Error,
    },
    /// A config file could not be parsed as TOML.
    #[error("failed to parse config `{path}`: {source}")]
    Parse {
        /// Path that failed to parse.
        path: PathBuf,
        /// Underlying parse error.
        #[source]
        source: toml::de::Error,
    },
    /// A config file contained an invalid value.
    #[error("invalid config `{path}`: {reason}")]
    Invalid {
        /// Path that contained the invalid value.
        path: PathBuf,
        /// Human-readable reason.
        reason: String,
    },
    /// A profile that was named cannot be used.
    #[error("{0}")]
    Profile(String),
    /// The policy grants what none may grant.
    #[error("{0}")]
    Refused(String),
    /// A single layer both granted and denied the same path.
    #[error("conflicting directives in `{path}` for `{target}`: {reason}")]
    Conflict {
        /// Path of the offending layer.
        path: PathBuf,
        /// The resource the directives disagree on.
        target: String,
        /// Human-readable reason.
        reason: String,
    },
}

/// A resolved policy together with its lifecycle hooks.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Resolved {
    /// The merged, deny-by-default policy.
    pub policy: Policy,
    /// The merged lifecycle hooks.
    pub hooks: Hooks,
    /// The profiles above the floor, lowest precedence first.
    pub profiles: Vec<String>,
}

/// Resolve the effective configuration for `target`.
///
/// `explicit` is an optional highest-precedence config path, typically supplied
/// on the command line. Missing config files are skipped; only files that exist
/// contribute to the result.
pub fn resolve(target: &Path, explicit: Option<&Path>) -> Result<Resolved, ConfigError> {
    resolve_with_bases(&[], target, explicit, &[])
}

/// Resolve configuration with `bases` applied as the lowest-precedence layers.
///
/// Each base is a `(label, toml, origin)` triple, typically the implicit
/// layers and a bundled or user profile. Bases are applied in order beneath
/// all discovered config, so user config always overrides them. The label names
/// the layer in error messages, and one that is an absolute path is the file it
/// came from, whose directory its relative paths start at. The origin decides which keys the layer may
/// carry, the same decision a discovered file's [`Origin`] makes.
///
/// `overrides` are `(label, toml)` pairs applied above everything, discovered
/// config included. They carry what a caller asked for on the command line,
/// which stands above every file for the same reason `explicit` is never
/// trust-gated: the user typed it, at the moment they typed it.
pub fn resolve_with_bases(
    bases: &[(&str, &str, Origin)],
    target: &Path,
    explicit: Option<&Path>,
    overrides: &[(&str, &str)],
) -> Result<Resolved, ConfigError> {
    let sources = discover(target, explicit);
    resolve_layers(bases, &[], target, &sources, overrides)
}

/// Resolve `bases`, the profiles, the files of `sources` and `overrides`, each
/// above the one before it.
///
/// `requested` are the profiles the caller named. Those that the files name come
/// beneath them, and one named twice counts once.
pub(crate) fn resolve_layers(
    bases: &[(&str, &str, Origin)],
    requested: &[String],
    target: &Path,
    sources: &[Source],
    overrides: &[(&str, &str)],
) -> Result<Resolved, ConfigError> {
    let base_dir = target_dir(target);
    let parse_base = |label: &str, text: &str, origin| {
        let file = Path::new(label);
        let base = file.parent().filter(|_| file.is_absolute());
        let layer = parse_layer(label, text, base.unwrap_or(&base_dir), origin)?;
        if !layer.raw.profiles.is_empty() {
            return Err(ConfigError::Invalid {
                path: layer.path,
                reason: "a profile cannot name other profiles; name them in a config file or \
                         with --profile"
                    .into(),
            });
        }
        Ok(layer)
    };
    let files = sources
        .iter()
        .filter(|source| source.applies())
        .map(load_verified_layer)
        .collect::<Result<Vec<_>, _>>()?;

    let mut layers = bases
        .iter()
        .map(|(label, text, origin)| parse_base(label, text, *origin))
        .collect::<Result<Vec<_>, _>>()?;
    let mut names: Vec<String> = Vec::new();
    let listed = files
        .iter()
        .flat_map(|file| file.raw.profiles.iter().map(|name| (name, file.origin)))
        .filter(|(name, _)| !requested.contains(name));
    let named = listed.chain(requested.iter().map(|name| (name, Origin::Profile)));
    for (name, origin) in named {
        if name == profiles::DEFAULT || names.contains(name) {
            continue;
        }
        let profile = profiles::layer(name).map_err(ConfigError::Profile)?;
        layers.push(parse_base(&profile.label, &profile.toml, origin)?);
        names.push(name.clone());
    }
    layers.extend(files);
    for (label, text) in overrides {
        layers.push(parse_layer(label, text, &base_dir, Origin::Explicit)?);
    }
    let resolved = merge(&layers)?;
    Ok(Resolved {
        profiles: names,
        ..resolved
    })
}

/// Resolve the file at `path` alone, as it applies where discovery finds it.
pub(crate) fn check(path: &Path) -> Result<Resolved, ConfigError> {
    let origin = if global_config_path().as_deref() == Some(&absolute(path)) {
        Origin::Global
    } else {
        Origin::WorkingDir
    };
    merge(&[load_layer(path, origin)?])
}

/// List the config layers that contribute to `target`, lowest precedence first.
/// Bundled profile bases are not included.
pub fn sources(target: &Path, explicit: Option<&Path>) -> Vec<Source> {
    discover(target, explicit)
}

/// Which discovery rule found a config layer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Origin {
    /// The global config.
    Global,
    /// Found walking up from the target executable's directory.
    Target,
    /// Found walking up from the working directory.
    WorkingDir,
    /// Named on the command line.
    Explicit,
    /// A profile: bundled, or one the caller named.
    Profile,
}

impl Origin {
    /// A short label for display.
    pub fn label(self) -> &'static str {
        match self {
            Origin::Global => "global",
            Origin::Target => "target",
            Origin::WorkingDir => "working dir",
            Origin::Explicit => "explicit",
            Origin::Profile => "profile",
        }
    }

    /// Whether a layer found this way may bind credentials or name an audit
    /// log. Only what the caller chose outright may: a file found by walking
    /// up the directory tree could have been written by anyone.
    pub fn may_hold_secrets(self) -> bool {
        matches!(self, Origin::Global | Origin::Explicit | Origin::Profile)
    }
}

/// A discovered config layer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Source {
    /// Path of the config file.
    pub path: PathBuf,
    /// How it was found.
    pub origin: Origin,
    /// Why this layer does not contribute, when it does not. A file the user
    /// supplied is never rejected; one found by an upward walk is, until it has
    /// been trusted.
    pub rejected: Option<Rejected>,
    /// The bytes the trust decision was made against, when the layer
    /// contributes. Applied rather than read again, so the policy is built from
    /// what was verified.
    verified: Option<Vec<u8>>,
}

impl Source {
    /// Whether this layer contributes to the resolved policy.
    pub fn applies(&self) -> bool {
        self.rejected.is_none()
    }

    /// Have the layer be `text`, whatever its file holds now.
    pub(crate) fn recorded(&mut self, text: &str) {
        self.verified = Some(text.as_bytes().to_vec());
    }
}
