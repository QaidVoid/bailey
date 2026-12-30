//! Bundled starting profiles.
//!
//! A profile is a named TOML config fragment. Bailey ships several, and a user
//! can write their own in `$XDG_CONFIG_HOME/bailey/profiles/<name>.toml`, which
//! is how a per-program policy becomes reusable across directories. The
//! [`UNTRUSTED`] profile is the safe deny-by-default floor applied to every run;
//! other profiles layer additively on top of it. Users extend a profile with
//! their own per-directory and per-game config.

use std::path::{Path, PathBuf};

/// What the label of a bundled profile begins with.
pub(crate) const BUNDLED: &str = "profile:";

/// The minimal deny-by-default base applied to every run.
pub const UNTRUSTED: &str = include_str!("profiles/untrusted.toml");

/// Additive profile for native Linux games (GPU, audio, display, fonts).
pub const NATIVE_GAME: &str = include_str!("profiles/native-game.toml");

/// Additive profile for a desktop application (display, audio, fonts).
pub const DESKTOP_APP: &str = include_str!("profiles/desktop-app.toml");

/// Additive profile for a coding agent: outbound HTTPS, beside a grant on its
/// project.
pub const AI_AGENT: &str = include_str!("profiles/ai-agent.toml");

/// Additive profile for a tool that only fetches over the network.
pub const NETWORK_CLIENT: &str = include_str!("profiles/network-client.toml");

/// Additive profile for the directory a command starts in, without a network.
pub const PROJECT: &str = include_str!("profiles/project.toml");

/// Additive profile for the Rust toolchain of the user.
pub const RUST: &str = include_str!("profiles/rust.toml");

/// Additive profile for the Node toolchain of the user.
pub const NODE: &str = include_str!("profiles/node.toml");

/// Additive profile for the Python toolchain of the user.
pub const PYTHON: &str = include_str!("profiles/python.toml");

/// Additive profile for the Go toolchain of the user.
pub const GO: &str = include_str!("profiles/go.toml");

/// Additive profile for the tools mise installed.
pub const MISE: &str = include_str!("profiles/mise.toml");

/// Additive profile for a browser under automation.
pub const BROWSER: &str = include_str!("profiles/browser.toml");

/// Additive profile for download caches that several sandboxes share.
pub const CACHES: &str = include_str!("profiles/caches.toml");

/// A bundled profile with its name and description.
pub struct Profile {
    /// The name used to select the profile.
    pub name: &'static str,
    /// A one-line description.
    pub description: &'static str,
    /// The profile's TOML source.
    pub toml: &'static str,
}

/// The name of the default base profile.
pub const DEFAULT: &str = "untrusted";

/// All bundled profiles.
pub const ALL: &[Profile] = &[
    Profile {
        name: "untrusted",
        description: "Minimal deny-by-default base: run a binary, nothing else",
        toml: UNTRUSTED,
    },
    Profile {
        name: "native-game",
        description: "Native Linux game: GPU including NVIDIA, audio, controllers, display, fonts",
        toml: NATIVE_GAME,
    },
    Profile {
        name: "desktop-app",
        description: "Desktop application: display, audio, fonts and icons, no controllers",
        toml: DESKTOP_APP,
    },
    Profile {
        name: "ai-agent",
        description: "A coding agent: outbound HTTPS, no home, no devices; grant its project beside it",
        toml: AI_AGENT,
    },
    Profile {
        name: "network-client",
        description: "A tool that only fetches: outbound TCP on 443 and the certificates for it",
        toml: NETWORK_CLIENT,
    },
    Profile {
        name: "project",
        description: "The directory a command starts in, readable and writable, and no network",
        toml: PROJECT,
    },
    Profile {
        name: "rust",
        description: "Rust from rustup, read-only and on PATH",
        toml: RUST,
    },
    Profile {
        name: "node",
        description: "Node from nvm, fnm, Volta or n, with pnpm, Yarn and Bun, read-only and on PATH",
        toml: NODE,
    },
    Profile {
        name: "python",
        description: "Python from pyenv or uv, with uv and Poetry, read-only and on PATH",
        toml: PYTHON,
    },
    Profile {
        name: "go",
        description: "Go from its installer or goenv, read-only and on PATH",
        toml: GO,
    },
    Profile {
        name: "mise",
        description: "The tools mise installed, read-only, in the versions a project names",
        toml: MISE,
    },
    Profile {
        name: "browser",
        description: "A browser that Playwright or Puppeteer controls; for `bailey env`",
        toml: BROWSER,
    },
    Profile {
        name: "caches",
        description: "Download caches shared by the projects that use this profile",
        toml: CACHES,
    },
];

/// Look up a bundled profile by name.
pub fn get(name: &str) -> Option<&'static Profile> {
    ALL.iter().find(|profile| profile.name == name)
}

/// Where a profile's rules came from.
pub enum Source {
    /// One of the profiles shipped with bailey.
    Bundled(&'static Profile),
    /// A file the user wrote.
    User {
        /// Where it lives.
        path: PathBuf,
        /// Its contents.
        toml: String,
    },
}

impl Source {
    /// The profile's rules.
    pub fn toml(&self) -> &str {
        match self {
            Source::Bundled(profile) => profile.toml,
            Source::User { toml, .. } => toml,
        }
    }
}

/// A config layer contributed by a profile.
#[derive(Debug)]
pub struct Layer {
    /// Where the layer came from, for error messages.
    pub label: String,
    /// The layer's rules.
    pub toml: String,
}

/// The directory user-written profiles live in.
pub fn user_dir() -> Option<PathBuf> {
    // Inside a sandbox, HOME is the private home the confined target writes
    // to, so a profile found there was planted by the thing being confined,
    // and one can claim targets and carry hooks of its own. The trust store
    // makes the same refusal.
    if crate::backend::world::inside_sandbox() {
        return None;
    }
    // A relative value resolves against the working directory, so a project
    // could supply the profiles a run is built from.
    if let Some(dir) = std::env::var_os("XDG_CONFIG_HOME")
        && !dir.is_empty()
        && Path::new(&dir).is_absolute()
    {
        return Some(Path::new(&dir).join("bailey").join("profiles"));
    }
    std::env::var_os("HOME").map(|home| Path::new(&home).join(".config/bailey/profiles"))
}

/// User-written profiles, by name, sorted.
///
/// A file whose name collides with a bundled profile is not listed: the bundled
/// one wins, so listing it would suggest otherwise.
pub fn user_profiles() -> Vec<(String, PathBuf)> {
    let Some(dir) = user_dir() else {
        return Vec::new();
    };
    let Ok(entries) = std::fs::read_dir(&dir) else {
        return Vec::new();
    };
    let mut found: Vec<(String, PathBuf)> = entries
        .flatten()
        .filter_map(|entry| {
            let path = entry.path();
            let name = path.file_stem()?.to_str()?.to_owned();
            if path.extension()? != "toml" || get(&name).is_some() {
                return None;
            }
            // A profile needs no trust record because you wrote it. That reasoning
            // fails the moment someone else can write it, and a profile claims
            // targets on its own, so an exposed one is worse than an exposed
            // `bailey.toml` rather than better.
            if let Some(exposure) = crate::trust::exposure_of(&path) {
                eprintln!(
                    "bailey: warning: ignoring profile `{}`: {}",
                    path.display(),
                    exposure.reason()
                );
                return None;
            }
            Some((name, path))
        })
        .collect();
    found.sort();
    found
}

/// The profile that claims `target`, if a user profile does.
///
/// A profile claims targets by listing them in `applies_to`, either by file name
/// or by absolute path. This is what makes a per-program policy reusable across
/// directories without an alias, and an explicit `--profile` always overrides it.
pub fn for_target(target: &Path) -> Result<Option<String>, String> {
    let name = target.file_name().and_then(|name| name.to_str());
    let mut claimed: Vec<String> = Vec::new();

    for (profile, path) in user_profiles() {
        let Ok(text) = std::fs::read_to_string(&path) else {
            continue;
        };
        let declared: Claims = match toml::from_str(&text) {
            Ok(claims) => claims,
            Err(err) => {
                // Silence here would be the worst outcome: the profile simply
                // stops applying, and the run is confined by something other
                // than what the user thinks they wrote.
                eprintln!(
                    "bailey: warning: ignoring profile `{}`: {err}",
                    path.display()
                );
                continue;
            }
        };
        let matches = declared.applies_to.iter().any(|claim| {
            if claim.contains('/') {
                std::path::absolute(claim).ok() == std::path::absolute(target).ok()
            } else {
                Some(claim.as_str()) == name
            }
        });
        if matches {
            claimed.push(profile);
        }
    }

    match claimed.len() {
        0 => Ok(None),
        1 => Ok(claimed.pop()),
        _ => Err(format!(
            "profiles {} all claim `{}`; give one `--profile` explicitly or narrow their `applies_to`",
            claimed.join(", "),
            target.display()
        )),
    }
}

/// Every program name claimed by a user profile, sorted and without repeats.
///
/// Only bare names are returned. A claim written as a path names one executable,
/// and a shell function of that name would apply to every program with the same
/// file name, which is the opposite of what the path was for.
pub fn claimed_names() -> Vec<String> {
    let mut names: Vec<String> = user_profiles()
        .into_iter()
        .filter_map(|(_, path)| std::fs::read_to_string(&path).ok())
        .filter_map(|text| toml::from_str::<Claims>(&text).ok())
        .flat_map(|claims| claims.applies_to)
        .filter(|claim| !claim.contains('/'))
        .collect();
    names.sort();
    names.dedup();
    names
}

#[derive(serde::Deserialize)]
struct Claims {
    #[serde(default)]
    applies_to: Vec<String>,
}

/// Find a profile by name, preferring the bundled ones.
///
/// Bundled names are reserved. A user file that shadows one is ignored with a
/// warning rather than silently replacing it, because `--profile untrusted`
/// meaning something other than the safe floor is not a surprise anyone wants.
pub fn source(name: &str) -> Result<Source, String> {
    if let Some(bundled) = get(name) {
        warn_if_shadowing(name);
        return Ok(Source::Bundled(bundled));
    }

    let Some(path) = user_path(name) else {
        return Err(unknown(name));
    };
    if let Some(exposure) = crate::trust::exposure_of(&path) {
        let mut message = format!(
            "refusing to use profile `{}`: {}",
            path.display(),
            exposure.reason()
        );
        if let Some(remedy) = exposure.remedy(&path) {
            message.push_str(&format!("; {remedy}"));
        }
        return Err(message);
    }
    let toml = std::fs::read_to_string(&path)
        .map_err(|err| format!("could not read profile `{}`: {err}", path.display()))?;
    Ok(Source::User { path, toml })
}

/// Report a user file that cannot take effect because the name is bundled.
fn warn_if_shadowing(name: &str) {
    if get(name).is_some() && user_path(name).is_some() {
        eprintln!(
            "bailey: warning: a profile named `{name}` is bundled with bailey, so \
             the file of that name in your profiles directory is ignored; rename \
             it to use it"
        );
    }
}

fn user_path(name: &str) -> Option<PathBuf> {
    if name.contains('/') || name.contains('\\') {
        return None;
    }
    let path = user_dir()?.join(format!("{name}.toml"));
    path.is_file().then_some(path)
}

fn unknown(name: &str) -> String {
    let mut message = format!("unknown profile `{name}`; bundled profiles are ");
    message.push_str(
        &ALL.iter()
            .map(|profile| profile.name)
            .collect::<Vec<_>>()
            .join(", "),
    );
    if let Some(dir) = user_dir() {
        message.push_str(&format!(
            ". Write your own as {}/{name}.toml",
            dir.display()
        ));
    }
    message
}

/// The layer that every run starts from, beneath any other profile.
pub fn floor() -> Layer {
    warn_if_shadowing(DEFAULT);
    Layer {
        label: format!("{BUNDLED}untrusted"),
        toml: UNTRUSTED.into(),
    }
}

/// The layer of the profile called `name`, or a message that says why it cannot
/// be used.
pub fn layer(name: &str) -> Result<Layer, String> {
    let source = source(name)?;
    let label = match &source {
        Source::Bundled(_) => format!("{BUNDLED}{name}"),
        Source::User { path, .. } => path.display().to_string(),
    };
    Ok(Layer {
        label,
        toml: source.toml().to_owned(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Resolve the profiles called `names` alone.
    fn resolve(names: &[&str]) -> crate::config::Resolved {
        let floor = floor();
        let names: Vec<String> = names.iter().map(|name| (*name).to_owned()).collect();
        crate::config::resolve_layers(
            &[(&floor.label, &floor.toml, crate::config::Origin::Profile)],
            &names,
            Path::new("/bin/true"),
            &[],
            &[],
        )
        .unwrap_or_else(|err| panic!("{names:?} do not resolve: {err}"))
    }

    #[test]
    fn every_bundled_profile_resolves() {
        let _env = crate::test_support::env_lock();
        for profile in ALL {
            resolve(&[profile.name]);
        }
    }

    /// The files a login is kept in, which no bundled profile may show a target.
    #[test]
    fn no_bundled_profile_grants_a_credential() {
        let _env = crate::test_support::env_lock();
        let before = std::env::var_os("HOME");
        unsafe { std::env::set_var("HOME", "/home/somebody") };
        let logins = [
            ".cargo/config.toml",
            ".cargo/credentials.toml",
            ".config/mise/config.toml",
            ".config/pip/pip.conf",
            ".config/pypoetry/auth.toml",
            ".docker/config.json",
            ".npmrc",
            ".pypirc",
            ".ssh/id_ed25519",
        ];
        for profile in ALL {
            for rule in resolve(&[profile.name]).policy.filesystem {
                let path = &rule.path;
                assert!(
                    !crate::reconcile::never_generated(path),
                    "`{}` grants {}",
                    profile.name,
                    path.display()
                );
                for login in logins {
                    let login = Path::new("/home/somebody").join(login);
                    assert!(
                        !login.starts_with(path),
                        "`{}` grants {}",
                        profile.name,
                        login.display()
                    );
                }
            }
        }
        match before {
            Some(home) => unsafe { std::env::set_var("HOME", home) },
            None => unsafe { std::env::remove_var("HOME") },
        }
    }

    #[test]
    fn only_the_profile_for_it_shares_caches() {
        for profile in ALL {
            let layer: toml::Table = profile.toml.parse().unwrap();
            let shares = layer.contains_key("caches");
            assert_eq!(shares, profile.name == "caches", "{}", profile.name);
            if shares {
                assert_eq!(layer.keys().collect::<Vec<_>>(), ["caches", "env"]);
            }
        }
    }

    #[test]
    fn profiles_add_up_and_one_given_twice_counts_once() {
        let _env = crate::test_support::env_lock();
        let both = resolve(&[
            "network-client",
            "untrusted",
            "desktop-app",
            "network-client",
        ]);
        assert_eq!(both.profiles, ["network-client", "desktop-app"]);
        let fetches = resolve(&["network-client"]).policy;
        assert_eq!(both.policy.network.egress, fetches.network.egress);
        let shows = resolve(&["desktop-app"]).policy;
        for rule in fetches.filesystem.iter().chain(&shows.filesystem) {
            let held = |held: &crate::policy::FsRule| {
                held.path == rule.path && held.access.contains(rule.access)
            };
            assert!(both.policy.filesystem.iter().any(held), "{rule:?}");
        }
    }

    /// The profile is named for a job that requires reaching an API. One that
    /// denied the network would be a trap: every agent would fail to connect,
    /// from the profile meant for agents.
    #[test]
    fn the_agent_profile_can_reach_its_api() {
        let _env = crate::test_support::env_lock();
        let resolved = resolve(&["ai-agent"]);

        assert!(
            matches!(&resolved.policy.network.egress, crate::policy::Egress::Allow(rules)
                if rules.iter().any(|rule| rule.port == Some(443))),
            "the agent profile must allow the API it needs"
        );

        let home = std::env::var("HOME").unwrap();
        assert!(
            !resolved
                .policy
                .filesystem
                .iter()
                .any(|rule| rule.path.starts_with(&home)),
            "and still not reach the home directory"
        );
    }

    #[test]
    fn an_unknown_profile_names_the_alternatives() {
        let err = layer("no-such-profile").unwrap_err();
        assert!(err.contains("untrusted"), "{err}");
        assert!(err.contains("profiles"), "{err}");
    }

    #[test]
    fn a_user_profile_is_found_and_layered() {
        let _env = crate::test_support::env_lock();
        let dir = tempfile::tempdir().unwrap();
        let profiles = dir.path().join("bailey/profiles");
        std::fs::create_dir_all(&profiles).unwrap();
        std::fs::write(
            profiles.join("mine.toml"),
            "[filesystem]\nread = [\"/opt/mine\"]\n",
        )
        .unwrap();
        unsafe { std::env::set_var("XDG_CONFIG_HOME", dir.path()) };

        let layer = layer("mine").expect("a user profile");
        assert!(layer.toml.contains("/opt/mine"));
        assert!(layer.label.ends_with("mine.toml"));

        assert!(user_profiles().iter().any(|(name, _)| name == "mine"));
        unsafe { std::env::remove_var("XDG_CONFIG_HOME") };
    }
}
