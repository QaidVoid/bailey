//! Shell integration.
//!
//! A hook cannot confine the shell it runs in: Landlock restricts a process for
//! its lifetime, and by the time a shell can run anything it already exists with
//! the authority it was given. What a hook can do is notice that a directory has
//! a policy, say so, and start a confined shell when asked.
//!
//! The logic lives here rather than in the emitted snippets, which are shims
//! that act on what [`notice`] returns. Discovery, trust, and wording would
//! otherwise be written once per shell dialect and drift apart.

use std::path::{Path, PathBuf};

use crate::backend::world;
use crate::environment;
use crate::profiles;
use crate::trust::{Rejected, Store};
use crate::workspace::layer::shown;

/// Filename the hook looks for in the directory just entered.
const CONFIG_NAME: &str = "bailey.toml";

/// A shell the integration has been exercised on.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Shell {
    /// fish.
    Fish,
    /// bash.
    Bash,
    /// zsh.
    Zsh,
}

/// A confined shell that works in a project.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Entry {
    /// `bailey shell`, under a config the user trusted.
    Shell,
    /// A session of the environment of this name.
    Environment(String),
}

impl Entry {
    /// The words after `bailey` that start it.
    pub fn command(&self) -> String {
        match self {
            Entry::Shell => "shell".into(),
            Entry::Environment(name) => format!("env enter --quiet {name}"),
        }
    }
}

/// What the hook has to say about a project.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Notice {
    /// The directory it is about. The hook says it once for all beneath.
    pub project: PathBuf,
    /// What a hook may start there, unless something keeps it from applying.
    pub entry: Option<Entry>,
    /// The line to print.
    pub message: String,
}

impl Notice {
    /// The machine-readable form the snippets consume: a state, the project, the
    /// command that enters it and the message, with a tab between them.
    pub fn porcelain(&self) -> String {
        let state = if self.entry.is_some() {
            "ready"
        } else {
            "info"
        };
        let project = self.project.to_string_lossy();
        let command = self.entry.as_ref().map(Entry::command);
        format!(
            "{state}\t{}\t{}\t{}",
            project.escape_debug(),
            command.unwrap_or_else(|| "-".into()),
            self.message
        )
    }
}

/// What to say about the project the shell is in.
///
/// That is the nearest directory, up to the home, that has an environment or a
/// config. The environment is preferred, because the changes made in it are held
/// back.
pub fn notice() -> Option<Notice> {
    if std::env::var_os("BAILEY_HOOK").is_some_and(|hook| hook == "off") {
        return None;
    }
    let cwd = std::env::current_dir().ok()?;

    // Inside a confined shell there is nothing to offer: the policy was fixed
    // when the shell started and a second one could only narrow it. The one
    // thing worth saying is that the ground has moved.
    if world::inside_sandbox() {
        return left_the_policy_directory(&cwd);
    }

    let home = world::real_home().and_then(|home| home.canonicalize().ok());
    let environments = environment::projects().unwrap_or_default();
    let above = cwd
        .ancestors()
        .skip(1)
        .take_while(|dir| home.as_deref() != Some(dir));
    std::iter::once(cwd.as_path())
        .chain(above)
        .enumerate()
        .find_map(|(depth, dir)| {
            about_environments(&environments, dir, depth).or_else(|| about_config(dir, depth))
        })
}

/// How a message calls the project that is `depth` directories up.
fn called(project: &Path, depth: usize) -> String {
    if depth == 0 {
        "this directory".into()
    } else {
        shown(project).to_string()
    }
}

fn about_environments(
    environments: &[(String, PathBuf)],
    project: &Path,
    depth: usize,
) -> Option<Notice> {
    let names: Vec<&str> = environments
        .iter()
        .filter(|(_, dir)| dir == project)
        .map(|(name, _)| name.as_str())
        .collect();
    let here = called(project, depth);
    let (entry, message) = match names.as_slice() {
        [] => return None,
        [name] => (
            Some(Entry::Environment((*name).to_owned())),
            format!("bailey: {here} has the environment `{name}`; `bailey env enter` works in it"),
        ),
        several => (
            None,
            format!(
                "bailey: {here} has several environments; enter one of them with \
                 `bailey env enter NAME`: {}",
                several.join(", ")
            ),
        ),
    };
    Some(Notice {
        project: project.to_path_buf(),
        entry,
        message,
    })
}

fn about_config(project: &Path, depth: usize) -> Option<Notice> {
    let config = project.join(CONFIG_NAME);
    if !config.is_file() {
        return None;
    }
    let here = called(project, depth);
    let typed = if depth == 0 {
        format!("./{CONFIG_NAME}")
    } else {
        format!("{}{CONFIG_NAME}", "../".repeat(depth))
    };
    let (entry, message) = match Store::load().check(&config) {
        None => (
            Some(Entry::Shell),
            format!("bailey: {here} has a policy; `bailey shell` works under it"),
        ),
        Some(Rejected::Untrusted) => (
            None,
            format!(
                "bailey: {here} has a policy you have not accepted; review it, \
                 then: bailey trust {typed}"
            ),
        ),
        Some(Rejected::Changed) => (
            None,
            format!(
                "bailey: the policy of {here} changed since you accepted it; review \
                 it, then: bailey trust {typed}"
            ),
        ),
        Some(other) => (
            None,
            format!(
                "bailey: {here} has a policy that will not apply: {}",
                other.reason()
            ),
        ),
    };
    Some(Notice {
        project: project.to_path_buf(),
        entry,
        message,
    })
}

/// Report a working directory that has left the one the policy was resolved for.
///
/// The policy does not follow a `cd`. Without this, moving to another project
/// inside a confined shell produces failures that look like a broken tool.
fn left_the_policy_directory(cwd: &Path) -> Option<Notice> {
    let dir = PathBuf::from(std::env::var_os("BAILEY_SANDBOX_DIR")?);
    if cwd.starts_with(&dir) {
        return None;
    }
    let message = format!(
        "bailey: this shell is confined to {}, so the policy does not cover the \
         directory you are now in",
        shown(&dir)
    );
    Some(Notice {
        project: dir,
        entry: None,
        message,
    })
}

/// What the hook does on arriving in a project.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum Arrival {
    /// Say what is there.
    #[default]
    Tell,
    /// Ask whether to enter a confined shell.
    Ask,
    /// Enter it.
    Enter,
}

/// The integration code for `shell`.
///
/// Anything but [`Arrival::Tell`] is opt-in, and so is `wrap`, which adds a
/// function per program a user profile claims: a shell that acts when you move
/// around, or that quietly shadows commands, is a shell integration people
/// uninstall unless they chose it.
pub fn snippet(shell: Shell, arrival: Arrival, wrap: bool) -> String {
    let mode = match arrival {
        Arrival::Tell => None,
        Arrival::Ask => Some("ask"),
        Arrival::Enter => Some("enter"),
    };
    let (set, code) = match shell {
        Shell::Fish => ("set -g __bailey_hook_mode ", include_str!("hook/fish.fish")),
        Shell::Bash => ("__bailey_hook_mode=", include_str!("hook/bash.bash")),
        Shell::Zsh => ("__bailey_hook_mode=", include_str!("hook/zsh.zsh")),
    };
    let mut out = mode.map_or_else(String::new, |mode| format!("{set}{mode}\n"));
    out.push_str(code);
    if wrap {
        out.push_str(&match shell {
            Shell::Fish => fish_wrappers(),
            Shell::Bash | Shell::Zsh => posix_wrappers(),
        });
    }
    out
}

/// Whether a claimed name can be written into generated shell source.
///
/// The name comes from a profile's `applies_to` and is interpolated into a
/// function definition, so anything a shell reads specially would change what
/// the sourced file runs. A name that is not a plain program name is skipped
/// rather than quoted: it would not be a function a shell could call anyway.
fn is_shell_safe_name(name: &str) -> bool {
    !name.is_empty()
        && !name.starts_with(|c: char| c.is_ascii_digit())
        && name
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-' || c == '.')
}

fn fish_wrappers() -> String {
    let mut out = String::from(
        "\n# Programs your own profiles claim with `applies_to`. `command <name>`\n\
         # still reaches the program itself.\n",
    );
    for name in profiles::claimed_names() {
        if !is_shell_safe_name(&name) {
            continue;
        }
        out.push_str(&format!(
            "function {name} -d \"bailey: claimed by one of your profiles\"\n    \
             command bailey run {name} $argv\nend\n"
        ));
    }
    out
}

fn posix_wrappers() -> String {
    let mut out = String::from(
        "\n# Programs your own profiles claim with `applies_to`. `command <name>`\n\
         # still reaches the program itself.\n",
    );
    for name in profiles::claimed_names() {
        if !is_shell_safe_name(&name) {
            continue;
        }
        out.push_str(&format!(
            "{name}() {{ command bailey run {name} \"$@\"; }}\n"
        ));
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_snippets_carry_what_the_flags_asked_for() {
        for shell in [Shell::Fish, Shell::Bash, Shell::Zsh] {
            let first = |arrival| {
                let snippet = snippet(shell, arrival, false);
                snippet.lines().next().unwrap().to_owned()
            };
            assert!(first(Arrival::Tell).starts_with("# bailey"), "{shell:?}");
            assert!(first(Arrival::Ask).ends_with("ask"), "{shell:?}");
            assert!(first(Arrival::Enter).ends_with("enter"), "{shell:?}");
        }
    }

    #[test]
    fn porcelain_is_one_line_whatever_the_project_is_called() {
        let notice = |entry| Notice {
            project: "/work/a\tb\nc".into(),
            entry,
            message: "hi".into(),
        };
        let named = Entry::Environment("thing".into());
        assert_eq!(
            notice(Some(named)).porcelain(),
            "ready\t/work/a\\tb\\nc\tenv enter --quiet thing\thi"
        );
        assert_eq!(notice(None).porcelain(), "info\t/work/a\\tb\\nc\t-\thi");
    }
}

#[cfg(test)]
mod name_safety_tests {
    use super::is_shell_safe_name;

    #[test]
    fn only_a_plain_program_name_is_written_into_shell_source() {
        assert!(is_shell_safe_name("node"));
        assert!(is_shell_safe_name("python3.11"));
        assert!(is_shell_safe_name("my-tool_2"));
        // Anything a shell reads specially, or that breaks the generated call.
        assert!(!is_shell_safe_name("a; rm -rf /"));
        assert!(!is_shell_safe_name("a b"));
        assert!(!is_shell_safe_name("$(id)"));
        assert!(!is_shell_safe_name("`id`"));
        assert!(!is_shell_safe_name(""));
    }
}
