//! Files of a project that common tools run on the host without being asked.

use std::path::Path;

use super::layer::Kind;

/// Such files, anywhere in a project, with what runs them. A `*` stands for any
/// text within a name, `**` for one or more names that lead to a repository, and a `/` at the end for
/// everything beneath.
const KNOWN: &[(&str, &[&str])] = &[
    (
        "mise",
        &[
            "mise.toml",
            ".mise.toml",
            "mise.*.toml",
            ".mise.*.toml",
            ".tool-versions",
            "mise/config*.toml",
            ".mise/",
            ".config/mise.toml",
            ".config/mise.*.toml",
            ".config/mise/",
        ],
    ),
    ("direnv", &[".envrc"]),
    ("bailey", &["bailey.toml"]),
    (
        "git",
        &[
            ".git",
            ".git/config",
            ".git/config.worktree",
            ".git/hooks/",
            ".git/modules/**/config",
            ".git/modules/**/hooks/",
            ".git/worktrees/*/config.worktree",
        ],
    ),
    ("husky", &[".husky/"]),
    (
        "lefthook",
        &[
            "lefthook.*",
            ".lefthook.*",
            "lefthook-local.*",
            ".lefthook-local.*",
        ],
    ),
    ("pre-commit", &[".pre-commit-config.yaml"]),
    (
        "VS Code",
        &[
            ".vscode/tasks.json",
            ".vscode/settings.json",
            ".devcontainer/",
        ],
    ),
    ("a JetBrains IDE", &[".idea/"]),
    ("Zed", &[".zed/"]),
    ("Vim", &[".nvim.lua", ".nvimrc", ".vimrc", ".exrc"]),
    ("Emacs", &[".dir-locals.el", ".dir-locals-2.el"]),
    ("Cargo", &[".cargo/config.toml", ".cargo/config"]),
    (
        "Claude Code",
        &[
            ".claude/settings.json",
            ".claude/settings.local.json",
            ".mcp.json",
        ],
    ),
    ("Cursor", &[".cursor/hooks.json", ".cursor/mcp.json"]),
    (
        "CI",
        &[
            ".github/workflows/",
            ".github/actions/",
            ".gitea/workflows/",
            ".forgejo/workflows/",
            ".gitlab-ci.yml",
            ".circleci/",
        ],
    ),
];

/// What runs the file at `path` of a project by itself. A symlink counts as the
/// directory it may stand for.
pub(super) fn runner(path: &Path, kind: &Kind) -> Option<&'static str> {
    if matches!(kind, Kind::Directory { .. } | Kind::Deletion) {
        return None;
    }
    let names: Vec<_> = path
        .components()
        .map(|part| part.as_os_str().to_string_lossy())
        .collect();
    let link = matches!(kind, Kind::Symlink(_));
    KNOWN
        .iter()
        .find(|(_, patterns)| patterns.iter().any(|pattern| fits(pattern, &names, link)))
        .map(|(tool, _)| *tool)
}

fn fits(pattern: &str, names: &[impl AsRef<str>], link: bool) -> bool {
    let beneath = pattern.ends_with('/');
    let parts: Vec<&str> = pattern.trim_end_matches('/').split('/').collect();
    let whole = |left: Left| match left {
        Left::Nothing => true,
        Left::Names => beneath,
        Left::Parts => link,
    };
    (0..names.len()).any(|at| follows(&parts, &names[at..], &whole))
}

/// What a pattern and a path have left where the other ended.
enum Left {
    Nothing,
    Names,
    Parts,
}

fn follows(parts: &[&str], names: &[impl AsRef<str>], whole: &impl Fn(Left) -> bool) -> bool {
    match (parts, names) {
        ([], []) => whole(Left::Nothing),
        ([], _) => whole(Left::Names),
        (_, []) => whole(Left::Parts),
        (["**", after @ ..], [name, rest @ ..]) => {
            !["refs", "logs"].contains(&name.as_ref())
                && (follows(after, rest, whole) || follows(parts, rest, whole))
        }
        ([part, after @ ..], [name, rest @ ..]) => {
            same(part, name.as_ref()) && follows(after, rest, whole)
        }
    }
}

fn same(part: &str, name: &str) -> bool {
    match part.split_once('*') {
        None => part == name,
        Some((start, end)) => name
            .strip_prefix(start)
            .is_some_and(|rest| rest.ends_with(end)),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn file(path: &str) -> Option<&'static str> {
        runner(Path::new(path), &Kind::File(1))
    }

    #[test]
    fn a_known_file_names_its_tool() {
        for (path, tool) in [
            ("mise.toml", "mise"),
            ("web/mise.local.toml", "mise"),
            (".config/mise/conf.d/a.toml", "mise"),
            (".envrc", "direnv"),
            (".git/hooks/pre-commit", "git"),
            (".git/modules/lib/hooks/post-checkout", "git"),
            (".git/modules/vendor/lib/config", "git"),
            ("vendor/lib/.git", "git"),
            (".husky/_/pre-push", "husky"),
            (".vscode/tasks.json", "VS Code"),
            (".github/workflows/ci.yml", "CI"),
        ] {
            assert_eq!(file(path), Some(tool), "{path}");
        }
    }

    #[test]
    fn other_files_name_none() {
        for path in [
            "src/main.rs",
            "mise.md",
            ".git/index",
            ".git/modules/vendor/lib/index",
            ".git/modules/lib/refs/heads/hooks/fix",
            ".git/objects/ab/cdef",
            ".git/refs/heads/hooks",
            ".github/CODEOWNERS",
            ".vscode/extensions.json",
        ] {
            assert_eq!(file(path), None, "{path}");
        }
    }

    #[test]
    fn a_symlink_counts_as_the_directory_it_stands_for() {
        let link = Kind::Symlink("tools".into());
        assert_eq!(runner(Path::new(".vscode"), &link), Some("VS Code"));
        assert_eq!(runner(Path::new(".git/hooks"), &link), Some("git"));
        assert_eq!(runner(Path::new("src"), &link), None);
    }

    #[test]
    fn what_is_gone_runs_nothing() {
        assert_eq!(runner(Path::new(".envrc"), &Kind::Deletion), None);
        let made = Kind::Directory { replaces: false };
        assert_eq!(runner(Path::new(".husky"), &made), None);
    }
}
