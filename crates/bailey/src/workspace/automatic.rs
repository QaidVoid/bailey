//! Files of a project that common tools run on the host without being asked.

use std::collections::BTreeMap;
use std::fs::{File, FileType};
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use super::layer::{Kind, shown};
use super::tree::{Node, entries, open_within};

/// Directories that hold what tools made or fetched, and are not searched.
const SKIPPED: &[&str] = &[".jj", ".venv", "node_modules", "target"];

/// What of a repository's own directory is searched. The rest is large, and no
/// tool runs it.
const SEARCHED: &[&str] = &["hooks", "modules", "worktrees"];

/// Directories of a submodule's repository that are large too.
const STORED: &[&str] = &["logs", "objects", "refs"];

/// How many directories deep a project is searched.
const DEEPEST: usize = 32;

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

/// The files of a project that tools run by themselves, as they are shown to the
/// user, each with its tool and what tells whether it changed. A directory that
/// cannot be searched is one of them.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct Automatic(BTreeMap<String, (String, Seen)>);

/// The inode of a file, and when that last changed.
type Seen = (u64, i64, i64);

impl Automatic {
    /// Those beneath `project` now. A change right after another is seen only if a
    /// [`moment`](super::moment) passed before this.
    pub(crate) fn of(project: &File) -> Self {
        let mut found = Self::default();
        found.search(project, Path::new(""));
        found
    }

    /// Each that is new or changed since `before`, with its tool.
    pub(crate) fn changed_since(&self, before: &Self) -> Vec<String> {
        let is_changed = |path: &String, seen: &Seen| match before.0.get(path) {
            Some((_, then)) => then != seen,
            None => true,
        };
        self.0
            .iter()
            .filter(|(path, (_, seen))| is_changed(path, seen))
            .map(|(path, (tool, _))| format!("{path}  [{tool}]"))
            .collect()
    }

    fn search(&mut self, dir: &File, at: &Path) {
        for (name, kind) in entries(dir).unwrap_or_default() {
            let path = at.join(&name);
            let is_dir = kind.is_none_or(|kind| kind.is_dir());
            let tool = tool_of(&path, kind);
            if tool.is_none() && !(is_dir && is_searched(&path)) {
                continue;
            }
            let node = open_within(dir, Path::new(&name), libc::O_PATH).and_then(Node::of);
            let Ok(node) = node else {
                continue;
            };
            if !node.is_dir() {
                if let Some(tool) = tool_of(&path, Some(node.meta.file_type())) {
                    self.add(&path, tool, &node);
                }
                continue;
            }
            if !is_searched(&path) {
                continue;
            }
            match node.directory() {
                Ok(inner) => self.search(&inner, &path),
                Err(_) => self.add(&path, "closed to you, so not searched", &node),
            }
        }
    }

    fn add(&mut self, path: &Path, tool: &str, node: &Node) {
        let meta = &node.meta;
        let seen = (meta.ino(), meta.ctime(), meta.ctime_nsec());
        self.0.insert(shown(path), (tool.to_owned(), seen));
    }
}

/// What runs the file at `path`, which may be anything if its kind is not known.
fn tool_of(path: &Path, kind: Option<FileType>) -> Option<&'static str> {
    let kind = match kind {
        Some(kind) if kind.is_dir() => return None,
        Some(kind) if !kind.is_symlink() => Kind::File(0),
        _ => Kind::Symlink(PathBuf::new()),
    };
    runner(path, &kind)
}

fn is_searched(path: &Path) -> bool {
    let is_one_of = |names: &[&str], name| names.iter().any(|known| name == *known);
    let Some(name) = path.file_name() else {
        return true;
    };
    let mut names = path.iter();
    let is_wanted = match names.find(|name| *name == ".git").and(names.next()) {
        Some(part) => is_one_of(SEARCHED, part) && !is_one_of(STORED, name),
        None => !is_one_of(SKIPPED, name),
    };
    is_wanted && path.iter().count() < DEEPEST
}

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
    let first = pattern.split('/').next().unwrap_or(pattern);
    if !names.iter().any(|name| same(first, name.as_ref())) {
        return false;
    }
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

    fn now(project: &Path) -> Automatic {
        crate::workspace::moment().unwrap();
        Automatic::of(&File::open(project).unwrap())
    }

    #[test]
    fn what_changed_in_a_project_is_named() {
        let dir = tempfile::tempdir().unwrap();
        let write = |path: &str, text: &str| {
            let path = dir.path().join(path);
            std::fs::create_dir_all(path.parent().unwrap()).unwrap();
            std::fs::write(path, text).unwrap();
        };
        write(".git/config", "one");
        write(".git/objects/hooks/x", "one");
        write("mise.toml", "one");
        write("moved/pre-commit", "one");
        let before = now(dir.path());
        assert_eq!(before.0.len(), 2, "{before:?}");
        assert!(now(dir.path()).changed_since(&before).is_empty());

        write("mise.toml", "two");
        write("src/main.rs", "two");
        write("node_modules/p/.envrc", "two");
        std::fs::remove_file(dir.path().join(".git/config")).unwrap();
        std::fs::rename(dir.path().join("moved"), dir.path().join(".git/hooks")).unwrap();
        std::os::unix::fs::symlink("src", dir.path().join(".vscode")).unwrap();
        assert_eq!(
            now(dir.path()).changed_since(&before),
            [
                ".git/hooks/pre-commit  [git]",
                ".vscode  [VS Code]",
                "mise.toml  [mise]"
            ]
        );
    }

    #[test]
    fn a_deep_project_is_searched_to_a_limit() {
        let dir = tempfile::tempdir().unwrap();
        let deep: PathBuf = std::iter::repeat_n("d", 200).collect();
        std::fs::create_dir_all(dir.path().join(&deep)).unwrap();
        std::fs::write(dir.path().join(&deep).join(".envrc"), "").unwrap();
        assert!(now(dir.path()).0.is_empty());
    }
}
