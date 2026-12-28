//! The examples of the documentation, run as a reader would.
//!
//! A comment before a fenced block says what it is, and the blocks of a page run
//! in order, in one home that is made for it:
//!
//! - `<!-- example -->` is a script that succeeds, and `<!-- example: exits 1 -->`
//!   one that ends with that status.
//! - `<!-- file -->` is the content of the file that its first line names.
//! - `<!-- output -->` is what the example before it prints. Each line has to be
//!   there, in that order. `...` stands for anything.
#![cfg(target_os = "linux")]

mod common;

use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

/// What a page calls the home of its reader.
const HOME: &str = "/home/you";

/// A program that needs two things nobody granted.
const PROGRAM: &str = "#!/bin/sh\nset -e\ncat settings.conf\necho saved > data/save\n";

#[derive(Debug, PartialEq)]
enum Kind {
    Script(i32),
    File,
    Output,
}

struct Block {
    line: usize,
    kind: Kind,
    text: String,
}

/// The marked blocks of `page`.
fn blocks(page: &str) -> Vec<Block> {
    let mut lines = page.lines().enumerate();
    let mut found = Vec::new();
    while let Some((number, line)) = lines.next() {
        let marker = line
            .trim()
            .strip_prefix("<!-- ")
            .and_then(|line| line.strip_suffix(" -->"));
        let kind = match marker {
            Some("example") => Kind::Script(0),
            Some("file") => Kind::File,
            Some("output") => Kind::Output,
            Some(marker) if marker.starts_with("example: exits ") => {
                Kind::Script(marker["example: exits ".len()..].parse().unwrap())
            }
            _ => continue,
        };
        let fence = lines.next().map(|(_, line)| line.trim());
        assert!(
            fence.is_some_and(|line| line.starts_with("```")),
            "line {}: a marker needs a block after it",
            number + 1
        );
        let text: Vec<&str> = lines
            .by_ref()
            .map(|(_, line)| line)
            .take_while(|line| line.trim() != "```")
            .collect();
        found.push(Block {
            line: number + 2,
            kind,
            text: text.join("\n"),
        });
    }
    found
}

/// Whether `line` is `wanted`, in which `...` stands for anything.
fn matches(line: &str, wanted: &str) -> bool {
    match wanted.split_once("...") {
        Some((start, end)) => line.starts_with(start) && line.ends_with(end),
        None => line == wanted,
    }
}

struct Reader {
    dir: tempfile::TempDir,
    start: &'static str,
}

impl Reader {
    fn home(&self) -> PathBuf {
        self.dir.path().join("home")
    }

    fn write(&self, path: &Path, text: &str, mode: u32) {
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(path, text).unwrap();
        fs::set_permissions(path, fs::Permissions::from_mode(mode)).unwrap();
    }

    /// Run `script` from where the reader starts, and return its status and all
    /// it printed.
    fn run(&self, script: &str) -> (Option<i32>, String) {
        let bin = self.dir.path().join("bin");
        let output = Command::new("/bin/sh")
            .args(["-c", &format!("exec 2>&1\n{script}")])
            .current_dir(self.home().join(self.start))
            .env_clear()
            .env("PATH", format!("{}:/usr/bin:/bin", bin.display()))
            .env("HOME", self.home())
            .env("SHELL", "/bin/sh")
            .stdin(Stdio::null())
            .output()
            .unwrap();
        let said = String::from_utf8_lossy(&output.stdout);
        let said = said.replace(self.home().to_str().unwrap(), HOME);
        (output.status.code(), said)
    }
}

/// Run the examples of `page`, whose reader starts in `start` beside a program
/// called `program`.
fn follow(page: &str, start: &'static str, program: &str) {
    if !bailey::backend::isolation::available() {
        return common::skip("isolation unavailable on this host");
    }
    if let Some(reason) = bailey::backend::probe::fallback_status().reason() {
        return common::skip(&format!("no fallback observer: {reason}"));
    }
    let docs = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../docs");
    let blocks = blocks(&fs::read_to_string(docs.join(page)).unwrap());
    assert!(!blocks.is_empty(), "{page} has no example");

    let reader = Reader {
        dir: tempfile::tempdir().unwrap(),
        start,
    };
    let place = reader.home().join(start);
    reader.write(&place.join(program), PROGRAM, 0o755);
    reader.write(&place.join("settings.conf"), "volume = 11\n", 0o644);
    fs::create_dir_all(place.join("data")).unwrap();
    let bin = reader.dir.path().join("bin");
    fs::create_dir(&bin).unwrap();
    std::os::unix::fs::symlink(env!("CARGO_BIN_EXE_bailey"), bin.join("bailey")).unwrap();

    let mut said = String::new();
    for Block { line, kind, text } in blocks {
        match kind {
            Kind::Script(status) => {
                let (code, printed) = reader.run(&text);
                assert_eq!(code, Some(status), "{page}:{line}: {text}\n{printed}");
                said = printed;
            }
            Kind::File => {
                let name = text.lines().next().unwrap().trim_start_matches("# ");
                let path = match name.strip_prefix("~/") {
                    Some(rest) => reader.home().join(rest),
                    None => place.join(name),
                };
                reader.write(&path, &text, 0o644);
            }
            Kind::Output => {
                let mut left = said.lines();
                for wanted in text
                    .lines()
                    .filter(|it| !it.is_empty() && it.trim() != "...")
                {
                    assert!(
                        left.any(|line| matches(line.trim_end(), wanted.trim_end())),
                        "{page}:{line}: `{wanted}` is not printed there: {said}"
                    );
                }
            }
        }
    }
}

#[test]
fn the_quick_start_works() {
    follow("guide/quick-start.md", "programs", "program");
}

#[test]
fn the_audit_guide_works() {
    if bailey::backend::probe::landlock_abi().is_none() {
        return common::skip("Landlock unavailable");
    }
    follow("guide/audit.md", "programs", "program");
}

#[test]
fn the_recipe_for_an_untrusted_binary_works() {
    follow(
        "guide/recipes/untrusted-binary.md",
        "sandbox/thing",
        "thing",
    );
}
