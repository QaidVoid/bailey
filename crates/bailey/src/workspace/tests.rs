use std::fs;
use std::os::unix::fs::{PermissionsExt, symlink};

use super::commit::{apply, conflicts};
use super::layer::Refusal;
use super::*;
use crate::policy::{FuseMount, SocketRelay};
use std::os::fd::AsRawFd;

/// A project and the upper directory of an overlay over it.
struct Fixture {
    dir: tempfile::TempDir,
    baseline: Baseline,
}

impl Fixture {
    /// Lay out a project, then note it as a run that starts now does.
    fn new(lay_out: impl FnOnce(&Path)) -> Self {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().canonicalize().unwrap();
        for name in ["project", "upper"] {
            fs::create_dir(root.join(name)).unwrap();
            mode(&root.join(name), 0o755);
        }
        let project = root.join("project");
        lay_out(&project);
        std::thread::sleep(std::time::Duration::from_millis(20));
        Self {
            baseline: Baseline::of(&project).unwrap(),
            dir,
        }
    }

    fn project(&self, path: &str) -> PathBuf {
        self.baseline.project.join(path)
    }

    fn upper(&self, path: &str) -> PathBuf {
        self.dir.path().join("upper").join(path)
    }

    fn write(&self, path: &str, text: &str) {
        let path = self.upper(path);
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(path, text).unwrap();
    }

    fn delete(&self, path: &str) {
        let path = self.upper(path);
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        let name = std::ffi::CString::new(path.to_str().unwrap()).unwrap();
        assert_eq!(unsafe { libc::mknod(name.as_ptr(), libc::S_IFCHR, 0) }, 0);
    }

    fn files(&self) -> File {
        open_directory(&self.upper("")).unwrap()
    }

    fn changes(&self, denied: &[&str]) -> ChangeSet {
        let denied: Vec<PathBuf> = denied.iter().map(PathBuf::from).collect();
        let mut changes = ChangeSet::read(&self.files(), &denied).unwrap();
        self.compare(&mut changes);
        changes
    }

    fn compare(&self, changes: &mut ChangeSet) {
        let project = open_directory(&self.baseline.project).unwrap();
        changes
            .compare(Some(&project), &self.files(), &self.baseline)
            .unwrap();
    }

    fn conflicts(&self, changes: &ChangeSet) -> Vec<String> {
        let project = open_project(&self.baseline).unwrap();
        conflicts(&project, &self.baseline, changes, &self.files())
            .unwrap()
            .into_iter()
            .map(|conflict| conflict.path.display().to_string())
            .collect()
    }

    fn apply(&self, changes: &ChangeSet) {
        assert_eq!(self.conflicts(changes), [""; 0]);
        let project = open_project(&self.baseline).unwrap();
        apply(&project, changes, &self.files(), "x", &mut Vec::new()).unwrap();
    }

    fn read(&self, path: &str) -> String {
        fs::read_to_string(self.project(path)).unwrap()
    }
}

fn mode(path: &Path, mode: u32) {
    fs::set_permissions(path, fs::Permissions::from_mode(mode)).unwrap();
}

/// Make the entry at `path` what overlayfs makes of a directory that was
/// removed and made again.
fn replacing(changes: &mut ChangeSet, path: &str) {
    named(changes, path).kind = Kind::Directory { replaces: true };
}

fn named<'a>(changes: &'a mut ChangeSet, path: &str) -> &'a mut Entry {
    let mut entries = changes.entries.iter_mut();
    entries.find(|entry| entry.path == Path::new(path)).unwrap()
}

fn listed(changes: &ChangeSet) -> Vec<(String, Difference)> {
    changes
        .differing()
        .map(|entry| (entry.path.display().to_string(), entry.difference.unwrap()))
        .collect()
}

fn is_root() -> bool {
    unsafe { libc::geteuid() == 0 }
}

#[test]
fn the_summary_lists_each_kind() {
    let fixture = Fixture::new(|project| {
        fs::write(project.join("a"), "a").unwrap();
        fs::write(project.join("b"), "b").unwrap();
    });
    fixture.write("a", "changed");
    fixture.delete("b");
    fixture.write("c", "new");
    let changes = fixture.changes(&[]);
    assert_eq!(
        listed(&changes),
        [
            ("a".into(), Difference::Modified),
            ("b".into(), Difference::Deleted),
            ("c".into(), Difference::Added)
        ]
    );
    assert_eq!(changes.counts(), "1 added, 1 modified, 1 deleted");
}

#[test]
fn what_runs_by_itself_is_listed_first() {
    let fixture = Fixture::new(|project| {
        fs::write(project.join("mise.toml"), "").unwrap();
        fs::write(project.join(".envrc"), "").unwrap();
    });
    fixture.write("a", "new");
    assert_eq!(fixture.changes(&[]).listing(LISTED), "  added     a\n");

    fixture.write("mise.toml", "changed");
    fixture.delete(".envrc");
    let text = fixture.changes(&[]).listing(0);
    let lines: Vec<_> = text.lines().skip(1).collect();
    assert_eq!(
        lines,
        [
            "    modified  mise.toml  [mise]",
            "  the others:",
            "  and 2 more, which `bailey changes show` lists once the layer is kept"
        ]
    );

    let denied = fixture.changes(&["mise.toml"]);
    assert_eq!(denied.automatic(), "", "it is not written");
}

#[test]
fn an_unchanged_copy_is_not_reported() {
    let fixture = Fixture::new(|project| {
        fs::write(project.join("a"), "a").unwrap();
        symlink("a", project.join("link")).unwrap();
        fs::create_dir(project.join("dir")).unwrap();
    });
    fs::copy(fixture.project("a"), fixture.upper("a")).unwrap();
    symlink("a", fixture.upper("link")).unwrap();
    fs::create_dir(fixture.upper("dir")).unwrap();
    assert_eq!(listed(&fixture.changes(&[])), []);
}

#[test]
fn a_mode_change_is_modified() {
    let fixture = Fixture::new(|project| {
        fs::write(project.join("a"), "a").unwrap();
        fs::create_dir(project.join("dir")).unwrap();
    });
    fixture.write("a", "a");
    mode(&fixture.upper("a"), 0o700);
    fs::create_dir(fixture.upper("dir")).unwrap();
    mode(&fixture.upper("dir"), 0o500);
    mode(&fixture.upper(""), 0o750);
    let changes = fixture.changes(&[]);
    assert_eq!(
        listed(&changes),
        [
            ("".into(), Difference::Modified),
            ("a".into(), Difference::Modified),
            ("dir".into(), Difference::Modified)
        ]
    );
    fixture.apply(&changes);
    for (path, expected) in [("", 0o750), ("a", 0o700), ("dir", 0o500)] {
        let meta = fs::metadata(fixture.project(path)).unwrap();
        assert_eq!(meta.permissions().mode() & 0o777, expected, "{path}");
    }
}

#[test]
fn a_deletion_of_a_missing_path_is_dropped() {
    let fixture = Fixture::new(|_| {});
    fixture.delete("gone");
    let changes = fixture.changes(&[]);
    assert_eq!(listed(&changes), []);
    fixture.apply(&changes);
}

#[test]
fn an_escaping_symlink_is_flagged() {
    let fixture = Fixture::new(|_| {});
    fs::create_dir(fixture.upper("dir")).unwrap();
    for (at, to, escapes) in [
        ("absolute", "/etc/passwd", true),
        ("above", "../other", true),
        ("dir/above", "x/../../../other", true),
        ("inside", "dir/x", false),
        ("dir/inside", "../inside", false),
    ] {
        symlink(to, fixture.upper(at)).unwrap();
        let marks = named(&mut fixture.changes(&[]), at).marks();
        assert_eq!(!marks.is_empty(), escapes, "{at}: {marks:?}");
    }
}

#[test]
fn a_named_pipe_is_not_committable() {
    let fixture = Fixture::new(|_| {});
    nix::unistd::mkfifo(&fixture.upper("pipe"), nix::sys::stat::Mode::S_IRWXU).unwrap();
    fixture.write("file", "x");
    let mut changes = fixture.changes(&[]);
    assert_eq!(
        named(&mut changes, "pipe").refusal,
        Some(Refusal::Unsupported)
    );
    fixture.apply(&changes);
    assert!(!fixture.project("pipe").exists());
    assert_eq!(fixture.read("file"), "x");
}

#[test]
fn a_mode_000_directory_is_not_committable() {
    if is_root() {
        return;
    }
    let fixture = Fixture::new(|project| {
        fs::create_dir(project.join("out")).unwrap();
        fs::write(project.join("out/kept"), "kept").unwrap();
    });
    fixture.write("out/new", "x");
    mode(&fixture.upper("out"), 0);
    let mut changes = fixture.changes(&[]);
    mode(&fixture.upper("out"), 0o700);
    let refusal = named(&mut changes, "out").refusal.clone();
    assert!(matches!(refusal, Some(Refusal::Unreadable(_))));
    fixture.apply(&changes);
    assert_eq!(fixture.read("out/kept"), "kept");
    assert!(!fixture.project("out/new").exists());
}

#[test]
fn an_unreadable_file_is_not_committable() {
    if is_root() {
        return;
    }
    let fixture = Fixture::new(|project| fs::write(project.join("a"), "a").unwrap());
    fixture.write("a", "changed");
    mode(&fixture.upper("a"), 0);
    let changes = fixture.changes(&[]);
    assert!(changes.listing(LISTED).contains("cannot be committed"));
    fixture.apply(&changes);
    assert_eq!(fixture.read("a"), "a");
}

#[test]
fn an_unreadable_replacing_directory_removes_nothing() {
    let fixture = Fixture::new(|project| {
        fs::create_dir_all(project.join("build/deep")).unwrap();
        fs::write(project.join("build/deep/old"), "old").unwrap();
    });
    fixture.write("build/deep/old", "new");
    fixture.write("build/other", "new");
    let mut changes = ChangeSet::read(&fixture.files(), &[]).unwrap();
    replacing(&mut changes, "build");
    named(&mut changes, "build/deep/old").refusal = Some(Refusal::Unreadable("no".into()));
    changes.refuse(&[]);
    fixture.compare(&mut changes);
    assert!(named(&mut changes, "build").refusal.is_some());
    assert!(named(&mut changes, "build/other").refusal.is_some());
    fixture.apply(&changes);
    assert_eq!(fixture.read("build/deep/old"), "old");
    assert!(!fixture.project("build/other").exists());
}

#[test]
fn an_entry_beneath_a_denied_path_is_refused() {
    let fixture = Fixture::new(|_| {});
    fixture.write("secrets/keys", "x");
    fixture.write("open", "x");
    let changes = fixture.changes(&["secrets"]);
    let refused: Vec<_> = changes.refused().map(|entry| entry.path.clone()).collect();
    assert_eq!(refused, ["secrets", "secrets/keys"].map(PathBuf::from));
    fixture.apply(&changes);
    assert!(!fixture.project("secrets").exists());
    assert_eq!(fixture.read("open"), "x");
}

#[test]
fn removing_a_directory_holding_a_denied_path_is_refused() {
    let lay_out = |project: &Path| {
        fs::create_dir(project.join("etc")).unwrap();
        fs::write(project.join("etc/secret"), "secret").unwrap();
    };
    let deleted = Fixture::new(lay_out);
    deleted.delete("etc");
    let a_file = Fixture::new(lay_out);
    a_file.write("etc", "now a file");
    for fixture in [deleted, a_file] {
        let changes = fixture.changes(&["etc/secret"]);
        assert_eq!(changes.refused().count(), 1);
        fixture.apply(&changes);
        assert_eq!(fixture.read("etc/secret"), "secret");
    }
    let replaced = Fixture::new(lay_out);
    replaced.write("etc/new", "x");
    let mut changes = ChangeSet::read(&replaced.files(), &[]).unwrap();
    replacing(&mut changes, "etc");
    changes.refuse(&["etc/secret".into()]);
    replaced.compare(&mut changes);
    assert_eq!(changes.refused().count(), 2);
    replaced.apply(&changes);
    assert_eq!(replaced.read("etc/secret"), "secret");
    assert!(!replaced.project("etc/new").exists());
}

#[test]
fn a_long_summary_keeps_its_marked_entries() {
    let fixture = Fixture::new(|_| {});
    for number in 0..50 {
        fixture.write(&format!("file{number:02}"), "x");
    }
    symlink("/etc/passwd", fixture.upper("z")).unwrap();
    let changes = fixture.changes(&[]);
    let text = changes.listing(LISTED);
    assert_eq!(text.lines().count(), LISTED + 1);
    assert!(text.contains("z -> /etc/passwd  (points outside the project)"));
    assert!(text.contains("and 11 more"), "{text}");
    assert_eq!(changes.listing(usize::MAX).lines().count(), 51);
}

#[test]
fn names_cannot_write_to_the_terminal() {
    assert_eq!(shown(Path::new("a b/ü")), "a b/ü");
    assert_eq!(shown(Path::new("a\u{1b}[2J")), "\"a\\u{1b}[2J\"");
    assert_eq!(shown(Path::new("")), ".");
}

#[test]
fn a_concurrent_edit_conflicts() {
    let fixture = Fixture::new(|project| fs::write(project.join("main.c"), "a").unwrap());
    fixture.write("main.c", "theirs");
    let changes = fixture.changes(&[]);
    fs::write(fixture.project("main.c"), "mine").unwrap();
    assert_eq!(fixture.conflicts(&changes), ["main.c"]);
}

#[test]
fn an_untouched_neighbour_does_not_conflict() {
    let fixture = Fixture::new(|project| {
        fs::create_dir(project.join("src")).unwrap();
        fs::write(project.join("src/a.c"), "a").unwrap();
        fs::write(project.join("src/b.c"), "b").unwrap();
    });
    fixture.write("src/b.c", "changed");
    fixture.write("src/c.c", "new");
    let changes = fixture.changes(&[]);
    fs::write(fixture.project("src/a.c"), "mine").unwrap();
    fs::write(fixture.project("src/d.c"), "mine").unwrap();
    fixture.apply(&changes);
    assert_eq!(fixture.read("src/a.c"), "mine");
    assert_eq!(fixture.read("src/b.c"), "changed");
    assert_eq!(fixture.read("src/c.c"), "new");
}

#[test]
fn an_edit_beneath_a_deleted_directory_conflicts() {
    let fixture = Fixture::new(|project| {
        fs::create_dir(project.join("docs")).unwrap();
        fs::write(project.join("docs/intro.md"), "a").unwrap();
    });
    fixture.delete("docs");
    let changes = fixture.changes(&[]);
    fs::write(fixture.project("docs/intro.md"), "mine").unwrap();
    assert_eq!(fixture.conflicts(&changes), ["docs/intro.md"]);
}

#[test]
fn a_copied_up_entry_whose_real_path_is_gone_conflicts() {
    let fixture = Fixture::new(|project| fs::write(project.join("notes.md"), "a").unwrap());
    fixture.write("notes.md", "theirs");
    let mut changes = fixture.changes(&[]);
    named(&mut changes, "notes.md").copied = true;
    fs::remove_file(fixture.project("notes.md")).unwrap();
    fixture.compare(&mut changes);
    assert_eq!(fixture.conflicts(&changes), ["notes.md"]);
}

#[test]
fn a_moved_entry_does_not_conflict_where_nothing_was() {
    let fixture = Fixture::new(|project| fs::write(project.join("old"), "a").unwrap());
    fixture.write("new/name", "a");
    let mut changes = fixture.changes(&[]);
    named(&mut changes, "new/name").copied = true;
    fixture.compare(&mut changes);
    fs::write(fixture.project("beside"), "later").unwrap();
    assert_eq!(fixture.conflicts(&changes), [""; 0]);
}

fn parts(only: &[&str], except: &[&str]) -> Parts {
    let paths = |paths: &[&str]| paths.iter().map(PathBuf::from).collect();
    Parts {
        only: paths(only),
        except: paths(except),
        ..Parts::default()
    }
}

/// A layer with a new directory, a replaced one, a deleted one and a file.
fn mixed() -> (Fixture, ChangeSet) {
    let fixture = Fixture::new(|project| {
        for dir in ["build", "docs", "src"] {
            fs::create_dir(project.join(dir)).unwrap();
            fs::write(project.join(dir).join("old"), "old").unwrap();
        }
    });
    fixture.write("build/out", "out");
    fixture.write("new/deep/a", "a");
    fixture.write("new/b", "b");
    fixture.write("src/old", "changed");
    fixture.write("src/same", "same");
    fixture.delete("docs");
    let mut changes = ChangeSet::read(&fixture.files(), &[]).unwrap();
    replacing(&mut changes, "build");
    replacing(&mut changes, "new");
    fixture.compare(&mut changes);
    (fixture, changes)
}

#[test]
fn a_part_is_applied_with_the_new_directories_above_it() {
    let (fixture, changes) = mixed();
    let part = changes.select(&parts(&["new/deep", "docs"], &[])).unwrap();
    fixture.apply(&part);
    assert_eq!(fixture.read("new/deep/a"), "a");
    assert!(!fixture.project("new/b").exists());
    assert!(!fixture.project("docs").exists());
    assert_eq!(fixture.read("src/old"), "old");
    let left = changes.without(&part.written_paths());
    let left: Vec<_> = listed(&left).into_iter().map(|(path, _)| path).collect();
    assert_eq!(left, ["build", "build/out", "new/b", "src/old", "src/same"]);
}

#[test]
fn what_is_left_is_applied_later() {
    let (fixture, changes) = mixed();
    let part = changes.select(&parts(&[], &["new/b", "src/old"])).unwrap();
    fixture.apply(&part);
    assert_eq!(fixture.read("src/same"), "same");
    assert!(!fixture.project("build/old").exists());
    let left = changes.without(&part.written_paths());
    fixture.apply(&left);
    assert_eq!(fixture.read("new/b"), "b");
    assert_eq!(fixture.read("new/deep/a"), "a");
    assert_eq!(fixture.read("src/old"), "changed");
}

#[test]
fn a_part_that_cannot_be_told_is_refused() {
    let (_fixture, changes) = mixed();
    for (parts, said) in [
        (parts(&["build/out"], &[]), "all of `build` was replaced"),
        (parts(&[], &["docs/old"]), "all of `docs` was replaced"),
        (
            parts(&["src", "gone"], &[]),
            "nothing at `gone` was changed",
        ),
        (parts(&["new"], &["new"]), "nothing that was changed is"),
    ] {
        let refused = changes.select(&parts).unwrap_err();
        assert!(refused.contains(said), "{refused}");
        assert_eq!(changes.dropped_paths(&parts).unwrap_err(), refused);
    }
}

#[test]
fn dropping_a_part_keeps_the_directory_of_the_rest() {
    let (fixture, changes) = mixed();
    let gone = changes.dropped_paths(&parts(&["new"], &["new/b"])).unwrap();
    assert_eq!(gone.len(), 2, "{gone:?}");
    fixture.apply(&changes.without(&gone));
    assert_eq!(fixture.read("new/b"), "b");
    assert!(!fixture.project("new/deep").exists());
}

#[test]
fn a_path_is_meant_from_where_the_user_is() {
    let within = |here: &str, path: &str| {
        part::within_project(Path::new("/p"), Path::new(here), Path::new(path))
            .map(|path| path.display().to_string())
    };
    assert_eq!(within("/p/src", "a").unwrap(), "src/a");
    assert_eq!(within("/p/src", "../a/./b/").unwrap(), "a/b");
    assert_eq!(within("/elsewhere", "a").unwrap(), "a");
    assert_eq!(within("/elsewhere", "/p/a").unwrap(), "a");
    assert_eq!(within("/p", ".").unwrap(), "");
    assert!(within("/p", "../a").unwrap_err().contains("not in /p"));
}

#[test]
fn a_symlink_becomes_a_directory() {
    let fixture = Fixture::new(|project| {
        fs::create_dir(project.join("real")).unwrap();
        symlink("real", project.join("alias")).unwrap();
    });
    fixture.write("alias/child", "x");
    let mut changes = ChangeSet::read(&fixture.files(), &[]).unwrap();
    replacing(&mut changes, "alias");
    fixture.compare(&mut changes);
    assert_eq!(
        named(&mut changes, "alias/child").difference,
        Some(Difference::Added)
    );
    assert_eq!(fixture.conflicts(&changes), [""; 0]);
    fixture.apply(&changes);
    assert_eq!(fixture.read("alias/child"), "x");
    assert_eq!(fs::read_dir(fixture.project("real")).unwrap().count(), 0);
}

#[test]
fn a_symlinked_parent_conflicts() {
    let fixture = Fixture::new(|project| fs::create_dir(project.join("out")).unwrap());
    fixture.write("out/log", "theirs");
    let changes = fixture.changes(&[]);
    let outside = tempfile::tempdir().unwrap();
    fs::remove_dir(fixture.project("out")).unwrap();
    symlink(outside.path(), fixture.project("out")).unwrap();
    assert!(fixture.conflicts(&changes).contains(&"out/log".to_owned()));
    assert_eq!(fs::read_dir(outside.path()).unwrap().count(), 0);
}

#[test]
fn an_unreadable_real_entry_beneath_a_deletion_conflicts() {
    if is_root() {
        return;
    }
    let fixture = Fixture::new(|project| {
        fs::create_dir_all(project.join("docs/closed")).unwrap();
        mode(&project.join("docs/closed"), 0);
    });
    fixture.delete("docs");
    let changes = fixture.changes(&[]);
    assert_eq!(fixture.conflicts(&changes), ["docs/closed"]);
    mode(&fixture.project("docs/closed"), 0o700);
}

#[test]
fn a_replaced_project_is_refused() {
    let fixture = Fixture::new(|_| {});
    let project = fixture.baseline.project.clone();
    fs::rename(&project, project.with_file_name("moved")).unwrap();
    fs::create_dir(&project).unwrap();
    let error = open_project(&fixture.baseline).unwrap_err().to_string();
    assert!(error.contains("another directory"), "{error}");
}

#[test]
fn an_opaque_directory_replaces_the_original() {
    let fixture = Fixture::new(|project| {
        fs::create_dir_all(project.join("build/deep")).unwrap();
        fs::write(project.join("build/deep/old"), "old").unwrap();
        fs::write(project.join("build/same"), "same").unwrap();
    });
    fixture.write("build/same", "same");
    let mut changes = ChangeSet::read(&fixture.files(), &[]).unwrap();
    replacing(&mut changes, "build");
    fixture.compare(&mut changes);
    assert!(changes.listing(LISTED).contains("build/  (replaced)"));
    fixture.apply(&changes);
    let left: Vec<_> = fs::read_dir(fixture.project("build"))
        .unwrap()
        .map(|entry| entry.unwrap().file_name())
        .collect();
    assert_eq!(left, ["same"]);
    assert_eq!(fixture.read("build/same"), "same");
}

#[test]
fn a_file_becomes_a_directory() {
    let fixture = Fixture::new(|project| fs::write(project.join("a"), "a").unwrap());
    fixture.write("a/inner", "x");
    let mut changes = ChangeSet::read(&fixture.files(), &[]).unwrap();
    replacing(&mut changes, "a");
    fixture.compare(&mut changes);
    fixture.apply(&changes);
    assert_eq!(fixture.read("a/inner"), "x");
}

#[test]
fn a_directory_becomes_a_file() {
    let fixture = Fixture::new(|project| {
        fs::create_dir(project.join("a")).unwrap();
        fs::write(project.join("a/inner"), "x").unwrap();
    });
    fixture.write("a", "now a file");
    fixture.apply(&fixture.changes(&[]));
    assert_eq!(fixture.read("a"), "now a file");
}

#[test]
fn a_deleted_directory_is_removed_without_following_links() {
    let outside = tempfile::tempdir().unwrap();
    fs::write(outside.path().join("kept"), "kept").unwrap();
    let fixture = Fixture::new(|project| {
        fs::create_dir_all(project.join("docs/closed")).unwrap();
        fs::write(project.join("docs/closed/file"), "x").unwrap();
        symlink(outside.path(), project.join("docs/link")).unwrap();
        mode(&project.join("docs/closed"), 0o500);
    });
    fixture.delete("docs");
    fixture.apply(&fixture.changes(&[]));
    assert!(!fixture.project("docs").exists());
    assert_eq!(
        fs::read_to_string(outside.path().join("kept")).unwrap(),
        "kept"
    );
}

#[test]
fn a_directory_that_ends_unwritable_still_gets_its_files() {
    let fixture = Fixture::new(|_| {});
    fixture.write("closed/file", "x");
    mode(&fixture.upper("closed"), 0o500);
    let changes = fixture.changes(&[]);
    fixture.apply(&changes);
    assert_eq!(fixture.read("closed/file"), "x");
    let meta = fs::metadata(fixture.project("closed")).unwrap();
    assert_eq!(meta.permissions().mode() & 0o777, 0o500);
    mode(&fixture.project("closed"), 0o700);
    mode(&fixture.upper("closed"), 0o700);
}

#[test]
fn a_setuid_bit_is_not_committed() {
    let fixture = Fixture::new(|_| {});
    fixture.write("tool", "x");
    mode(&fixture.upper("tool"), 0o4755);
    fixture.apply(&fixture.changes(&[]));
    let meta = fs::metadata(fixture.project("tool")).unwrap();
    assert_eq!(meta.permissions().mode() & 0o7777, 0o755);
}

#[test]
fn the_modification_time_is_kept() {
    let fixture = Fixture::new(|_| {});
    fixture.write("old", "x");
    let time = std::time::UNIX_EPOCH + std::time::Duration::new(1_000_000_000, 5);
    File::options()
        .write(true)
        .open(fixture.upper("old"))
        .unwrap()
        .set_modified(time)
        .unwrap();
    fixture.apply(&fixture.changes(&[]));
    let meta = fs::metadata(fixture.project("old")).unwrap();
    assert_eq!(meta.modified().unwrap(), time);
}

#[test]
fn a_commit_removes_nothing_it_did_not_make() {
    let fixture = Fixture::new(|project| {
        fs::write(project.join(".bailey-commit-notes"), "mine").unwrap();
    });
    fixture.write("a", "x");
    let changes = fixture.changes(&[]);
    fixture.apply(&changes);
    super::commit::sweep(
        &open_project(&fixture.baseline).unwrap(),
        &changes,
        "layer-1",
    );
    assert_eq!(fixture.read(".bailey-commit-notes"), "mine");
}

#[test]
fn a_directory_keeps_its_setgid_bit() {
    let fixture = Fixture::new(|project| {
        fs::create_dir(project.join("shared")).unwrap();
        mode(&project.join("shared"), 0o2775);
        mode(project, 0o2775);
    });
    fixture.write("shared/file", "x");
    fixture.write("new/file", "x");
    mode(&fixture.upper("shared"), 0o750);
    mode(&fixture.upper("new"), 0o755);
    mode(&fixture.upper(""), 0o775);
    fixture.apply(&fixture.changes(&[]));
    for (dir, expected) in [("shared", 0o2750), ("new", 0o2755)] {
        let meta = fs::metadata(fixture.project(dir)).unwrap();
        assert_eq!(meta.permissions().mode() & 0o7777, expected, "{dir}");
    }
}

#[test]
fn a_directory_closed_again_still_gets_its_files() {
    let fixture = Fixture::new(|project| {
        fs::create_dir(project.join("vendor")).unwrap();
        fs::write(project.join("vendor/x"), "old").unwrap();
        mode(&project.join("vendor"), 0o555);
    });
    fixture.write("vendor/x", "new");
    mode(&fixture.upper("vendor"), 0o555);
    fixture.apply(&fixture.changes(&[]));
    assert_eq!(fixture.read("vendor/x"), "new");
    let meta = fs::metadata(fixture.project("vendor")).unwrap();
    assert_eq!(meta.permissions().mode() & 0o777, 0o555);
    mode(&fixture.project("vendor"), 0o700);
    mode(&fixture.upper("vendor"), 0o700);
}

#[test]
fn a_destination_that_differs_by_a_slash_is_a_change() {
    let fixture = Fixture::new(|project| symlink("dir", project.join("link")).unwrap());
    symlink("dir/", fixture.upper("link")).unwrap();
    fixture.apply(&fixture.changes(&[]));
    let to = fs::read_link(fixture.project("link")).unwrap();
    assert_eq!(to.as_os_str(), "dir/");
}

#[test]
fn what_replaces_a_directory_says_so() {
    let fixture = Fixture::new(|project| {
        for dir in ["docs", "mods"] {
            fs::create_dir(project.join(dir)).unwrap();
            fs::write(project.join(dir).join("inner"), "x").unwrap();
        }
    });
    fixture.write("docs", "now a file");
    symlink("src", fixture.upper("mods")).unwrap();
    let changes = fixture.changes(&[]);
    let listing = changes.listing(0);
    assert_eq!(
        listing.matches("replaces a directory").count(),
        2,
        "{listing}"
    );
    assert!(
        changes
            .differing()
            .all(|entry| Listed::from(entry).replaced)
    );
}

#[test]
fn a_path_too_long_to_keep_is_left_out() {
    let fixture = Fixture::new(|_| {});
    fixture.write("a", "x");
    let mut dir = fixture.files();
    for _ in 0..16 {
        let name = std::ffi::CString::new("d".repeat(250)).unwrap();
        assert_eq!(
            unsafe { libc::mkdirat(dir.as_raw_fd(), name.as_ptr(), 0o700) },
            0
        );
        dir = tree::open_within(&dir, Path::new(name.to_str().unwrap()), libc::O_DIRECTORY)
            .unwrap()
            .into();
    }
    let changes = fixture.changes(&[]);
    let left: Vec<_> = changes.refused().map(Entry::marks).collect();
    assert_eq!(
        left,
        [["cannot be committed: its path is too long to keep"]]
    );
}

/// A policy that overlays a directory of a scratch root, and a world with a
/// private home beside it.
fn overlaid(rules: &[(&str, Access)]) -> (tempfile::TempDir, Policy, PathBuf, World) {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().canonicalize().unwrap();
    let project = root.join("proj");
    fs::create_dir_all(project.join("inner")).unwrap();
    let mut policy = Policy {
        home: Some(root.join("private")),
        ..Policy::default()
    };
    for (path, access) in rules {
        policy.filesystem.push(FsRule {
            path: root.join(path),
            access: *access,
            at: None,
        });
    }
    let policy = with_implied_grant(&policy, &project);
    let world = World::derive(Path::new("/bin/true"), &policy, true);
    (dir, policy, project, world)
}

const HOST: Host = Host {
    isolate: true,
    nested: false,
    userns: true,
};

#[test]
fn an_overlay_that_could_not_hold_is_refused() {
    type Change = fn(&mut Policy, &Path);
    let cases: [(&str, Change); 8] = [
        ("self_fuse", |policy, _| policy.self_fuse = true),
        ("private home", |policy, root| {
            policy.home = Some(root.join("proj/home"));
        }),
        ("denies", |policy, root| policy.denied.push(root.into())),
        ("read-only", |policy, root| {
            policy.read_only.push(root.join("proj"));
        }),
        ("/data", |policy, root| {
            policy.filesystem.push(FsRule {
                path: root.join("proj/inner"),
                access: Access::READ,
                at: Some("/data".into()),
            });
        }),
        ("/elsewhere", |policy, root| {
            policy.filesystem.push(FsRule {
                path: root.into(),
                access: Access::READ,
                at: Some("/elsewhere".into()),
            });
        }),
        ("FUSE mount", |policy, root| {
            policy.fuse.push(FuseMount {
                command: "true".into(),
                at: root.join("proj/mnt"),
            });
        }),
        ("socket relay", |policy, root| {
            policy.sockets.push(SocketRelay {
                host: "/run/x".into(),
                at: root.join("proj/socket"),
                service: None,
            });
        }),
    ];
    for (expected, change) in cases {
        let (_dir, mut policy, project, _) = overlaid(&[]);
        change(&mut policy, project.parent().unwrap());
        let world = World::derive(Path::new("/bin/true"), &policy, true);
        let refusal = check(&policy, &project, &world, HOST, None).unwrap_err();
        assert!(refusal.contains(expected), "{expected}: {refusal}");
        assert!(refusal.contains(project.to_str().unwrap()), "{refusal}");
    }
}

#[test]
fn an_overlay_without_what_it_needs_is_refused() {
    let (_dir, policy, project, world) = overlaid(&[]);
    for (expected, host) in [
        (
            "--no-isolate",
            Host {
                isolate: false,
                ..HOST
            },
        ),
        (
            "inside a bailey",
            Host {
                nested: true,
                ..HOST
            },
        ),
        (
            "user namespaces",
            Host {
                userns: false,
                ..HOST
            },
        ),
    ] {
        let refusal = check(&policy, &project, &world, host, None).unwrap_err();
        assert!(refusal.contains(expected), "{refusal}");
    }
    let refused =
        |path: &Path, store: Option<&Path>| check(&policy, path, &world, HOST, store).unwrap_err();
    assert!(refused(Path::new("/"), None).contains("whole filesystem"));
    assert!(refused(Path::new("/etc/passwd"), None).contains("a directory"));
    let home = crate::backend::world::real_home().unwrap();
    if home.is_dir() && home.parent().is_some_and(|above| above != Path::new("/")) {
        assert!(refused(&resolved(&home), None).contains("home"));
    }
    assert!(refused(&project, Some(&project.join("store"))).contains("kept layers"));
    assert!(refused(&project, project.parent()).contains("kept layers"));
    assert_eq!(check(&policy, &project, &world, HOST, None), Ok(()));
}

#[test]
fn an_overlay_read_only_by_another_name_is_refused() {
    let (_dir, mut policy, project, world) = overlaid(&[]);
    policy.filesystem[0].at = Some("/work".into());
    policy.read_only.push("/work".into());
    let refusal = check(&policy, &project, &world, HOST, None).unwrap_err();
    assert!(refusal.contains("read-only"), "{refusal}");
}

#[test]
fn a_scratch_directory_that_is_not_mounted_covers_nothing() {
    let (_dir, mut policy, project, mut world) = overlaid(&[]);
    policy.resources.tmp_dir = Some(project.join("inner"));
    world.private_tmp = true;
    let refused = check(&policy, &project, &world, HOST, None).unwrap_err();
    assert!(refused.contains("`/tmp`"), "{refused}");
    world.private_tmp = false;
    assert_eq!(check(&policy, &project, &world, HOST, None), Ok(()));
}

#[test]
fn implied_grant_makes_a_read_grant_writable() {
    let (_dir, policy, project, _) = overlaid(&[("proj", Access::READ)]);
    let rule = policy.filesystem.iter().find(|rule| rule.path == project);
    assert_eq!(rule.unwrap().access, Access::READ | Access::WRITE);
    assert_eq!(policy.filesystem.len(), 1);
}

#[test]
fn implied_grant_adds_no_execute() {
    let (_dir, policy, project, _) = overlaid(&[]);
    let rule = policy.filesystem.iter().find(|rule| rule.path == project);
    assert!(!rule.unwrap().access.contains(Access::EXECUTE));
}

#[test]
fn implied_grant_follows_a_relocated_parent() {
    let mut policy = Policy::default();
    policy.filesystem.push(FsRule {
        path: "/work".into(),
        access: Access::READ,
        at: Some("/shown".into()),
    });
    let policy = with_implied_grant(&policy, Path::new("/work/proj"));
    assert_eq!(
        visible(&policy, Path::new("/work/proj")),
        Path::new("/shown/proj")
    );
}

#[test]
fn a_read_grant_on_the_project_is_announced() {
    let grants = |path: &str, access| {
        let mut policy = Policy::default();
        policy.filesystem.push(FsRule {
            path: path.into(),
            access,
            at: None,
        });
        policy
    };
    let project = Path::new("/work/proj");
    for path in ["/work/proj", "/work"] {
        let granted = overridden(&grants(path, Access::READ), project).unwrap();
        assert_eq!(granted, Path::new(path));
        let note = override_note(project, &granted);
        assert!(note.contains(path) && note.contains("commit"), "{note}");
        let writable = grants(path, Access::READ | Access::WRITE);
        assert_eq!(overridden(&writable, project), None);
    }
    let beneath = grants("/work/proj/vendor", Access::READ);
    assert_eq!(overridden(&beneath, project), None);
}

#[test]
fn a_record_keeps_names_that_are_not_text() {
    use std::os::unix::ffi::OsStrExt;

    let path = PathBuf::from(std::ffi::OsStr::from_bytes(b"a\xffb"));
    for path in [path, "plain".into()] {
        let text = serde_json::to_string(&RawPath(path.clone())).unwrap();
        assert_eq!(serde_json::from_str::<RawPath>(&text).unwrap().0, path);
    }
}

#[test]
fn a_baseline_is_later_than_what_was_written_before_it() {
    let dir = tempfile::tempdir().unwrap();
    for round in 0..20 {
        let path = dir.path().join(round.to_string());
        fs::write(&path, "x").unwrap();
        let baseline = Baseline::of(dir.path()).unwrap();
        let project = open_directory(dir.path()).unwrap();
        let name = PathBuf::from(round.to_string());
        let node = tree::Node::find(&project, &name).unwrap().unwrap();
        assert!(!node.changed_since(baseline.started));
        fs::write(&path, "y").unwrap();
        let node = tree::Node::find(&project, &name).unwrap().unwrap();
        assert!(node.changed_since(baseline.started));
    }
}

#[test]
fn a_file_that_did_not_differ_is_left_to_the_user() {
    let fixture = Fixture::new(|project| {
        fs::write(project.join("same"), "a").unwrap();
        fs::write(project.join("gone"), "a").unwrap();
    });
    fixture.write("same", "a");
    fixture.write("gone", "a");
    mode(&fixture.upper("same"), 0o644);
    fixture.write("new", "x");
    let mut changes = fixture.changes(&[]);
    for path in ["same", "gone"] {
        named(&mut changes, path).difference = None;
    }
    fs::write(fixture.project("same"), "later").unwrap();
    fs::remove_file(fixture.project("gone")).unwrap();
    fixture.apply(&changes);
    assert_eq!(fixture.read("same"), "later");
    assert_eq!(fixture.read("new"), "x");
    assert!(!fixture.project("gone").exists());
}

#[test]
fn everything_in_a_replacing_directory_is_written() {
    let fixture = Fixture::new(|project| {
        fs::create_dir(project.join("dir")).unwrap();
        fs::write(project.join("dir/same"), "a").unwrap();
        fs::write(project.join("dir/other"), "a").unwrap();
    });
    fixture.write("dir/same", "a");
    let mut changes = ChangeSet::read(&fixture.files(), &[]).unwrap();
    replacing(&mut changes, "dir");
    fixture.compare(&mut changes);
    fixture.apply(&changes);
    assert_eq!(fixture.read("dir/same"), "a");
    assert!(!fixture.project("dir/other").exists());
}

#[test]
fn a_sticky_bit_is_committed() {
    let fixture = Fixture::new(|project| {
        fs::create_dir(project.join("cleared")).unwrap();
        mode(&project.join("cleared"), 0o1777);
    });
    for (path, bits) in [("shared", 0o1777), ("cleared", 0o777)] {
        fs::create_dir(fixture.upper(path)).unwrap();
        mode(&fixture.upper(path), bits);
    }
    fixture.apply(&fixture.changes(&[]));
    for (path, bits) in [("shared", 0o1777), ("cleared", 0o777)] {
        let meta = fs::metadata(fixture.project(path)).unwrap();
        assert_eq!(meta.permissions().mode() & 0o7777, bits, "{path}");
    }
}

#[test]
fn a_commit_that_fails_puts_directories_back() {
    let fixture = Fixture::new(|project| {
        for dir in ["closed", "replaced"] {
            fs::create_dir(project.join(dir)).unwrap();
            fs::write(project.join(dir).join("old"), "a").unwrap();
        }
        mode(&project.join("closed"), 0o555);
    });
    fixture.write("closed/new", "x");
    mode(&fixture.upper("closed"), 0o555);
    fixture.write("replaced", "x");
    let changes = fixture.changes(&[]);
    let project = open_project(&fixture.baseline).unwrap();
    let files = fixture.files();
    fs::remove_file(fixture.upper("replaced")).unwrap();
    let mut applied = Vec::new();
    let stopped = apply(&project, &changes, &files, "x", &mut applied).unwrap_err();
    assert_eq!(stopped.path, Path::new("replaced"));
    assert_eq!(applied, [Path::new("closed/new")]);
    assert_eq!(fixture.read("replaced/old"), "a");
    let closed = fs::metadata(fixture.project("closed")).unwrap();
    assert_eq!(closed.permissions().mode() & 0o777, 0o555);
    mode(&fixture.project("closed"), 0o755);
    mode(&fixture.upper("closed"), 0o755);
}

#[test]
fn a_denied_entry_that_cannot_be_read_stays_unreadable() {
    if is_root() {
        return;
    }
    let fixture = Fixture::new(|_| {});
    fixture.write("denied", "x");
    mode(&fixture.upper("denied"), 0o000);
    let mut changes = fixture.changes(&["denied"]);
    assert!(named(&mut changes, "denied").is_unreadable());
}

#[test]
fn a_replaced_directory_is_never_left_out_of_the_listing() {
    let fixture = Fixture::new(|project| {
        fs::create_dir(project.join("zzz")).unwrap();
        fs::write(project.join("zzz/data"), "a").unwrap();
    });
    for number in 0..=LISTED {
        fixture.write(&format!("a{number}"), "x");
    }
    fs::create_dir(fixture.upper("zzz")).unwrap();
    let mut changes = ChangeSet::read(&fixture.files(), &[]).unwrap();
    replacing(&mut changes, "zzz");
    fixture.compare(&mut changes);
    let text = changes.listing(LISTED);
    assert!(text.contains("zzz/  (replaced)"), "{text}");
}

#[test]
fn a_file_moved_beneath_a_replaced_symlink_is_new() {
    let fixture = Fixture::new(|project| {
        fs::create_dir(project.join("d")).unwrap();
        symlink("d", project.join("alias")).unwrap();
        fs::write(project.join("a"), "a").unwrap();
    });
    fixture.write("alias/x/a", "a");
    let mut changes = ChangeSet::read(&fixture.files(), &[]).unwrap();
    replacing(&mut changes, "alias");
    named(&mut changes, "alias/x/a").copied = true;
    fixture.compare(&mut changes);
    fixture.apply(&changes);
    assert_eq!(fixture.read("alias/x/a"), "a");
}

#[test]
fn a_directory_in_the_place_of_a_symlink_goes_with_the_directory_around_it() {
    let fixture = Fixture::new(|project| {
        fs::create_dir(project.join("d")).unwrap();
        symlink(".", project.join("d/b")).unwrap();
    });
    fixture.write("d/b/f", "x");
    let mut changes = ChangeSet::read(&fixture.files(), &[]).unwrap();
    replacing(&mut changes, "d");
    fixture.compare(&mut changes);
    fixture.apply(&changes);
    assert_eq!(fixture.read("d/b/f"), "x");
}

/// Another name of a file that a commit replaces is not in conflict with it,
/// unless someone wrote to it meanwhile.
#[test]
fn an_edit_during_a_partial_commit_is_not_taken_for_the_commit() {
    let fixture = Fixture::new(|project| {
        for (name, other) in [("a", "b"), ("c", "d")] {
            fs::write(project.join(name), "old").unwrap();
            fs::hard_link(project.join(name), project.join(other)).unwrap();
        }
    });
    for name in ["a", "b", "c", "d"] {
        fixture.write(name, "new");
    }
    let pending = fixture.changes(&[]);
    let parts = Parts {
        only: vec!["a".into(), "c".into()],
        ..Parts::default()
    };
    let chosen = pending.select(&parts).unwrap();
    let project = open_project(&fixture.baseline).unwrap();
    let touched = commit::bystanders(&project, &fixture.baseline, &pending, &chosen);
    fixture.apply(&chosen);
    fs::write(fixture.project("d"), "the user's").unwrap();
    let untouched = commit::untouched(&project, &touched);
    let untouched: Vec<_> = untouched.iter().filter(|path| **path != *"").collect();
    assert_eq!(untouched, [Path::new("b")]);
}

#[test]
fn a_huge_hole_costs_nothing_to_compare() {
    let image = |path: &Path, last: &[u8]| {
        use std::os::unix::fs::FileExt;

        let file = File::create(path).unwrap();
        file.set_len(1 << 40).unwrap();
        file.write_all_at(last, (1 << 39) + 5).unwrap();
        mode(path, 0o644);
    };
    let fixture = Fixture::new(|project| {
        image(&project.join("same"), b"end");
        image(&project.join("other"), b"end");
    });
    image(&fixture.upper("same"), b"end");
    image(&fixture.upper("other"), b"and");
    let changes = fixture.changes(&[]);
    assert_eq!(
        listed(&changes),
        [("other".to_owned(), Difference::Modified)]
    );
}

#[test]
fn the_way_on_can_be_pasted() {
    let conflict = Conflict {
        path: "my dir/a".into(),
        change: "my dir".into(),
        reason: String::new(),
        stake: Stake::Replaced,
    };
    let refused = Refused::Conflicts("/proj".into(), vec![conflict]);
    let way = refused.way_on(Path::new("/proj")).unwrap();
    assert!(way.contains("`--theirs 'my dir/a'`"), "{way}");
    assert!(way.contains("`--except 'my dir'`"), "{way}");
}

#[test]
fn a_name_that_ends_in_a_space_is_quoted() {
    assert_eq!(shown(Path::new("trailing ")), "\"trailing \"");
    assert_eq!(shown(Path::new("in between")), "in between");
}

#[test]
fn an_unchanged_directory_beside_the_changes_is_left_to_the_user() {
    let fixture = Fixture::new(|project| {
        fs::create_dir(project.join("cache")).unwrap();
        fs::write(project.join("cache/a"), "a").unwrap();
    });
    fixture.write("cache/a", "a");
    fixture.write("result", "x");
    let changes = fixture.changes(&[]);
    fs::remove_dir_all(fixture.project("cache")).unwrap();
    fs::write(fixture.project("cache"), "later").unwrap();
    fixture.apply(&changes);
    assert_eq!(fixture.read("cache"), "later");
    assert_eq!(fixture.read("result"), "x");
}

#[test]
fn only_the_temporaries_of_a_commit_are_swept() {
    let fixture = Fixture::new(|_| {});
    fixture.write("a", "x");
    let changes = fixture.changes(&[]);
    let project = open_project(&fixture.baseline).unwrap();
    let own = ".bailey-commit-x-0123456789abcdef";
    let kept = [
        ".bailey-commit-x-notes",
        ".bailey-commit-y-0123456789abcdef",
    ];
    for name in kept.iter().chain([&own]) {
        fs::write(fixture.project(name), "").unwrap();
    }
    commit::sweep(&project, &changes, "x");
    assert!(!fixture.project(own).exists());
    assert!(kept.iter().all(|name| fixture.project(name).exists()));
}

#[test]
fn a_layer_is_never_named_like_an_option() {
    for project in ["/-demo", "/---", "/"] {
        assert!(!store::new_id(Path::new(project)).starts_with('-'));
    }
}

#[test]
fn a_directory_that_a_file_replaces_leaves_no_temporary() {
    let fixture = Fixture::new(|project| {
        fs::create_dir(project.join("a")).unwrap();
        fs::write(project.join("a/b"), "old").unwrap();
    });
    fixture.write("a", "new");
    let changes = fixture.changes(&[]);
    fixture.apply(&changes);
    assert_eq!(fixture.read("a"), "new");
    assert_eq!(fs::read_dir(fixture.project("")).unwrap().count(), 1);
}

#[test]
fn the_mode_a_user_gives_the_project_is_not_a_change() {
    let fixture = Fixture::new(|_| {});
    fixture.write("a", "x");
    let mode = fs::metadata(fixture.project("")).unwrap().mode() & 0o777;
    let given = fs::Permissions::from_mode(mode ^ 0o011);
    fs::set_permissions(fixture.project(""), given).unwrap();
    let changes = fixture.changes(&[]);
    fixture.apply(&changes);
    assert_eq!(fixture.read("a"), "x");
    let kept = fs::metadata(fixture.project("")).unwrap().mode() & 0o777;
    assert_eq!(kept, mode ^ 0o011);
}

#[test]
fn a_replaced_directory_left_aside_is_swept() {
    let fixture = Fixture::new(|project| fs::create_dir(project.join("a")).unwrap());
    fixture.write("a", "new");
    let changes = fixture.changes(&[]);
    fixture.apply(&changes);
    let aside = fixture.project(".bailey-commit-x-0123456789abcdef");
    fs::create_dir_all(aside.join("inner")).unwrap();
    let project = open_project(&fixture.baseline).unwrap();
    commit::sweep(&project, &fixture.changes(&[]), "x");
    assert!(!aside.exists());
}

/// What of `changes` the rules of the fixture ignore.
fn ignored_in(fixture: &Fixture, changes: &ChangeSet) -> ignored::Ignored {
    let project = open_directory(&fixture.baseline.project).unwrap();
    ignored::Ignored::find(Some(&project), &fixture.baseline, &fixture.files(), changes)
}

fn sorted(paths: &HashSet<PathBuf>) -> Vec<String> {
    let mut paths: Vec<_> = paths
        .iter()
        .map(|path| path.display().to_string())
        .collect();
    paths.sort();
    paths
}

fn ignored_paths(fixture: &Fixture, changes: &ChangeSet) -> Vec<String> {
    sorted(&ignored_in(fixture, changes).paths)
}

#[test]
fn ignore_files_decide_from_the_nearest_directory() {
    let fixture = Fixture::new(|project| {
        fs::create_dir_all(project.join("sub")).unwrap();
        fs::create_dir_all(project.join(".git/info")).unwrap();
        fs::write(project.join(".gitignore"), "*.log\n/dist/\n!kept.tmp\n").unwrap();
        fs::write(project.join("sub/.gitignore"), "!wanted.log\nout\n").unwrap();
        fs::write(project.join(".git/info/exclude"), "*.tmp\n").unwrap();
    });
    for path in [
        "a.log",
        "a.tmp",
        "dist/deep/x",
        "kept.tmp",
        "out",
        "src/dist/x",
        "sub/a.log",
        "sub/out/x",
        "sub/wanted.log",
        ".git/a.log",
    ] {
        fixture.write(path, "agent");
    }
    let changes = fixture.changes(&[]);
    assert_eq!(
        ignored_paths(&fixture, &changes),
        ["a.log", "a.tmp", "dist", "sub/a.log", "sub/out"]
    );
}

#[test]
fn ignore_files_of_the_layer_hide_those_of_the_project() {
    let fixture = Fixture::new(|project| {
        for dir in ["gone", "new"] {
            fs::create_dir(project.join(dir)).unwrap();
            fs::write(project.join(dir).join(".gitignore"), "x\n").unwrap();
        }
        fs::write(project.join(".gitignore"), "old\n").unwrap();
    });
    fixture.write(".gitignore", "made\n");
    fixture.delete("gone/.gitignore");
    for path in ["old", "made/x", "gone/x", "new/x"] {
        fixture.write(path, "agent");
    }
    let changes = fixture.changes(&[]);
    assert_eq!(ignored_paths(&fixture, &changes), ["made", "new/x"]);
}

#[test]
fn an_ignore_file_that_cannot_be_trusted_ignores_nothing() {
    let fixture = Fixture::new(|project| {
        fs::write(project.join("rules"), "x\n").unwrap();
    });
    for dir in ["linked", "long", "broken"] {
        fixture.write(&format!("{dir}/x"), "agent");
    }
    symlink("../rules", fixture.upper("linked/.gitignore")).unwrap();
    fixture.write("long/.gitignore", &"x\n".repeat(200 * 1024));
    fixture.write("broken/.gitignore", "a[\n\u{0}\nx\n");
    let changes = fixture.changes(&[]);
    assert_eq!(ignored_paths(&fixture, &changes), ["broken/x"]);
}

#[test]
fn a_replaced_directory_takes_along_only_what_the_project_had_in_it() {
    let fixture = Fixture::new(|project| {
        fs::write(project.join(".gitignore"), "target/\n").unwrap();
        for dir in ["one/target", "src/target", "two/target"] {
            fs::create_dir_all(project.join(dir)).unwrap();
            fs::write(project.join(dir).join("old"), "old").unwrap();
        }
    });
    fixture.delete("one/target");
    fixture.write("src/target/new", "agent");
    fixture.write("src/target/deep/target/new", "agent");
    fixture.write("src/lib/target/new", "agent");
    fixture.write("two/target/new", "agent");
    fixture.write("three/target/new", "agent");
    let mut changes = fixture.changes(&[]);
    replacing(&mut changes, "src");
    replacing(&mut changes, "two/target");
    fixture.compare(&mut changes);
    assert_eq!(
        ignored_paths(&fixture, &changes),
        ["one/target", "src/lib/target", "three/target", "two/target"]
    );
    let ignored = ignored_in(&fixture, &changes);
    assert_eq!(sorted(&ignored.leading), ["src/lib", "three"]);
    let selected = changes.select(&Parts::without(ignored)).unwrap();
    assert_eq!(
        sorted(&selected.written_paths()),
        [
            "src",
            "src/target",
            "src/target/deep",
            "src/target/deep/target",
            "src/target/deep/target/new",
            "src/target/new"
        ]
    );
}

#[test]
fn a_directory_that_leads_to_ignored_paths_is_no_change() {
    let fixture = Fixture::new(|project| {
        fs::write(project.join(".gitignore"), "dist/\n").unwrap();
        for dir in ["pkg", "web"] {
            fs::create_dir(project.join(dir)).unwrap();
        }
    });
    for path in [
        "bin/web/dist/x",
        "pkg/dist/x",
        "web/dist/x",
        "lib/dist/x",
        "lib/a",
    ] {
        fixture.write(path, "agent");
    }
    fs::create_dir_all(fixture.upper("bare/empty")).unwrap();
    mode(&fixture.project("pkg"), 0o700);
    mode(&fixture.upper("web"), 0o700);
    let changes = fixture.changes(&[]);
    let ignored = ignored_in(&fixture, &changes);
    assert_eq!(sorted(&ignored.leading), ["bin", "bin/web", "pkg"]);
    let left = listed(&changes.leaving_out(&ignored));
    let left: Vec<_> = left.iter().map(|(path, _)| path.as_str()).collect();
    assert_eq!(left, ["bare", "bare/empty", "lib", "lib/a", "web"]);
}

#[test]
fn what_is_the_same_in_the_project_only_hides_it() {
    let fixture = Fixture::new(|project| {
        fs::write(project.join(".gitignore"), "dist/\n").unwrap();
        fs::create_dir(project.join("src")).unwrap();
        fs::write(project.join("src/same"), "same").unwrap();
    });
    for (path, text) in [("src/same", "same"), ("src/new", "agent"), ("dist/x", "x")] {
        fixture.write(path, text);
    }
    fixture.delete("gone");
    let changes = fixture.changes(&[]);
    let parts = Parts::without(ignored_in(&fixture, &changes));
    assert_eq!(sorted(&changes.hiding_paths(&parts)), ["gone", "src/same"]);
}

#[test]
fn rules_of_a_deleted_repository_are_gone() {
    let fixture = Fixture::new(|project| {
        fs::create_dir_all(project.join(".git/info")).unwrap();
        fs::write(project.join(".git/info/exclude"), "foo\n").unwrap();
    });
    fixture.write("foo", "agent");
    assert_eq!(ignored_paths(&fixture, &fixture.changes(&[])), ["foo"]);
    fixture.delete(".git");
    assert_eq!(ignored_paths(&fixture, &fixture.changes(&[])), [""; 0]);
}

#[test]
fn braces_stand_for_themselves() {
    let fixture = Fixture::new(|project| {
        let rules = "*.{js,map}\n{app}\n[{x]y\n\\{z}\n[]{]w\n";
        fs::write(project.join(".gitignore"), rules).unwrap();
    });
    for path in [
        "m.js",
        "m.{js,map}",
        "app",
        "{app}",
        "{y",
        "xy",
        "{z}",
        "{w",
        "]w",
    ] {
        fixture.write(path, "agent");
    }
    assert_eq!(
        ignored_paths(&fixture, &fixture.changes(&[])),
        ["]w", "m.{js,map}", "xy", "{app}", "{w", "{y", "{z}"]
    );
}

#[test]
fn a_named_path_wins_over_the_rules() {
    let fixture = Fixture::new(|project| {
        fs::write(project.join(".gitignore"), "dist/\n").unwrap();
    });
    for path in ["a", "dist/x", "dist/y", "sub/b", "sub/dist/z"] {
        fixture.write(path, "agent");
    }
    let changes = fixture.changes(&[]);
    let ignored = ignored_in(&fixture, &changes);
    let written = |only: &[&str], except: &[&str]| {
        let parts = Parts {
            ignored: ignored.clone(),
            ..parts(only, except)
        };
        let selected = changes.select(&parts).unwrap();
        let mut paths: Vec<_> = selected.written_paths().into_iter().collect();
        paths.sort();
        paths
            .iter()
            .map(|path| path.display().to_string())
            .collect::<Vec<_>>()
    };
    assert_eq!(written(&[], &[]), ["a", "sub", "sub/b"]);
    assert_eq!(written(&["dist"], &[]), ["dist", "dist/x", "dist/y"]);
    assert_eq!(written(&["dist/x"], &[]), ["dist", "dist/x"]);
    assert_eq!(written(&["sub"], &[]), ["sub", "sub/b"]);
    assert_eq!(
        written(&["sub", "dist"], &["dist/y"]),
        ["dist", "dist/x", "sub", "sub/b"]
    );
    assert_eq!(
        ignored::told(&changes, &Parts::without(ignored.clone())).unwrap(),
        "5 ignored paths, at dist/, sub/dist/"
    );
}
