//! Tests for the copy-on-write workspace and `bailey changes`.
//!
//! Each test gives its runs a home, a store and a project of their own. The
//! cases that mount an overlay skip where the kernel cannot record what a
//! target does in one.
mod common;
#[path = "common/terminal.rs"]
mod terminal;

use std::collections::BTreeMap;
use std::fs;
use std::io::{Read, Write};
use std::os::unix::fs::{MetadataExt, PermissionsExt, symlink};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Output, Stdio};
use std::time::{Duration, Instant};

use serde_json::Value;

use terminal::Terminal;

/// Whether this kernel can hold a workspace overlay, recording a skip where
/// it cannot.
fn overlays() -> bool {
    match bailey::backend::isolation::probe_overlay() {
        Ok(()) => true,
        Err(reason) => {
            common::skip(&format!("no workspace overlay: {reason}"));
            false
        }
    }
}

/// A user with a home, a store and a project of their own.
struct User {
    dir: tempfile::TempDir,
}

impl User {
    fn new() -> Self {
        let dir = tempfile::tempdir().unwrap();
        for private in ["runtime", "home", "work/proj"] {
            let path = dir.path().join(private);
            fs::create_dir_all(&path).unwrap();
            fs::set_permissions(&path, fs::Permissions::from_mode(0o700)).unwrap();
        }
        let user = Self { dir };
        user.configure("");
        user.write("a", "a\n");
        user.write("b", "b\n");
        user.write("dir/inner", "inner\n");
        user
    }

    fn path(&self, name: &str) -> PathBuf {
        self.dir.path().canonicalize().unwrap().join(name)
    }

    fn project(&self, name: &str) -> PathBuf {
        self.path("work/proj").join(name)
    }

    fn write(&self, name: &str, text: &str) {
        let path = self.project(name);
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(path, text).unwrap();
    }

    fn read(&self, name: &str) -> String {
        fs::read_to_string(self.project(name)).unwrap()
    }

    fn configure(&self, config: &str) -> &Self {
        fs::write(self.path("policy.toml"), config).unwrap();
        self
    }

    fn on_exit(&self, on_exit: &str) -> &Self {
        self.configure(&format!("[workspace]\non_exit = \"{on_exit}\"\n"))
    }

    fn command(&self, args: &[&str]) -> Command {
        let mut command = Command::new(env!("CARGO_BIN_EXE_bailey"));
        command
            .current_dir(self.project(""))
            .env("HOME", self.path("home"))
            .env("XDG_CONFIG_HOME", self.path("config"))
            .env("XDG_DATA_HOME", self.path("data"))
            .env("XDG_STATE_HOME", self.path("state"))
            .env("XDG_RUNTIME_DIR", self.path("runtime"))
            .env_remove("BAILEY_SANDBOX")
            .stdin(Stdio::null())
            .args(args);
        command
    }

    /// `bailey run FLAGS -- /bin/sh -c SCRIPT` in the project.
    fn script(&self, flags: &[&str], script: &str) -> Command {
        let config = self.path("policy.toml");
        let mut command = self.command(&["run", "-c", config.to_str().unwrap()]);
        command.args(flags).args(["--", "/bin/sh", "-c", script]);
        command
    }

    fn run(&self, flags: &[&str], script: &str) -> Outcome {
        let mut all = vec!["--overlay", "."];
        all.extend(flags);
        Outcome::of(self.script(&all, script).output().unwrap())
    }

    fn changes(&self, args: &[&str]) -> Outcome {
        let mut all = vec!["changes"];
        all.extend(args);
        Outcome::of(self.command(&all).output().unwrap())
    }

    /// Every layer in the store, by name.
    fn layers(&self) -> Vec<String> {
        let mut names: Vec<String> = fs::read_dir(self.path("state/bailey/changes"))
            .into_iter()
            .flatten()
            .map(|entry| entry.unwrap().file_name().into_string().unwrap())
            .filter(|name| name != "locks")
            .collect();
        names.sort();
        names
    }

    /// Keep what `script` changes, and return the layer's name.
    fn keep(&self, script: &str) -> String {
        let before = self.layers();
        self.on_exit("keep");
        self.run(&[], script).succeeded();
        let mut new = self.layers();
        new.retain(|layer| !before.contains(layer));
        assert_eq!(new.len(), 1);
        new.remove(0)
    }

    fn record(&self, layer: &str) -> Value {
        let path = self.path("state/bailey/changes").join(layer);
        serde_json::from_slice(&fs::read(path.join("record.json")).unwrap()).unwrap()
    }

    fn snapshot(&self) -> BTreeMap<PathBuf, (u32, i64, Vec<u8>)> {
        snapshot(&self.project(""))
    }
}

/// Every path beneath `root`, with its mode, its modification time and its
/// contents or destination.
fn snapshot(root: &Path) -> BTreeMap<PathBuf, (u32, i64, Vec<u8>)> {
    fn add(dir: &Path, into: &mut BTreeMap<PathBuf, (u32, i64, Vec<u8>)>) {
        for entry in fs::read_dir(dir).unwrap() {
            let path = entry.unwrap().path();
            let meta = fs::symlink_metadata(&path).unwrap();
            let contents = if meta.is_symlink() {
                fs::read_link(&path)
                    .unwrap()
                    .into_os_string()
                    .into_encoded_bytes()
            } else if meta.is_file() {
                fs::read(&path).unwrap()
            } else {
                Vec::new()
            };
            into.insert(path.clone(), (meta.mode(), meta.mtime_nsec(), contents));
            if meta.is_dir() {
                add(&path, into);
            }
        }
    }

    let mut found = BTreeMap::new();
    add(root, &mut found);
    found
}

struct Outcome {
    code: Option<i32>,
    stdout: String,
    stderr: String,
}

impl Outcome {
    fn of(output: Output) -> Self {
        Self {
            code: output.status.code(),
            stdout: String::from_utf8_lossy(&output.stdout).into_owned(),
            stderr: String::from_utf8_lossy(&output.stderr).into_owned(),
        }
    }

    fn succeeded(self) -> Self {
        self.exited(0)
    }

    #[track_caller]
    fn exited(self, code: i32) -> Self {
        assert_eq!(self.code, Some(code), "{}\n{}", self.stdout, self.stderr);
        self
    }

    /// What bailey said beside a kernel without Landlock.
    fn told(&self) -> Vec<&str> {
        self.stderr
            .lines()
            .filter(|line| !line.contains("Landlock is not enforced by this kernel"))
            .collect()
    }

    #[track_caller]
    fn says(self, text: &str) -> Self {
        assert!(
            self.stderr.contains(text),
            "no `{text}` in: {}",
            self.stderr
        );
        self
    }

    /// The JSON line, which is the last one on standard output.
    fn json(&self) -> Value {
        serde_json::from_str(self.stdout.lines().last().unwrap()).unwrap()
    }
}

fn wait_for(what: &str, mut ready: impl FnMut() -> bool) {
    let deadline = Instant::now() + Duration::from_secs(20);
    while !ready() {
        assert!(Instant::now() < deadline, "{what} never happened");
        std::thread::sleep(Duration::from_millis(5));
    }
}

#[test]
fn changes_land_in_the_layer_and_the_rest_reads_through() {
    if !overlays() {
        return;
    }
    let user = User::new();
    user.on_exit("discard");
    let before = user.snapshot();
    let outcome = user
        .run(
            &[],
            "cat a; echo new > a; echo more > c; rm b; rm -r dir; cat a c; test ! -e b -a ! -e dir",
        )
        .succeeded()
        .says("1 added, 1 modified, 2 deleted")
        .says("workspace overlay on");
    assert_eq!(outcome.stdout, "a\nnew\nmore\n");
    assert_eq!(user.snapshot(), before);
    assert_eq!(user.layers(), [""; 0]);
}

#[test]
fn the_layer_is_unreachable_inside() {
    if !overlays() {
        return;
    }
    let user = User::new();
    user.on_exit("discard");
    let outcome = user
        .run(
            &["--allow-read", "/proc"],
            "cat /proc/self/mountinfo; ls -l /proc/1/fd /proc/self/fd 2>&1; ls -a /; echo end",
        )
        .succeeded();
    assert!(outcome.stdout.contains("end"), "{}", outcome.stdout);
    assert!(
        !outcome.stdout.contains("bailey-layer"),
        "{}",
        outcome.stdout
    );
    let project = user.project("");
    let project = project.to_str().unwrap().trim_end_matches('/');
    for line in outcome.stdout.lines().filter(|line| line.contains(project)) {
        assert!(!line.contains(" - tmpfs "), "{line}");
    }
}

#[test]
fn writing_past_the_cap_fails() {
    if !overlays() {
        return;
    }
    let user = User::new();
    user.configure("[workspace]\non_exit = \"discard\"\n[resources]\ndisk = \"64MiB\"\n");
    let before = user.snapshot();
    let outcome = user
        .run(
            &[],
            "dd if=/dev/zero of=big bs=1M count=100 2>&1; echo still > ~/x && cat ~/x",
        )
        .succeeded()
        .says("of 64 MiB used");
    assert!(
        outcome.stdout.contains("No space left"),
        "{}",
        outcome.stdout
    );
    assert!(outcome.stdout.ends_with("still\n"), "{}", outcome.stdout);
    assert_eq!(user.snapshot(), before);
}

#[test]
fn the_default_cap_is_reported() {
    if !overlays() {
        return;
    }
    let user = User::new();
    user.on_exit("discard");
    user.run(&[], "echo x > a")
        .succeeded()
        .says("of 1 GiB used");
}

#[test]
fn overlay_inside_a_granted_parent() {
    if !overlays() {
        return;
    }
    let user = User::new();
    user.on_exit("discard");
    fs::write(user.path("work/beside"), "beside\n").unwrap();
    let work = user.path("work");
    let outcome = user
        .run(
            &["--allow-read", work.to_str().unwrap()],
            "cat ../beside a; echo x > a && cat a; echo x > ../beside || echo refused",
        )
        .succeeded()
        .says("grants");
    assert!(outcome.stdout.starts_with("beside\na\nx\n"));
    assert_eq!(user.read("a"), "a\n");
    if bailey::backend::probe::landlock_abi().is_some() {
        assert!(outcome.stdout.ends_with("refused\n"));
        assert_eq!(
            fs::read_to_string(user.path("work/beside")).unwrap(),
            "beside\n"
        );
    }
}

#[test]
fn overlay_under_a_relocated_parent() {
    if !overlays() {
        return;
    }
    let user = User::new();
    user.configure(&format!(
        "[workspace]\non_exit = \"commit\"\n[filesystem]\nread = [{{ path = \"{}\", at = \
         \"/shown\" }}]\n",
        user.path("work").display()
    ));

    let outcome = user.run(&[], "echo x > /shown/proj/a && cat /shown/proj/a");
    let outcome = outcome.succeeded();
    assert_eq!(outcome.stdout, "x\n");
    assert_eq!(user.read("a"), "x\n");
}

#[test]
fn nested_rules_hold_inside_the_overlay() {
    if !overlays() {
        return;
    }
    let user = User::new();
    user.write("secret", "secret\n");
    user.write("vendor/lib", "lib\n");
    user.configure(&format!(
        "[workspace]\non_exit = \"commit\"\n[filesystem]\ndeny = [\"{}\"]\nread_only = [\"{}\"]\n",
        user.project("secret").display(),
        user.project("vendor").display()
    ));
    let outcome = user
        .run(
            &[],
            "cat secret; cat vendor/lib; echo x > vendor/lib; echo x > vendor/new; echo x > a",
        )
        .succeeded();
    assert_eq!(outcome.stdout, "lib\n");
    assert_eq!(user.read("secret"), "secret\n");
    assert_eq!(user.read("vendor/lib"), "lib\n");
    assert!(!user.project("vendor/new").exists());
    assert_eq!(user.read("a"), "x\n");
}

#[test]
fn execute_is_not_implied() {
    if bailey::backend::probe::landlock_abi().is_none() {
        return common::skip("nothing refuses execution without Landlock");
    }
    if !overlays() {
        return;
    }
    let user = User::new();
    user.on_exit("discard");
    let script = "cp /bin/true tool && ./tool && echo ran || echo refused";
    let outcome = user.run(&[], script).succeeded();
    assert_eq!(outcome.stdout, "refused\n");
    let project = user.project("");
    let outcome = user
        .run(&["--allow-exec", project.to_str().unwrap()], script)
        .succeeded();
    assert_eq!(outcome.stdout, "ran\n");
}

#[test]
fn project_under_the_home_is_accepted() {
    if !overlays() {
        return;
    }
    let user = User::new();
    user.on_exit("commit");
    let project = user.path("home/code/proj");
    fs::create_dir_all(&project).unwrap();
    let status = user
        .script(&["--overlay", project.to_str().unwrap()], "echo x > made")
        .current_dir(&project)
        .status()
        .unwrap();
    assert!(status.success());
    assert_eq!(fs::read_to_string(project.join("made")).unwrap(), "x\n");
}

#[test]
fn a_run_that_cannot_hold_an_overlay_is_refused() {
    let user = User::new();
    let refused = |mut command: Command, expected: &str| {
        let outcome = Outcome::of(command.output().unwrap());
        assert_ne!(outcome.code, Some(0));
        assert!(!user.project("marker").exists(), "{expected}");
        outcome.says(expected);
    };
    let script = "echo x > marker";
    refused(
        user.script(&["--overlay", ".", "--no-isolate"], script),
        "--no-isolate",
    );
    let mut nested = user.script(&["--overlay", "."], script);
    nested.env("BAILEY_SANDBOX", "1");
    refused(nested, "overlay");
    if bailey::backend::isolation::available() {
        user.configure("self_fuse = true\n");
        refused(user.script(&["--overlay", "."], script), "self_fuse");
    }
    user.configure("[workspace]\noverlay = \"work/proj\"\n");
    let config = user.path("policy.toml");
    refused(
        user.command(&[
            "audit",
            "-c",
            config.to_str().unwrap(),
            "--",
            "/bin/sh",
            "-c",
            script,
        ]),
        "overlay",
    );
}

#[test]
fn refused_when_tmpfs_lacks_user_attributes() {
    match bailey::backend::isolation::probe_overlay() {
        Err(reason) if reason.contains("6.6") => {}
        _ => return common::skip("this kernel's tmpfs holds user attributes"),
    }
    let user = User::new();
    user.run(&[], "echo x > marker").exited(125).says("6.6");
    assert!(!user.project("marker").exists());
}

#[test]
fn target_cannot_unmount_the_overlay() {
    if !overlays() {
        return;
    }
    let user = User::new();
    user.on_exit("discard");
    let before = user.snapshot();
    let work = user.path("work");
    let script = format!(
        "import ctypes, os\n\
         libc = ctypes.CDLL(None, use_errno=True)\n\
         here = b'{}'\n\
         for flags in (0, 2):\n    print('umount', libc.umount2(here, flags), ctypes.get_errno())\n\
         print('remount', libc.mount(None, b'{}', None, 4096 | 32, None), ctypes.get_errno())\n\
         open('a', 'w').write('x')\n",
        user.path("work/proj").display(),
        work.display()
    );
    let outcome = user
        .run(
            &["--allow-read", work.to_str().unwrap()],
            &format!("python3 -c \"{script}\""),
        )
        .succeeded();
    for attempt in ["umount -1 1", "remount -1 1"] {
        assert!(outcome.stdout.contains(attempt), "{}", outcome.stdout);
    }
    assert_eq!(user.snapshot(), before);
}

#[test]
fn store_is_concealed_under_a_home_grant() {
    if !bailey::backend::isolation::available() {
        return common::skip("no user namespaces");
    }
    let user = User::new();
    let kept = user.path("state/bailey/changes/x");
    fs::create_dir_all(&kept).unwrap();
    fs::write(kept.join("record.json"), "kept\n").unwrap();
    let state = user.path("state");
    for grant in [
        state.clone(),
        user.path("state/bailey/changes"),
        kept.clone(),
    ] {
        let outcome = Outcome::of(
            user.script(
                &["--allow-write", grant.to_str().unwrap()],
                &format!(
                    "cat {0}/record.json; echo x > {0}/record.json; echo x > {0}/new; echo end",
                    kept.display()
                ),
            )
            .output()
            .unwrap(),
        );
        assert!(!outcome.stdout.contains("kept"), "{}", outcome.stdout);
        assert_eq!(
            fs::read_to_string(kept.join("record.json")).unwrap(),
            "kept\n"
        );
        assert!(!kept.join("new").exists());
    }
}

#[test]
fn a_reachable_store_is_warned_about() {
    if !overlays() {
        return;
    }
    let user = User::new();
    let state = user.path("state");
    let warned = |flags: &[&str], config: &str| {
        user.configure(config);
        let output = user.script(flags, "true").output().unwrap();
        Outcome::of(output)
            .stderr
            .contains("changes from earlier runs are kept")
    };
    let grant = ["--allow-read", state.to_str().unwrap()];
    let open = ["--no-isolate", grant[0], grant[1]];
    fs::create_dir_all(&state).unwrap();
    assert!(warned(&grant, "self_fuse = true\n"));
    assert!(!warned(&[], "self_fuse = true\n"));
    assert!(!warned(&open, ""));
    user.keep("echo x > a");
    assert!(warned(&open, ""));
    assert!(!warned(&["--no-isolate"], ""));
    assert!(!warned(&grant, ""));
}

#[test]
fn a_store_that_cannot_be_made_refuses_the_run() {
    if !overlays() {
        return;
    }
    let user = User::new();
    fs::write(user.path("state"), "").unwrap();
    user.on_exit("keep");
    user.run(&[], "echo x > marker")
        .exited(125)
        .says("nowhere to keep its changes");
    user.on_exit("discard");
    user.run(&[], "echo x > marker").succeeded();
}

#[test]
fn commit_applies_the_layer() {
    if !overlays() {
        return;
    }
    let user = User::new();
    user.on_exit("commit");
    let outcome = user
        .run(
            &[],
            "echo new > a; rm b; rm -r dir; mkdir dir; echo x > dir/other; ln -s a link; chmod \
             755 a",
        )
        .succeeded()
        .says("(replaced)");
    let summary = outcome.stderr.find("modified  a").unwrap();
    assert!(summary < outcome.stderr.find("committed the changes").unwrap());
    assert_eq!(user.read("a"), "new\n");
    let mode = fs::metadata(user.project("a")).unwrap().mode();
    assert_eq!(mode & 0o777, 0o755);
    assert!(!user.project("b").exists() && !user.project("dir/inner").exists());
    assert_eq!(user.read("dir/other"), "x\n");
    assert_eq!(fs::read_link(user.project("link")).unwrap(), Path::new("a"));
    assert_eq!(user.layers(), [""; 0]);
}

#[test]
fn a_run_that_changes_nothing_leaves_nothing() {
    if !overlays() {
        return;
    }
    let user = User::new();
    for on_exit in ["ask", "commit", "keep"] {
        user.on_exit(on_exit);
        user.run(&[], "cat a > /dev/null; : >> a; touch -r a a")
            .succeeded()
            .says("0 added, 0 modified, 0 deleted");
    }
    assert_eq!(user.layers(), [""; 0]);
}

#[test]
fn a_refused_commit_exits_one_and_keeps() {
    if !overlays() {
        return;
    }
    let user = User::new();
    user.configure(
        "[workspace]\non_exit = \"commit\"\n[hooks]\npost_exit = [\"echo hook $BAILEY_EXIT_CODE \
         >&2\"]\n",
    );
    let mut run = user.script(
        &["--overlay", "."],
        "echo theirs > a; echo ready; read line",
    );
    run.stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let mut child = run.spawn().unwrap();
    let mut ready = [0; 6];
    child
        .stdout
        .as_mut()
        .unwrap()
        .read_exact(&mut ready)
        .unwrap();
    user.write("a", "mine\n");
    child.stdin.take().unwrap().write_all(b"\n").unwrap();
    Outcome::of(child.wait_with_output().unwrap())
        .exited(1)
        .says("hook 0")
        .says("were not committed")
        .says("a: changed in the project too")
        .says("bailey changes");
    assert_eq!(user.read("a"), "mine\n");
    let layers = user.layers();
    assert_eq!(layers.len(), 1);
    user.changes(&["commit", &layers[0]])
        .exited(1)
        .says("changed in the project too");
    assert_eq!(user.layers(), layers);
}

/// The hook hears of the target and not of the commit, also where another
/// process of bailey than the one that runs it waited for the target.
#[test]
fn a_hook_is_told_the_status_of_the_target_in_a_private_network() {
    if !overlays() {
        return;
    }
    let user = User::new();
    user.configure(
        "[workspace]\non_exit = \"commit\"\n[hooks]\npost_exit = [\"echo hook $BAILEY_EXIT_CODE \
         >&2\"]\n",
    );
    let changed = user.project("a");
    let mut run = user.script(
        &["--overlay", ".", "--allow-net", "443"],
        "echo theirs > a; echo ready; read line",
    );
    run.stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let mut child = run.spawn().unwrap();
    let mut ready = [0; 6];
    let stdout = child.stdout.as_mut().unwrap();
    stdout.read_exact(&mut ready).unwrap();
    fs::write(changed, "mine\n").unwrap();
    child.stdin.take().unwrap().write_all(b"\n").unwrap();
    Outcome::of(child.wait_with_output().unwrap())
        .exited(1)
        .says("hook 0");
}

#[test]
fn a_failing_target_is_not_committed_and_keeps_its_status() {
    if !overlays() {
        return;
    }
    let user = User::new();
    user.on_exit("commit");
    user.run(&[], "echo x > a; exit 7").exited(7);
    assert_eq!(user.layers().len(), 1);
    let timed_out = user.run(&["--timeout", "1s"], "echo x > a; sleep 30");
    assert_ne!(timed_out.code, Some(0));
    assert_eq!(user.layers().len(), 2);
    assert_eq!(user.read("a"), "a\n");
}

#[test]
fn ask_without_a_terminal_keeps() {
    if !overlays() {
        return;
    }
    let user = User::new();
    let outcome = user.run(&[], "echo x > a").succeeded();
    let layers = user.layers();
    assert_eq!(layers.len(), 1);
    assert!(!outcome.stderr.contains("[c]ommit"));
    outcome.says(&format!("bailey changes show {}", layers[0]));
}

#[test]
fn a_quiet_keep_prints_one_line() {
    if !overlays() {
        return;
    }
    let user = User::new();
    user.on_exit("keep");
    user.run(&[], "true").succeeded();
    let outcome = user.run(&["--quiet"], "echo x > a").succeeded();
    assert_eq!(outcome.told().len(), 1, "{}", outcome.stderr);
    outcome.says(&user.layers()[0]);
}

#[test]
fn a_json_keep_prints_one_json_line() {
    if !overlays() {
        return;
    }
    let user = User::new();
    user.on_exit("keep");
    user.run(&[], "true").succeeded();
    let outcome = user
        .run(&["--json"], "echo x > a; ln -s /etc link; rm b")
        .succeeded();
    assert!(outcome.told().is_empty(), "{}", outcome.stderr);
    let report = outcome.json();
    assert_eq!(report["kept"], user.layers()[0]);
    assert_eq!(report["exit_code"], 0);
    let workspace = &report["workspace"];
    assert_eq!(workspace["settled"], "kept");
    assert_eq!(workspace["cap"], 1 << 30);
    let changes = workspace["changes"].as_array().unwrap();
    let kinds: Vec<_> = changes
        .iter()
        .map(|change| (change["path"].as_str().unwrap(), change["change"].as_str()))
        .collect();
    assert_eq!(
        kinds,
        [
            ("a", Some("modified")),
            ("b", Some("deleted")),
            ("link", Some("added"))
        ]
    );
    assert_eq!(changes[2]["marks"][0], "points outside the project");
}

#[test]
fn an_answer_settles_the_changes() {
    if !overlays() {
        return;
    }
    for (answer, contents, layers) in [("c\n", "x\n", 0), ("d\n", "a\n", 0), ("\n", "a\n", 1)] {
        let user = User::new();
        let mut run = Terminal::start(user.script(&["--overlay", "."], "echo x > a"));
        run.expect("[c]ommit").send(answer);
        let (code, seen) = run.finish();
        assert_eq!(code, Some(0), "{seen}");
        assert!(seen.find("modified  a").unwrap() < seen.find("[c]ommit").unwrap());
        assert_eq!(user.read("a"), contents, "{answer:?}");
        assert_eq!(user.layers().len(), layers, "{answer:?}");
    }
}

#[test]
fn an_answer_is_read_after_an_interactive_shell() {
    if !overlays() {
        return;
    }
    let user = User::new();
    let config = user.path("policy.toml");
    let mut command = user.command(&["run", "-c", config.to_str().unwrap(), "--overlay", "."]);
    command.args(["--", "/bin/bash", "--norc", "-i"]);
    let mut run = Terminal::start(command);
    run.send("echo x > a; exit\n")
        .expect("[c]ommit")
        .send("c\n");
    let (code, seen) = run.finish();
    assert_eq!(code, Some(0), "{seen}");
    assert_eq!(user.read("a"), "x\n", "{seen}");
}

#[test]
fn what_the_target_moves_and_replaces_is_committed() {
    if !overlays() {
        return;
    }
    for (script, gone, there) in [
        ("mv a c", "a", "c"),
        ("mkdir new; mv a new/c", "a", "new/c"),
        ("mv dir/inner c; rm -r dir", "dir", "c"),
        ("mv a c; echo new > a", "none", "c"),
        ("mv a b", "a", "b"),
        ("rm link; mkdir link; echo x > link/c", "none", "link/c"),
    ] {
        let user = User::new();
        symlink("dir", user.project("link")).unwrap();
        std::thread::sleep(Duration::from_millis(20));
        user.on_exit("commit");
        user.run(&[], script).succeeded();
        assert!(!user.project(gone).exists(), "{script}");
        assert!(user.project(there).exists(), "{script}");
    }
}

#[test]
fn changes_outlive_a_closed_error_stream() {
    if !overlays() {
        return;
    }
    for on_exit in ["keep", "commit"] {
        let user = User::new();
        user.on_exit(on_exit);
        let mut run = user.script(&["--overlay", "."], "echo x > a; echo ready; read line");
        run.stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        let mut child = run.spawn().unwrap();
        let mut ready = [0; 6];
        child
            .stdout
            .as_mut()
            .unwrap()
            .read_exact(&mut ready)
            .unwrap();
        drop(child.stderr.take());
        child.stdin.take().unwrap().write_all(b"\n").unwrap();
        assert_eq!(child.wait().unwrap().code(), Some(0));
        let kept = user.layers().len();
        match on_exit {
            "keep" => assert_eq!(kept, 1),
            _ => assert_eq!((kept, user.read("a").as_str()), (0, "x\n")),
        }
    }
}

#[test]
fn a_denial_through_a_link_holds_for_what_is_not_there() {
    if !overlays() {
        return;
    }
    let user = User::new();
    symlink("proj", user.path("work/link")).unwrap();
    user.configure(&format!(
        "[workspace]\non_exit = \"commit\"\n[filesystem]\ndeny = [\"{}\"]\n",
        user.path("work/link/secrets").display()
    ));
    user.run(&[], "mkdir secrets; echo x > secrets/keys; echo x > a")
        .succeeded()
        .says("refused: the policy keeps it from being written");
    assert!(!user.project("secrets").exists());
    assert_eq!(user.read("a"), "x\n");
}

#[test]
fn a_kept_layer_takes_no_more_than_it_held() {
    if !overlays() {
        return;
    }
    let user = User::new();
    user.configure("[workspace]\non_exit = \"commit\"\n[resources]\ndisk = \"4MiB\"\n");
    user.run(
        &[],
        "head -c 1048576 /dev/urandom > big; for i in 1 2 3 4 5 6 7 8; do ln big link$i; done; \
         truncate -s 1G sparse",
    )
    .exited(1)
    .says("their files take 9 MiB");
    assert!(!user.project("big").exists());
    let layer = user.path("state/bailey/changes").join(&user.layers()[0]);
    let used = Command::new("du")
        .args(["-sk"])
        .arg(&layer)
        .output()
        .unwrap();
    let used = String::from_utf8(used.stdout).unwrap();
    let kibibytes: u64 = used.split_whitespace().next().unwrap().parse().unwrap();
    assert!(kibibytes < 2048, "{used}");
    user.changes(&["commit"]).succeeded();
    assert_eq!(fs::metadata(user.project("sparse")).unwrap().len(), 1 << 30);
    assert_eq!(
        fs::read(user.project("big")).unwrap(),
        fs::read(user.project("link8")).unwrap()
    );
}

#[test]
fn a_name_that_is_not_text_stays_distinct_in_json() {
    if !overlays() {
        return;
    }
    let user = User::new();
    user.on_exit("discard");
    let outcome = user.run(
        &["--json"],
        "touch \"$(printf '\\376')\" \"$(printf '\\377')\"",
    );
    let changes = &outcome.succeeded().json()["workspace"]["changes"];
    let paths: Vec<_> = (0..2).map(|i| changes[i]["path"].clone()).collect();
    assert_eq!(paths, [serde_json::json!([254]), serde_json::json!([255])]);
}

#[test]
fn the_newest_layer_is_the_last_one_kept() {
    if !overlays() {
        return;
    }
    let user = User::new();
    for i in 0..6 {
        user.keep(&format!("echo {i} > a; echo x > only{i}"));
        let shown = user.changes(&["show"]).succeeded().stdout;
        assert!(shown.contains(&format!("only{i}")), "{shown}");
    }
}

#[test]
fn a_dry_run_leaves_nothing() {
    if !overlays() {
        return;
    }
    let user = User::new();
    let before = user.snapshot();
    let script = "echo x > a; rm -r dir";
    Outcome::of(user.script(&["--dry-run"], script).output().unwrap())
        .succeeded()
        .says("0 added, 1 modified, 1 deleted");
    let config = user.path("policy.toml");
    let mut shell = user.command(&["shell", "-c", config.to_str().unwrap(), "--dry-run"]);
    shell.env("SHELL", "/bin/sh").stdin(Stdio::piped());
    shell.stdout(Stdio::piped()).stderr(Stdio::piped());
    let mut child = shell.spawn().unwrap();
    let mut input = child.stdin.take().unwrap();
    input.write_all(script.as_bytes()).unwrap();
    drop(input);
    let outcome = Outcome::of(child.wait_with_output().unwrap()).succeeded();
    outcome.says("0 added, 1 modified, 1 deleted");
    assert_eq!(user.snapshot(), before);
    assert_eq!(user.layers(), [""; 0]);
}

#[test]
fn a_run_killed_before_settling_leaves_nothing() {
    if !overlays() {
        return;
    }
    let user = User::new();
    let before = user.snapshot();
    user.on_exit("commit");
    let mut run = user.script(&["--overlay", "."], "echo x > a; echo ready; read line");
    run.stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null());
    let mut child = run.spawn().unwrap();
    let mut ready = [0; 6];
    child
        .stdout
        .as_mut()
        .unwrap()
        .read_exact(&mut ready)
        .unwrap();
    child.kill().unwrap();
    child.wait().unwrap();
    assert_eq!(user.snapshot(), before);
    assert!(
        user.changes(&["list"])
            .stdout
            .contains("no changes are kept")
    );
}

const ON_DISK: &str = "[workspace]\nstorage = \"disk\"\n";

#[test]
fn a_layer_on_the_disk_is_settled_like_one_in_memory() {
    if !common::environments() {
        return;
    }
    let user = User::new();
    let script = "echo x > a; rm b; mkdir -p new/closed; echo y > new/closed/y; ln new/closed/y z; \
                  chmod 555 new/closed; ln -s a link; chmod 555 .";
    let before = user.snapshot();
    user.configure(&format!("{ON_DISK}on_exit = \"discard\"\n"));
    user.run(&[], script)
        .succeeded()
        .says("of 20 GiB used")
        .says("dropped the changes");
    user.run(&[], "true").succeeded().says("0 added");
    assert_eq!(user.layers(), [""; 0]);

    user.configure(&format!("{ON_DISK}on_exit = \"keep\"\n"));
    user.run(&[], script).succeeded().says("kept the changes");
    assert_eq!(user.snapshot(), before);
    let [layer] = &user.layers()[..] else {
        panic!("{:?}", user.layers());
    };
    let shown = user.changes(&["show", layer]).succeeded().stdout;
    assert!(!shown.contains("killed"), "{shown}");
    user.changes(&["commit", layer]).succeeded();
    assert_eq!(user.read("new/closed/y"), "y\n");
    assert_eq!(user.layers(), [""; 0]);

    user.configure(&format!("{ON_DISK}on_exit = \"commit\"\n"));
    user.run(&[], "chmod 755 . new/closed; rm link; echo again > a")
        .succeeded();
    assert_eq!(user.read("a"), "again\n");
    assert_eq!(user.layers(), [""; 0]);
}

#[test]
fn a_layer_on_the_disk_outlives_its_bailey() {
    if !common::environments() {
        return;
    }
    let user = User::new();
    user.configure(&format!("{ON_DISK}on_exit = \"commit\"\n"));
    let mut run = user.script(
        &["--overlay", "."],
        "echo x > a; echo ready; read line; echo y > b; echo later; read line",
    );
    run.stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null());
    let mut child = run.spawn().unwrap();
    let mut stdout = child.stdout.take().unwrap();
    let mut stdin = child.stdin.take().unwrap();
    let mut ready = [0; 6];
    stdout.read_exact(&mut ready).unwrap();
    wait_for("the run to have started", || {
        let listed = user.command(&["ps"]).output().unwrap().stdout;
        let listed = String::from_utf8(listed).unwrap();
        listed.contains("sh") && !listed.contains(" starting ")
    });
    child.kill().unwrap();
    child.wait().unwrap();
    let listed = user.changes(&["list"]).stdout;
    assert!(listed.contains("no changes are kept"), "{listed}");
    std::io::Write::write_all(&mut stdin, b"\n").unwrap();
    stdout.read_exact(&mut ready).unwrap();
    drop((stdin, stdout));
    wait_for("the target to end", || {
        let listed = user.changes(&["list"]);
        assert!(!listed.stderr.contains("warning"), "{}", listed.stderr);
        listed.stdout.contains("interrupted")
    });
    assert_eq!(user.read("a"), "a\n");
    let shown = user.changes(&["show"]).succeeded().stdout;
    assert!(
        shown.contains("bailey was killed during the run"),
        "{shown}"
    );
    let differs = user.changes(&["diff"]).succeeded().stdout;
    assert!(
        differs.contains("+x") && differs.contains("+y"),
        "{differs}"
    );
    user.changes(&["commit"]).succeeded();
    assert_eq!(user.read("a") + &user.read("b"), "x\ny\n");
}

#[test]
fn what_cannot_be_committed_stays_in_the_layer() {
    if !common::environments() {
        return;
    }
    let user = User::new();
    user.configure(&format!("{ON_DISK}on_exit = \"keep\"\n"));
    user.run(
        &[],
        "mkfifo pipe; echo x > a; mkdir c; echo work > c/f; chmod 0 c",
    )
    .succeeded();
    let layer = user.layers().pop().unwrap();
    user.changes(&["commit"])
        .succeeded()
        .says("left out: added     c/")
        .says(": 0 added, 1 modified, 0 deleted")
        .says("1 added, 0 modified, 0 deleted");
    let kept = user.path(&format!("state/bailey/changes/{layer}/files/c"));
    fs::set_permissions(&kept, fs::Permissions::from_mode(0o700)).unwrap();
    assert_eq!(fs::read_to_string(kept.join("f")).unwrap(), "work\n");
    user.changes(&["discard", &layer]).succeeded();
    assert_eq!(user.layers(), [""; 0]);
}

/// What a bailey that was killed was deleting is no layer any more, and the next
/// run deletes the rest.
#[test]
fn a_layer_that_was_being_deleted_is_swept() {
    if !common::environments() {
        return;
    }
    let user = User::new();
    user.configure(&format!("{ON_DISK}on_exit = \"discard\"\n"));
    let mut gone = Command::new("true").spawn().unwrap();
    gone.wait().unwrap();
    let store = user.path("state/bailey/changes");
    let left = store.join(format!(".incoming-{}-proj-1-abcd-dropped", gone.id()));
    fs::create_dir_all(left.join("upper/dir")).unwrap();
    fs::write(left.join("lock"), "").unwrap();
    let listed = user.changes(&["list"]).stdout;
    assert!(listed.contains("no changes are kept"), "{listed}");
    user.run(&[], "echo x > a").succeeded();
    assert_eq!(user.layers(), [""; 0]);
}

/// The states that a bailey killed while it keeps a layer leaves behind.
#[test]
fn a_layer_on_the_disk_outlives_a_bailey_that_was_keeping_it() {
    if !common::environments() {
        return;
    }
    let user = User::new();
    user.configure(&format!("{ON_DISK}on_exit = \"keep\"\n"));
    let kept = user.run(&[], "echo x > a").succeeded();
    let mut said = kept.stderr.lines();
    let is_warned = said.any(|line| line.contains("warning") && !line.contains("this kernel"));
    assert!(!is_warned, "{}", kept.stderr);
    let layer = user.layers().pop().unwrap();
    let store = user.path("state/bailey/changes");
    let (kept, live) = (store.join(&layer), store.join(format!(".live-{layer}")));
    let names = |dir: &Path| {
        let mut names: Vec<_> = fs::read_dir(dir)
            .unwrap()
            .map(|entry| entry.unwrap().file_name().into_string().unwrap())
            .collect();
        names.sort();
        names
    };
    assert_eq!(names(&kept), ["files", "record.json"]);

    fs::write(kept.join("lock"), "").unwrap();
    fs::rename(&kept, &live).unwrap();
    let listed = user.changes(&["list"]).stdout;
    assert!(listed.contains(&layer), "{listed}");
    assert!(!live.exists());

    fs::rename(&kept, &live).unwrap();
    fs::rename(live.join("files"), live.join("upper")).unwrap();
    fs::write(live.join("run.json"), "").unwrap();
    user.changes(&["list"])
        .says(live.to_str().unwrap())
        .says("stays until you delete it");
    assert_eq!(fs::read_to_string(live.join("upper/a")).unwrap(), "x\n");
}

#[test]
fn a_run_over_the_cap_of_its_layer_on_the_disk_is_ended() {
    if !common::environments() {
        return;
    }
    let user = User::new();
    user.configure(&format!("{ON_DISK}[resources]\ndisk = \"4MiB\"\n"));
    user.run(
        &[],
        "dd if=/dev/zero of=big bs=1M count=8 2> /dev/null; sleep 20",
    )
    .exited(137)
    .says("may hold 4 MiB")
    .says("kept the changes");
    assert!(!user.project("big").exists());
}

#[test]
fn a_killed_commit_of_a_layer_on_the_disk_keeps_its_contents() {
    if !common::environments() {
        return;
    }
    let user = User::new();
    user.configure(&format!("{ON_DISK}on_exit = \"commit\"\n"));
    let mut child = user
        .script(&["--overlay", ".", "--quiet"], MANY)
        .spawn()
        .unwrap();
    wait_for("the first write", || {
        fs::read_dir(user.project("")).unwrap().count() > 10
    });
    child.kill().unwrap();
    child.wait().unwrap();
    let show = user.changes(&["show"]).succeeded().stdout;
    assert!(show.contains("bailey was killed"), "{show}");
    assert!(!show.contains("contents were lost"), "{show}");
    assert_eq!(user.layers().len(), 1);
}

#[test]
fn a_kept_layer_is_reviewed_and_committed() {
    if !overlays() {
        return;
    }
    let user = User::new();
    user.on_exit("keep");
    let ran = user
        .run(
            &[],
            "echo new > a; rm b; ln -s /etc link; mkdir -m 755 made",
        )
        .succeeded();
    let layer = user.layers().remove(0);
    let store = user.path("state/bailey/changes");
    assert_eq!(fs::metadata(&store).unwrap().mode() & 0o777, 0o700);
    assert_eq!(
        fs::metadata(store.join(&layer)).unwrap().mode() & 0o777,
        0o700
    );
    let stored = fs::metadata(store.join(&layer).join("files/a")).unwrap();
    assert_eq!(stored.mode() & 0o777, 0o600);

    let list = user.changes(&["list"]).succeeded().stdout;
    assert!(list.contains(&layer) && list.contains("kept"), "{list}");
    let show = user.changes(&["show"]).succeeded().stdout;
    for line in ran.stderr.lines().filter(|line| line.starts_with("  ")) {
        assert!(show.contains(line), "no `{line}` in: {show}");
    }
    assert!(show.contains(store.join(&layer).to_str().unwrap()));
    let diff = user.changes(&["diff"]).succeeded().stdout;
    for expected in [
        "--- a/a\n+++ b/a\n",
        "-a\n+new\n",
        "deleted   b",
        "link -> /etc",
        "made/",
    ] {
        assert!(diff.contains(expected), "no `{expected}` in: {diff}");
    }

    user.changes(&["commit"]).succeeded().says("committed");
    assert_eq!(user.read("a"), "new\n");
    assert!(!user.project("b").exists());
    assert_eq!(
        fs::read_link(user.project("link")).unwrap(),
        Path::new("/etc")
    );
    assert_eq!(user.layers(), [""; 0]);
}

#[test]
fn a_kept_layer_is_settled_in_parts() {
    if !overlays() {
        return;
    }
    let user = User::new();
    user.write("lib/old", "old\n");
    let layer = user.keep(
        "mkdir -p src; echo 1 > src/one; echo 2 > src/two; echo lock > lock; echo agent > lib/old",
    );
    user.write("lib/old", "user\n");
    user.changes(&["commit", &layer, "--", "src/one"])
        .succeeded()
        .says("committed a part of")
        .says("still in");
    assert_eq!(user.read("src/one"), "1\n");
    assert!(!user.project("src/two").exists() && !user.project("lock").exists());
    user.changes(&["discard", &layer, "--", "lock"]).succeeded();
    let shown = user.changes(&["show", &layer]).succeeded().stdout;
    assert!(!shown.contains("lock") && !shown.contains("one"), "{shown}");
    user.changes(&["commit", &layer])
        .exited(1)
        .says("--theirs lib/old");
    user.changes(&["commit", &layer, "--", "lock"])
        .exited(1)
        .says("nothing at `lock` was changed");
    user.changes(&["commit", &layer, "--theirs", "lib/old"])
        .succeeded();
    assert_eq!(user.read("src/two"), "2\n");
    assert_eq!(user.read("lib/old"), "agent\n");
    assert_eq!(user.layers(), [""; 0]);
}

#[test]
fn a_part_committed_earlier_keeps_the_rest_from_nothing() {
    if !overlays() {
        return;
    }
    let user = User::new();
    user.write("d/x", "x\n");
    let layer = user.keep("mkdir n; echo 1 > n/x; echo 2 > n/y; chmod 700 d; echo 3 > d/x");
    user.changes(&["commit", &layer, "--", "n/x", "d/x"])
        .succeeded();
    fs::rename(user.project("n"), user.project("moved")).unwrap();
    user.changes(&["commit", &layer]).succeeded();
    assert_eq!(user.read("n/y"), "2\n");
    assert_eq!(user.read("moved/x"), "1\n");
    let mode = fs::metadata(user.project("d"))
        .unwrap()
        .permissions()
        .mode();
    assert_eq!(mode & 0o777, 0o700);
}

#[test]
fn discarding_a_kept_layer() {
    if !overlays() {
        return;
    }
    let user = User::new();
    let layer = user.keep("echo x > a");
    user.changes(&["discard", &layer]).succeeded();
    assert_eq!(user.layers(), [""; 0]);
    assert_eq!(user.read("a"), "a\n");
}

#[test]
fn no_layer_for_the_current_directory_lists_and_fails() {
    if !overlays() {
        return;
    }
    let user = User::new();
    let layer = user.keep("echo x > a");
    let output = user
        .command(&["changes", "show"])
        .current_dir(user.path("work"))
        .output()
        .unwrap();
    let outcome = Outcome::of(output).exited(1).says("name one");
    assert!(outcome.stdout.contains(&layer), "{}", outcome.stdout);
    user.changes(&["show", "../changes"])
        .exited(1)
        .says("no kept layer");
}

#[test]
fn a_leftover_is_swept_and_never_listed() {
    if !overlays() {
        return;
    }
    let user = User::new();
    user.keep("echo x > a");
    let store = user.path("state/bailey/changes");
    let mut gone = Command::new("true").spawn().unwrap();
    gone.wait().unwrap();
    let leftover = store.join(format!(".incoming-{}-proj-1-abcd", gone.id()));
    let live = store.join(format!(".incoming-{}-proj-1-abcd", std::process::id()));
    for dir in [&leftover, &live] {
        fs::create_dir(dir).unwrap();
        fs::write(dir.join("record.json"), "half").unwrap();
    }
    let list = user.changes(&["list"]).succeeded();
    assert_eq!(list.stdout.lines().count(), 2, "{}", list.stdout);
    assert_eq!(list.stderr, "");
    user.run(&[], "echo y > a").succeeded();
    assert!(!leftover.exists() && live.exists());
}

#[test]
fn commits_to_one_project_are_serialised() {
    if !overlays() {
        return;
    }
    let user = User::new();
    let layers = [user.keep("echo one > a"), user.keep("echo two > a")];
    let commits = layers.clone().map(|layer| {
        user.command(&["changes", "commit", &layer])
            .stderr(Stdio::piped())
            .spawn()
            .unwrap()
    });
    let outcomes = commits.map(|child| Outcome::of(child.wait_with_output().unwrap()));
    let refused: Vec<_> = outcomes
        .iter()
        .filter(|outcome| outcome.code != Some(0))
        .collect();
    assert_eq!(refused.len(), 1);
    assert!(refused[0].stderr.contains("a: changed in the project too"));
    assert_eq!(user.layers().len(), 1);
}

/// A project whose commit takes long enough to be met part way.
const MANY: &str = "i=0; while [ $i -lt 4000 ]; do echo $i > f$i; i=$((i+1)); done";

/// Start committing a layer of many files, and return once it is writing.
fn committing(user: &User) -> (String, Child) {
    let layer = user.keep(MANY);
    let child = user
        .command(&["changes", "commit", &layer])
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    wait_for("the first write", || {
        fs::read_dir(user.project("")).unwrap().count() > 10
    });
    (layer, child)
}

#[test]
fn an_interrupt_waits_for_the_commit() {
    if !overlays() {
        return;
    }
    let user = User::new();
    let (_, mut child) = committing(&user);
    unsafe { libc::kill(child.id() as i32, libc::SIGINT) };
    child.wait().unwrap();
    assert!((0..4000).all(|i| user.project(&format!("f{i}")).exists()));
}

#[test]
fn a_commit_killed_part_way_is_partial() {
    if !overlays() {
        return;
    }
    let user = User::new();
    let (layer, mut child) = committing(&user);
    child.kill().unwrap();
    child.wait().unwrap();
    assert!(user.record(&layer)["state"]["partial"].is_object());
    assert!(user.changes(&["list"]).stdout.contains("partial"));
    user.changes(&["commit"]).exited(1).says("began before");
    let diff = user.changes(&["diff"]).succeeded().stdout;
    assert!(diff.contains("+3999"), "{}", diff.len());
    fs::write(
        user.project(&format!(".bailey-commit-{layer}-0123456789abcdef")),
        "half",
    )
    .unwrap();
    user.changes(&["discard"]).succeeded();
    assert_eq!(user.layers(), [""; 0]);
    let names = fs::read_dir(user.project("")).unwrap();
    let names = names.map(|entry| entry.unwrap().file_name().into_string().unwrap());
    assert!(!names.into_iter().any(|name| name.starts_with(".bailey")));
}

#[test]
fn an_end_of_run_commit_killed_part_way_leaves_a_record() {
    if !overlays() {
        return;
    }
    let user = User::new();
    user.on_exit("commit");
    let mut child = user
        .script(&["--overlay", ".", "--quiet"], MANY)
        .spawn()
        .unwrap();
    wait_for("the first write", || {
        fs::read_dir(user.project("")).unwrap().count() > 10
    });
    child.kill().unwrap();
    child.wait().unwrap();
    let show = user.changes(&["show"]).succeeded().stdout;
    assert!(show.contains("bailey was killed"), "{show}");
    assert!(show.contains("contents were lost"), "{show}");
    assert!((0..4000).all(|i| show.contains(&format!("  added     f{i}\n"))));
    user.changes(&["diff"]).exited(1).says("were lost");
}

#[test]
fn a_failed_commit_is_partial() {
    if unsafe { libc::geteuid() } == 0 {
        return common::skip("a superuser can write every directory");
    }
    if !overlays() {
        return;
    }
    let user = User::new();
    user.write("closed/a", "a\n");
    let closed = user.project("closed");
    let mode = |mode| fs::set_permissions(&closed, fs::Permissions::from_mode(mode)).unwrap();
    user.on_exit("commit");
    let script = "echo x > a; echo x > closed/a; echo x > z; echo ready; read line";
    let mut run = user.script(&["--overlay", "."], script);
    run.stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let mut child = run.spawn().unwrap();
    let mut ready = [0; 6];
    let stdout = child.stdout.as_mut().unwrap();
    stdout.read_exact(&mut ready).unwrap();
    mode(0o500);
    child.stdin.take().unwrap().write_all(b"\n").unwrap();
    let outcome = Outcome::of(child.wait_with_output().unwrap());
    mode(0o700);
    outcome.exited(1).says("not committed");
    assert_eq!(user.read("closed/a"), "a\n");
}

#[test]
fn a_commit_never_leaves_the_project() {
    if !overlays() {
        return;
    }
    let outside = tempfile::tempdir().unwrap();
    fs::write(outside.path().join("inner"), "outside\n").unwrap();
    let before = snapshot(outside.path());

    let user = User::new();
    let layer = user.keep("echo x > dir/inner; echo x > dir/new");
    fs::rename(user.project("dir"), user.project("moved")).unwrap();
    symlink(outside.path(), user.project("dir")).unwrap();
    let project = user.snapshot();
    user.changes(&["commit", &layer]).exited(1);
    assert_eq!(user.snapshot(), project);
    assert_eq!(snapshot(outside.path()), before);

    let user = User::new();
    symlink(outside.path().join("inner"), user.project("dir/link")).unwrap();
    symlink(outside.path(), user.project("dir/all")).unwrap();
    user.keep("rm -r dir");
    user.changes(&["commit"]).succeeded();
    assert!(!user.project("dir").exists());
    assert_eq!(snapshot(outside.path()), before);
}

#[test]
fn a_kept_layer_keeps_its_denials() {
    if !overlays() {
        return;
    }
    let user = User::new();
    user.configure(&format!(
        "[workspace]\non_exit = \"keep\"\n[filesystem]\ndeny = [\"{}\"]\n",
        user.project(".env").display()
    ));
    user.run(&[], "echo x > .env; echo x > a")
        .succeeded()
        .says("refused: the policy keeps it from being written");
    user.configure("");
    user.changes(&["commit"]).succeeded().says("left out");
    assert!(!user.project(".env").exists());
    assert_eq!(user.read("a"), "x\n");
}

#[test]
fn a_mode_000_directory_is_left_as_it_was() {
    if !overlays() || unsafe { libc::geteuid() } == 0 {
        return;
    }
    let user = User::new();
    user.on_exit("commit");
    user.run(&[], "echo x > dir/inner; chmod 0 dir; echo x > a")
        .succeeded()
        .says("cannot be committed");
    assert_eq!(user.read("dir/inner"), "inner\n");
    assert_eq!(user.read("a"), "x\n");
}

#[test]
fn a_working_copy_survives_a_session() {
    if !overlays() {
        return;
    }
    let user = User::new();
    let git = |args: &[&str]| {
        let output = Command::new("git")
            .args(["-c", "user.name=t", "-c", "user.email=t@localhost"])
            .args(args)
            .env("HOME", user.path("home"))
            .env_remove("GIT_DIR")
            .current_dir(user.project(""))
            .output()
            .unwrap();
        assert!(output.status.success(), "{output:?}");
        String::from_utf8(output.stdout).unwrap()
    };
    if Command::new("git").arg("--version").output().is_err() {
        return common::skip("git is not installed");
    }
    git(&["init", "-q"]);
    git(&["add", "."]);
    git(&["commit", "-qm", "first"]);
    let session = "set -e; echo new > a; rm b; rm -rf dir; mkdir dir; echo x > dir/x; git add -A; \
                   git -c user.name=t -c user.email=t@localhost commit -qm second; echo loose > \
                   loose; git status --porcelain; git log --format=%s";
    user.on_exit("keep");
    let inside = user.run(&[], session).succeeded().stdout;
    assert_eq!(git(&["log", "--format=%s"]), "first\n");
    let diff = user.changes(&["diff"]).succeeded().stdout;
    assert!(diff.contains("-a\n+new\n"), "{diff}");
    user.changes(&["commit"]).succeeded();
    let outside = git(&["status", "--porcelain"]) + &git(&["log", "--format=%s"]);
    assert_eq!(inside, outside);
    git(&["fsck", "--strict"]);
}

#[test]
fn a_target_cannot_forge_what_the_layer_records() {
    if !overlays() {
        return;
    }
    let user = User::new();
    user.on_exit("commit");
    let script = "import os, stat\n\
                  def attempt(name, step):\n    try:\n        step()\n        print(name, 'done')\n    \
                  except OSError as error:\n        print(name, error.errno)\n\
                  attempt('device', lambda: os.mknod('b2', stat.S_IFCHR, 0))\n\
                  for name in (b'user.overlay.opaque', b'trusted.overlay.opaque'):\n    \
                  attempt('attribute', lambda: os.setxattr('dir', name, b'y'))\n\
                  open('dir/new', 'w').write('x')\n";
    let outcome = user
        .run(&[], &format!("python3 -c \"{script}\""))
        .succeeded();
    assert!(outcome.stdout.contains("device 1"), "{}", outcome.stdout);
    assert_eq!(user.read("dir/inner"), "inner\n");
    assert_eq!(user.read("dir/new"), "x");
}

/// A program that fails on a terminal is met with the command that explains it.
#[test]
fn a_failed_program_is_followed_by_the_command_that_explains_it() {
    if !overlays() {
        return;
    }
    let user = User::new();
    let failing = ["run", "/bin/sh", "-c", "exit 3"];
    let (code, said) = Terminal::start(user.command(&failing)).finish();
    assert_eq!(code, Some(3), "{said}");
    assert!(
        said.contains("bailey run --explain /bin/sh -c 'exit 3'"),
        "{said}"
    );
    let quiet = ["run", "--quiet", "/bin/sh", "-c", "exit 3"];
    let (code, said) = Terminal::start(user.command(&quiet)).finish();
    assert_eq!(code, Some(3), "{said}");
    assert!(!said.contains("--explain"), "{said}");
}

#[test]
fn a_file_removed_during_the_run_is_not_restored() {
    if !overlays() {
        return;
    }
    let user = User::new();
    let layer = user.keep("echo x >> a; chmod 600 b; echo x > new");
    for name in ["a", "b"] {
        fs::remove_file(user.project(name)).unwrap();
    }
    user.changes(&["commit", &layer])
        .exited(1)
        .says("a: not in the project, which may have had it")
        .says("b: not in the project, which may have had it");
    assert!(!user.project("a").exists() && !user.project("new").exists());
}

#[test]
fn a_mount_inside_the_project_conflicts() {
    if !overlays() {
        return;
    }
    let user = User::new();
    let layer = user.keep("rm -r dir");
    let mut command = Command::new("unshare");
    let configured = user.command(&[]);
    for (name, value) in configured.get_envs() {
        match value {
            Some(value) => command.env(name, value),
            None => command.env_remove(name),
        };
    }
    let output = command
        .current_dir(user.project(""))
        .args(["-rm", "sh", "-c"])
        .arg("mount -t tmpfs none dir && exec \"$0\" changes commit \"$1\"")
        .args([env!("CARGO_BIN_EXE_bailey"), &layer])
        .output()
        .unwrap();
    Outcome::of(output).exited(1).says("crossing a mount");
    assert_eq!(user.read("dir/inner"), "inner\n");
}

#[test]
fn the_hook_sees_the_committed_directory() {
    if !overlays() {
        return;
    }
    let user = User::new();
    user.configure(&format!(
        "[workspace]\non_exit = \"commit\"\n[hooks]\npost_exit = [\"cat {} > {}; echo \
         $BAILEY_EXIT_CODE >> {}\"]\n",
        user.project("a").display(),
        user.path("seen").display(),
        user.path("seen").display()
    ));
    user.run(&[], "echo x > a").succeeded();
    let seen = fs::read_to_string(user.path("seen")).unwrap();
    assert_eq!(seen, "x\n0\n");
}

#[test]
fn a_session_with_an_edit_beside_it_is_refused_from_a_shell() {
    if !overlays() {
        return;
    }
    let user = User::new();
    user.on_exit("commit");
    let config = user.path("policy.toml");
    let mut shell = user.command(&["shell", "-c", config.to_str().unwrap(), "--overlay", "."]);
    shell
        .env("SHELL", "/bin/sh")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let mut child = shell.spawn().unwrap();
    let mut input = child.stdin.take().unwrap();
    input.write_all(b"echo theirs > a; echo ready\n").unwrap();
    let mut ready = [0; 6];
    let stdout = child.stdout.as_mut().unwrap();
    stdout.read_exact(&mut ready).unwrap();
    user.write("a", "mine\n");
    drop(input);
    Outcome::of(child.wait_with_output().unwrap())
        .exited(1)
        .says("a: changed in the project too");
    assert_eq!(user.read("a"), "mine\n");
}

#[test]
fn show_names_what_set_each_part_of_the_workspace() {
    let user = User::new();
    let inner = user.project("bailey.toml");
    fs::write(&inner, "[workspace]\non_exit = \"keep\"\n").unwrap();
    let trusted = user.command(&["trust", inner.to_str().unwrap()]).output();
    assert!(trusted.unwrap().status.success());
    fs::create_dir_all(user.path("config/bailey")).unwrap();
    let global = user.path("config/bailey/config.toml");
    fs::write(
        &global,
        format!(
            "[workspace]\noverlay = \"{0}\"\non_exit = \"commit\"\n[resources]\ndisk = \
             \"2GiB\"\n[filesystem]\nread = [\"{0}\"]\n",
            user.path("work/proj").display()
        ),
    )
    .unwrap();
    let show = Outcome::of(user.command(&["show", "/bin/true"]).output().unwrap()).succeeded();
    let line = |start: &str| {
        let found = show.stdout.lines().find(|line| line.contains(start));
        found.unwrap_or_else(|| panic!("no `{start}` in: {}", show.stdout))
    };
    assert!(line("overlay: ").contains(global.to_str().unwrap()));
    assert!(line("on_exit: keep").contains(inner.to_str().unwrap()));
    assert!(line("disk: 2 GiB").contains(global.to_str().unwrap()));
    assert!(line("note: ").contains("work/proj"));
}

#[test]
fn a_closed_project_directory_does_not_lose_the_changes() {
    if !overlays() {
        return;
    }
    let user = User::new();
    let layer = user.keep("echo x > saved; chmod 000 .");
    let shown = user.changes(&["show", &layer]).succeeded().stdout;
    assert!(shown.contains("added     saved"), "{shown}");
    assert!(shown.contains("modified  ./"), "{shown}");
    user.changes(&["diff", &layer]).succeeded();
}

#[test]
fn a_denied_path_that_cannot_be_read_does_not_lose_the_rest() {
    if !overlays() {
        return;
    }
    let user = User::new();
    let denied = user.project("absent");
    user.configure(&format!(
        "[workspace]\non_exit = \"keep\"\n[filesystem]\ndeny = [\"{}\"]\n",
        denied.display()
    ));
    user.run(&[], "echo x > saved; echo y > absent; chmod 000 absent")
        .succeeded();
    let layer = user.layers().remove(0);
    let files = user.path("state/bailey/changes").join(layer).join("files");
    assert!(files.join("saved").exists());
}

#[test]
fn an_absent_read_only_path_is_not_committed() {
    if !overlays() {
        return;
    }
    let user = User::new();
    user.configure(&format!(
        "[workspace]\non_exit = \"commit\"\n[filesystem]\nread_only = [\"{}\"]\n",
        user.project(".git").display()
    ));
    user.run(
        &[],
        "mkdir -p .git/hooks; echo x > .git/hooks/pre-commit; echo y > c",
    )
    .succeeded()
    .says("the policy keeps it from being written");
    assert_eq!(user.read("c"), "y\n");
    assert!(!user.project(".git").exists());
}

#[test]
fn an_interrupted_commit_is_finished_first() {
    if !overlays() {
        return;
    }
    let user = User::new();
    let layer = user.keep("for i in $(seq 1500); do echo $i > f$i; done");
    let mut commit = user
        .command(&["changes", "commit", &layer])
        .spawn()
        .unwrap();
    wait_for("the first write", || user.project("f1").exists());
    unsafe { libc::kill(commit.id() as i32, libc::SIGINT) };
    commit.wait().unwrap();
    assert_eq!(user.layers(), [""; 0]);
    assert_eq!(user.read("f1500"), "1500\n");
}

#[test]
fn what_was_typed_for_the_target_is_not_an_answer() {
    if !overlays() {
        return;
    }
    let user = User::new();
    let script = "echo ready; sleep 1; echo x > a";
    let mut run = Terminal::start(user.script(&["--overlay", "."], script));
    run.expect("ready").send("c\n");
    run.expect("[c]ommit").send("\n");
    let (code, seen) = run.finish();
    assert_eq!(code, Some(0), "{seen}");
    assert_eq!(user.read("a"), "a\n");
    assert_eq!(user.layers().len(), 1);
}

#[test]
fn a_raw_terminal_can_still_answer() {
    if !overlays() {
        return;
    }
    let user = User::new();
    let script = "echo x > a; stty raw -echo; kill -9 $$";
    let mut run = Terminal::start(user.script(&["--overlay", "."], script));
    run.expect("[c]ommit").send("c\r");
    let (code, seen) = run.finish();
    assert_eq!(code, Some(137), "{seen}");
    assert_eq!(user.read("a"), "x\n");
}

#[test]
fn a_tool_linked_out_of_the_project_runs() {
    if !overlays() {
        return;
    }
    let user = User::new();
    user.on_exit("discard");
    user.write("tool", "#!/bin/sh\necho '#' >> \"$0\"; echo ran\n");
    fs::set_permissions(user.project("tool"), fs::Permissions::from_mode(0o755)).unwrap();
    let link = user.path("home/tool");
    symlink(user.project("tool"), &link).unwrap();
    let before = user.read("tool");
    let config = user.path("policy.toml");
    let mut run = user.command(&[
        "run",
        "-c",
        config.to_str().unwrap(),
        "--overlay",
        ".",
        "--",
    ]);
    let outcome = Outcome::of(run.arg(&link).output().unwrap()).succeeded();
    assert_eq!(outcome.stdout, "ran\n");
    assert_eq!(user.read("tool"), before);
}

#[test]
fn a_layer_holds_a_bounded_number_of_entries() {
    if !overlays() {
        return;
    }
    let user = User::new();
    user.configure("[workspace]\non_exit = \"discard\"\n[resources]\ndisk = \"1MiB\"\n");
    user.run(
        &["--quiet"],
        "for i in $(seq 1100); do true > f$i || exit 9; done 2> /dev/null",
    )
    .exited(9);
}

#[test]
fn a_diff_whose_reader_leaves_ends_quietly() {
    if !overlays() {
        return;
    }
    let user = User::new();
    let layer = user.keep("seq 100000 > a; seq 100000 > b");
    let mut diff = user
        .command(&["changes", "diff", &layer])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let mut start = [0; 16];
    diff.stdout.take().unwrap().read_exact(&mut start).unwrap();
    let outcome = Outcome::of(diff.wait_with_output().unwrap()).succeeded();
    assert_eq!(outcome.stderr, "");
}

#[test]
fn a_run_that_changes_nothing_keeps_a_sticky_bit() {
    if !overlays() {
        return;
    }
    let user = User::new();
    user.on_exit("commit");
    let sticky = fs::Permissions::from_mode(0o1777);
    fs::set_permissions(user.project(""), sticky).unwrap();
    user.run(&[], "true").succeeded();
    let mode = fs::metadata(user.project("")).unwrap().mode();
    assert_eq!(mode & 0o7777, 0o1777);
}
