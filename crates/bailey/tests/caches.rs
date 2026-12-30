//! Caches that sandboxes share, and what keeps them apart from the host.
#![cfg(target_os = "linux")]

mod common;

use std::fs;
use std::io::Read;
use std::os::unix::fs::PermissionsExt;
use std::path::PathBuf;
use std::process::{Command, Stdio};

fn isolation() -> bool {
    let available = bailey::backend::isolation::available();
    if !available {
        common::skip("isolation unavailable on this host");
    }
    available
}

struct User {
    dir: tempfile::TempDir,
}

struct Said {
    code: Option<i32>,
    stdout: String,
    stderr: String,
}

impl Said {
    #[track_caller]
    fn succeeded(self) -> Self {
        assert_eq!(self.code, Some(0), "{}", self.stderr);
        self
    }

    #[track_caller]
    fn refused(self, why: &str) {
        assert_ne!(self.code, Some(0), "{}", self.stderr);
        assert!(self.stderr.contains(why), "no `{why}` in {}", self.stderr);
    }
}

impl User {
    /// A user with two projects, whose global config is `config`.
    fn new(config: &str) -> Self {
        let user = Self {
            dir: tempfile::tempdir().unwrap(),
        };
        for dir in ["home/one", "home/two", "home/.tool", "config/bailey"] {
            fs::create_dir_all(user.path(dir)).unwrap();
        }
        fs::create_dir(user.path("runtime")).unwrap();
        fs::set_permissions(user.path("runtime"), fs::Permissions::from_mode(0o700)).unwrap();
        fs::write(user.path("home/.tool/mine"), "host").unwrap();
        user.configure(config);
        user
    }

    fn path(&self, name: &str) -> PathBuf {
        self.dir.path().canonicalize().unwrap().join(name)
    }

    fn configure(&self, config: &str) {
        fs::write(self.path("config/bailey/config.toml"), config).unwrap();
    }

    fn command(&self, project: &str, args: &[&str]) -> Command {
        let mut command = Command::new(env!("CARGO_BIN_EXE_bailey"));
        command
            .env_clear()
            .env("PATH", "/usr/bin:/bin")
            .env("HOME", self.path("home"))
            .env("SHELL", "/bin/sh")
            .env("XDG_CONFIG_HOME", self.path("config"))
            .env("XDG_STATE_HOME", self.path("state"))
            .env("XDG_DATA_HOME", self.path("data"))
            .env("XDG_RUNTIME_DIR", self.path("runtime"))
            .current_dir(self.path("home").join(project))
            .stdin(Stdio::null())
            .args(args);
        command
    }

    fn bailey(&self, project: &str, args: &[&str]) -> Said {
        let output = self.command(project, args).output().unwrap();
        Said {
            code: output.status.code(),
            stdout: String::from_utf8(output.stdout).unwrap(),
            stderr: String::from_utf8(output.stderr).unwrap(),
        }
    }

    fn run(&self, project: &str, script: &str) -> Said {
        self.bailey(project, &["run", "--quiet", "/bin/sh", "-c", script])
    }

    fn enter(&self, project: &str, script: &str) -> Said {
        self.bailey(project, &["env", "enter", "--", "/bin/sh", "-c", script])
    }

    fn store(&self, path: &str) -> PathBuf {
        self.path("state/bailey/caches").join(path)
    }
}

impl Drop for User {
    fn drop(&mut self) {
        for project in ["one", "two"] {
            let _ = self.command(project, &["env", "stop"]).output();
            let _ = self
                .command(project, &["env", "remove", "--force"])
                .output();
        }
    }
}

const TOOL: &str = "[caches]\ntool = \"~/.tool\"\n";

#[test]
fn runs_share_a_cache_and_not_the_hosts() {
    if !isolation() {
        return;
    }
    let user = User::new(TOOL);
    user.run("one", "ls ~/.tool; echo shared > ~/.tool/file")
        .succeeded();
    let said = user.run("two", "cat ~/.tool/file; ls ~/.tool").succeeded();
    assert_eq!(said.stdout, "shared\nfile\n", "{}", said.stderr);
    assert_eq!(fs::read_dir(user.path("home/.tool")).unwrap().count(), 1);

    user.configure("[caches]\nother = \"~/.tool\"\n");
    assert_eq!(user.run("two", "ls ~/.tool").succeeded().stdout, "");
    user.configure("");
    let said = user.run("two", "ls ~/.tool; echo own > ~/.tool/own");
    assert_eq!(said.stdout, "", "{}", said.stderr);
    assert!(!user.store("tool/files/own").exists());
}

#[test]
fn a_place_must_be_beneath_the_home_and_apart() {
    let user = User::new("");
    for (config, why) in [
        (
            "tool = \"/usr/lib/cache\"",
            "the cache `tool` at `/usr/lib/cache` is not beneath your home",
        ),
        ("tool = \"~\"", "is not beneath your home"),
        ("a = \"~/.a\"\nb = \"~/.a/b\"", "the cache `b`"),
        ("a = \"~/.a\"\nb = \"~/.a\"", "is within the cache"),
        ("tool = true", "or `false` to drop it"),
        ("\"../up\" = \"~/.a\"", "a name is up to"),
        ("tool = \"${NOT_SET_HERE}/x\"", "NOT_SET_HERE"),
    ] {
        user.configure(&format!("[caches]\n{config}\n"));
        user.bailey("one", &["show", "/bin/sh"]).refused(why);
    }
}

#[test]
fn a_nearer_config_moves_or_drops_a_cache() {
    let user = User::new("[caches]\ntool = \"~/.tool\"\nnpm = \"~/.npm\"\n");
    fs::write(
        user.path("home/one/bailey.toml"),
        "[caches]\nnpm = false\ntool = \"~/.moved\"\n",
    )
    .unwrap();
    user.bailey("one", &["trust", "bailey.toml"]).succeeded();
    let said = user.bailey("one", &["show", "/bin/sh"]).succeeded();
    assert!(
        said.stdout
            .contains("shared caches:\n  tool at ~/.moved\nnetwork:"),
        "{}",
        said.stdout
    );
}

#[test]
fn a_cache_needs_a_place_of_its_own() {
    if !isolation() {
        return;
    }
    let user = User::new(TOOL);
    user.bailey("one", &["run", "--no-isolate", "/bin/true"])
        .refused("drop them from `[caches]`");
    user.configure("[caches]\ntool = \"~/.tool/cache\"\n[filesystem]\nread = [\"~/.tool\"]\n");
    user.bailey("one", &["run", "/bin/true"]).refused("lies in");
    assert!(!user.path("home/.tool/cache").exists());

    fs::create_dir(user.path("home/.tool/bin")).unwrap();
    for key in ["read", "read_only"] {
        user.configure(&format!("{TOOL}[filesystem]\n{key} = [\"~/.tool/bin\"]\n"));
        user.bailey("one", &["run", "/bin/true"]).refused("holds");
    }
    user.configure(&format!(
        "{TOOL}[[fuse]]\nat = \"~/.tool\"\ncommand = [\"/bin/false\"]\n"
    ));
    assert_ne!(user.bailey("one", &["run", "/bin/true"]).code, Some(0));

    let program = "cp /bin/true ~/.tool/program; ls ~/.tool; ~/.tool/program && echo ran";
    user.configure(&format!("{TOOL}[filesystem]\nread = [\"~/.tool\"]\n"));
    let said = user.run("one", program);
    let enforced = bailey::backend::probe::landlock_abi().is_some();
    let ran = if enforced { "" } else { "ran\n" };
    assert_eq!(said.stdout, format!("program\n{ran}"), "{}", said.stderr);
    user.configure(&format!("{TOOL}[filesystem]\nexecute = [\"~/.tool\"]\n"));
    let said = user.run("one", program).succeeded();
    assert_eq!(said.stdout, "program\nran\n", "{}", said.stderr);
}

#[test]
fn a_reset_and_an_audit_leave_the_caches_out() {
    let user = User::new(TOOL);
    fs::write(
        user.path("home/one/bailey.toml"),
        "[filesystem]\nreset = true\n",
    )
    .unwrap();
    user.bailey("one", &["trust", "bailey.toml"]).succeeded();
    let said = user.bailey("one", &["show", "/bin/sh"]).succeeded();
    assert!(!said.stdout.contains("shared caches"), "{}", said.stdout);

    let said = user.bailey("two", &["audit", "/bin/true"]);
    assert!(
        said.stderr.contains("the shared caches are left out"),
        "{}",
        said.stderr
    );
    assert!(!said.stderr.contains("--no-isolate"), "{}", said.stderr);
}

#[test]
fn clearing_names_the_run_that_uses_a_cache() {
    if !isolation() {
        return;
    }
    let user = User::new(TOOL);
    let mut run = user
        .command(
            "one",
            &[
                "run",
                "--name",
                "busy",
                "/bin/sh",
                "-c",
                "echo up; read go; true",
            ],
        )
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    run.stdout
        .as_mut()
        .unwrap()
        .read_exact(&mut [0; 3])
        .unwrap();
    user.bailey("two", &["cache", "clear", "tool"])
        .refused("`tool` is in use by the run `busy`");
    drop(run.stdin.take());
    assert!(run.wait().unwrap().success());
    user.bailey("two", &["cache", "clear", "tool"]).succeeded();
}

#[test]
fn what_containers_leave_is_counted_and_cleared() {
    if !common::environments() {
        return;
    }
    let user = User::new(TOOL);
    let created = user.bailey("one", &["env", "create", "--containers"]);
    if created.code != Some(0) {
        common::skip(&format!("no ids for containers: {}", created.stderr));
        return;
    }
    user.enter(
        "one",
        "unshare --map-auto --map-root-user sh -c 'mkdir ~/.tool/theirs; \
         head -c 3000000 /dev/urandom > ~/.tool/theirs/big; \
         chown -R 1000:1000 ~/.tool/theirs ~/.tool; chmod 700 ~/.tool/theirs ~/.tool'",
    )
    .succeeded();
    user.bailey("one", &["env", "stop"]).succeeded();
    let listed = user.bailey("one", &["cache", "list"]).succeeded().stdout;
    assert!(listed.contains("2.9 MiB"), "{listed}");
    user.run("two", "true").refused("`bailey cache clear tool`");
    user.bailey("one", &["cache", "clear", "tool"]).succeeded();
    user.run("two", "touch ~/.tool/file").succeeded();
}

#[test]
fn the_store_is_hidden() {
    if !isolation() {
        return;
    }
    let user = User::new(TOOL);
    user.run("one", "echo secret > ~/.tool/file").succeeded();
    let state = user.path("state").display().to_string();
    for grant in ["--allow-read", "--allow-write"] {
        let script = format!(
            "find {state} -name file; touch {state}/bailey/caches/x {state}/bailey/caches/tool/x"
        );
        let args = ["run", grant, &state, "/bin/sh", "-c", &script];
        let said = user.bailey("two", &args);
        assert_eq!(said.stdout, "", "{}", said.stderr);
    }
    assert!(!user.store("x").exists() && !user.store("tool/x").exists());
}

#[test]
fn environments_share_a_cache_and_its_locks() {
    if !common::environments() {
        return;
    }
    let user = User::new(TOOL);
    for project in ["one", "two"] {
        user.bailey(project, &["env", "create"]).succeeded();
    }
    let said = user.enter("one", "echo shared > ~/.tool/file").succeeded();
    assert!(
        said.stderr.contains(
            "bailey: shared caches: tool at ~/.tool; every sandbox that names one can change"
        ),
        "{}",
        said.stderr
    );
    let mut first = user
        .command(
            "one",
            &[
                "env",
                "enter",
                "--quiet",
                "--",
                "sh",
                "-c",
                "exec flock ~/.tool/lock sh -c 'echo held; read go; true'",
            ],
        )
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    let mut stdout = first.stdout.take().unwrap();
    stdout.read_exact(&mut [0; 5]).unwrap();
    let said = user
        .enter(
            "two",
            "cat ~/.tool/file; flock -n ~/.tool/lock true || echo waits",
        )
        .succeeded();
    assert_eq!(said.stdout, "shared\nwaits\n", "{}", said.stderr);

    let listed = user.bailey("one", &["cache", "list"]).succeeded().stdout;
    assert!(listed.contains("one, two"), "{listed}");
    user.bailey("one", &["cache", "clear", "tool"])
        .refused("`tool` is in use by the environment `one`");
    assert!(user.store("tool/files/file").exists());
    drop(first.stdin.take());
    assert!(first.wait().unwrap().success());

    let nested = "unshare -Urm sh -c 'cd ~/.tool && ls -a .. ; mount -o remount,bind,suid,dev .; \
                  cat ../../lock' 2>/dev/null; true";
    let said = user.enter("two", nested).succeeded();
    assert!(!said.stdout.contains("caches"), "{}", said.stdout);

    user.bailey("one", &["cache", "clear"]).succeeded();
    assert_eq!(fs::read_dir(user.store("tool/files")).unwrap().count(), 0);
    let said = user.enter("two", "ls ~/.tool").succeeded();
    assert_eq!(said.stdout, "");
}

#[test]
fn a_cache_over_the_cap_is_refused_until_it_is_cleared() {
    if !isolation() {
        return;
    }
    let user = User::new(&format!("{TOOL}[resources]\ncaches = \"1MiB\"\n"));
    user.run("one", "head -c 3000000 /dev/urandom > ~/.tool/big")
        .succeeded();
    fs::remove_file(user.store(".measured")).unwrap();
    user.run("one", "true").refused("`bailey cache clear NAME`");
    if common::environments() {
        user.bailey("two", &["env", "create"]).succeeded();
        user.enter("two", "true")
            .refused("`bailey cache clear NAME`");
    }
    user.bailey("one", &["cache", "clear", "tool"]).succeeded();
    user.run("one", "true").succeeded();
    user.bailey("one", &["cache", "clear", "gone"])
        .refused("no cache is called `gone`");
}

#[test]
fn a_cache_that_was_closed_opens_again() {
    if !isolation() {
        return;
    }
    let user = User::new(TOOL);
    user.run("one", "mkdir ~/.tool/dir; chmod 0 ~/.tool/dir ~/.tool")
        .succeeded();
    user.run("two", "touch ~/.tool/file").succeeded();
    user.bailey("one", &["cache", "clear"]).succeeded();
    assert_eq!(fs::read_dir(user.store("tool/files")).unwrap().count(), 0);
}
