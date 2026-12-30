//! Tests for persistent environments and `bailey env`.
//!
//! Each test gives its environments a home, a store and a project of their
//! own. They skip where the kernel or the store's filesystem cannot hold one.
mod common;
#[path = "common/terminal.rs"]
mod terminal;

use std::ffi::OsStr;
use std::fs;
use std::io::Read;
use std::net::{TcpListener, UdpSocket};
use std::os::fd::AsRawFd;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::os::unix::net::UnixListener;
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Output, Stdio};
use std::time::{Duration, Instant};

use common::environments;
use serde_json::Value;

use terminal::Terminal;

/// A user with a home, a store and a project, and one environment, `work`.
struct User {
    dir: tempfile::TempDir,
}

impl User {
    fn new() -> Self {
        let user = Self::without_environment();
        user.env(&["create", "work"]).succeeded();
        user
    }

    fn without_environment() -> Self {
        let dir = tempfile::tempdir().unwrap();
        for private in ["runtime", "home", "work/proj", "config/bailey"] {
            let path = dir.path().join(private);
            fs::create_dir_all(&path).unwrap();
            fs::set_permissions(&path, fs::Permissions::from_mode(0o700)).unwrap();
        }
        let user = Self { dir };
        user.write("a", "a\n");
        user.write("b", "b\n");
        user
    }

    fn path(&self, name: &str) -> PathBuf {
        self.dir.path().canonicalize().unwrap().join(name)
    }

    fn project(&self, name: &str) -> PathBuf {
        self.path("work/proj").join(name)
    }

    fn store(&self, name: &str) -> PathBuf {
        self.path("state/bailey/envs/work").join(name)
    }

    fn write(&self, name: &str, text: &str) {
        fs::write(self.project(name), text).unwrap();
    }

    fn read(&self, name: &str) -> String {
        fs::read_to_string(self.project(name)).unwrap()
    }

    fn configure(&self, config: &str) -> &Self {
        fs::write(self.path("config/bailey/config.toml"), config).unwrap();
        self
    }

    fn command(&self, args: &[&str]) -> Command {
        let mut command = Command::new(env!("CARGO_BIN_EXE_bailey"));
        command
            .current_dir(self.project(""))
            .env("HOME", self.path("home"))
            .env("SHELL", "/bin/sh")
            .env("XDG_CONFIG_HOME", self.path("config"))
            .env("XDG_DATA_HOME", self.path("data"))
            .env("XDG_STATE_HOME", self.path("state"))
            .env("XDG_RUNTIME_DIR", self.path("runtime"))
            .env_remove("BAILEY_SANDBOX")
            .stdin(Stdio::null())
            .args(args);
        command
    }

    fn env(&self, args: &[&str]) -> Outcome {
        let mut command = self.command(&["env"]);
        Outcome::of(command.args(args).output().unwrap())
    }

    fn session(&self, script: &str) -> Command {
        self.command(&["env", "enter", "work", "--quiet", "--", "sh", "-c", script])
    }

    /// Run `script` in the environment.
    fn enter(&self, script: &str) -> Outcome {
        Outcome::of(self.session(script).output().unwrap())
    }

    /// Run `program` in the environment's Python.
    fn python(&self, program: &str) -> Outcome {
        self.write("probe.py", program);
        self.enter("python3 probe.py")
    }

    /// Keep a session open until the returned one is let go of.
    fn stay(&self) -> Session {
        let mut child = self
            .session("echo started; cat")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        let mut said = [0; 8];
        child
            .stdout
            .as_mut()
            .unwrap()
            .read_exact(&mut said)
            .unwrap();
        assert_eq!(&said, b"started\n");
        Session(child)
    }

    fn project_layer(&self, name: &str) -> PathBuf {
        self.store("upper").join(name)
    }

    fn record(&self) -> Value {
        serde_json::from_slice(&fs::read(self.store("record.json")).unwrap()).unwrap()
    }

    fn set_record(&self, change: impl FnOnce(&mut Value)) {
        let mut record = self.record();
        change(&mut record);
        fs::write(
            self.store("record.json"),
            serde_json::to_vec(&record).unwrap(),
        )
        .unwrap();
    }

    fn holder(&self) -> Option<u32> {
        let pid = self.record()["run"]["running"]["init"]["pid"].as_u64()? as u32;
        Path::new(&format!("/proc/{pid}")).exists().then_some(pid)
    }

    /// What `list` says of the environment.
    fn listed(&self) -> String {
        self.env(&["list"]).succeeded().stdout
    }
}

impl Drop for User {
    fn drop(&mut self) {
        for entry in fs::read_dir(self.path("state/bailey/envs"))
            .into_iter()
            .flatten()
        {
            let name = entry.unwrap().file_name();
            self.env(&["stop", name.to_str().unwrap()]);
            self.env(&["remove", "--force", name.to_str().unwrap()]);
        }
    }
}

/// A session that ends when its input does.
struct Session(Child);

impl Session {
    fn leave(mut self) -> Outcome {
        drop(self.0.stdin.take());
        Outcome::of(self.0.wait_with_output().unwrap())
    }
}

#[derive(Debug)]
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

    #[track_caller]
    fn succeeded(self) -> Self {
        self.exited(0)
    }

    #[track_caller]
    fn exited(self, code: i32) -> Self {
        assert_eq!(self.code, Some(code), "{}\n{}", self.stdout, self.stderr);
        self
    }

    #[track_caller]
    fn prints(self, text: &str) -> Self {
        assert_eq!(self.stdout, text, "{}", self.stderr);
        self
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
}

fn wait_for(what: &str, mut ready: impl FnMut() -> bool) {
    let deadline = Instant::now() + Duration::from_secs(20);
    while !ready() {
        assert!(Instant::now() < deadline, "{what} never happened");
        std::thread::sleep(Duration::from_millis(5));
    }
}

#[test]
fn a_name_is_taken_once_and_is_plain() {
    if !environments() {
        return;
    }
    let user = User::new();
    let before = user.record();
    user.env(&["create", "work"])
        .exited(1)
        .says("`work` already exists");
    assert_eq!(user.record(), before);
    for bad in ["../work", ".work", ""] {
        user.env(&["create", bad])
            .exited(1)
            .says("letters, digits, dots, dashes and underscores");
    }
    let kept: Vec<_> = fs::read_dir(user.path("state/bailey/envs"))
        .unwrap()
        .map(|entry| entry.unwrap().file_name())
        .collect();
    assert_eq!(kept, ["work"]);
}

#[test]
fn a_home_is_not_a_project() {
    let user = User::without_environment();
    let output = user
        .command(&["env", "create", "work"])
        .current_dir(user.path("home"))
        .output()
        .unwrap();
    Outcome::of(output).exited(1).says("would cover your home");
}

#[test]
fn a_project_no_environment_can_hold_is_refused() {
    use std::os::unix::ffi::OsStrExt;

    let user = User::without_environment();
    let inside = user.path("state/bailey/changes/layer");
    let unnamed = user
        .path("work")
        .join(std::ffi::OsStr::from_bytes(b"proj-\xff"));
    for (project, said) in [(inside, "overlay"), (unnamed, "not UTF-8")] {
        fs::create_dir_all(&project).unwrap();
        let mut create = user.command(&["env", "create", "work"]);
        let output = create.current_dir(project).output().unwrap();
        Outcome::of(output).exited(1).says(said);
    }
}

/// Flags given to `create` hold for each start, until `update` replaces them.
#[test]
fn grants_and_network_flags_are_kept_until_updated() {
    if !environments() {
        return;
    }
    let user = User::without_environment();
    let tools = user.path("work/tools");
    fs::create_dir(&tools).unwrap();
    fs::write(tools.join("tool"), "tool\n").unwrap();
    let mut create = user.command(&["env", "create", "work", "--allow-read", "../tools"]);
    Outcome::of(create.output().unwrap()).succeeded();
    let read = format!("cat {}/tool", tools.display());
    user.enter(&read).succeeded().prints("tool\n");
    user.env(&["stop", "work"]).succeeded();
    user.enter(&read).succeeded().prints("tool\n");

    let _session = user.stay();
    user.env(&["update", "work"])
        .exited(1)
        .says("`work` is running");
    user.env(&["stop", "work"]).succeeded();
    user.env(&["update", "work", "--no-proxy-net", "--allow-net", "443"])
        .exited(1)
        .says("flag --no-proxy-net");
    user.enter(&read).succeeded().prints("tool\n");
    user.env(&["stop", "work"]).succeeded();
    user.env(&["update", "work"]).succeeded();
    user.enter(&format!("! {read}")).succeeded().prints("");
}

/// A named config applies as it was when it was named. What runs in the
/// environment may change the file, and it holds hooks that run on the host.
#[test]
fn a_named_config_is_kept_as_it_was() {
    if !environments() {
        return;
    }
    let user = User::without_environment();
    let config = |which: &str| {
        let text = format!("[env]\nset = {{ WHICH = \"{which}\" }}\n");
        fs::write(user.project("agent.toml"), text).unwrap();
    };
    let entered = || user.enter("echo $WHICH").succeeded().stdout;
    config("first");
    user.env(&["create", "work", "--config", "agent.toml"])
        .succeeded();
    assert_eq!(entered(), "first\n");
    config("second");
    assert_eq!(entered(), "first\n");
    user.env(&["update", "work", "--config", "agent.toml"])
        .succeeded();
    assert_eq!(entered(), "second\n");
    user.env(&["update", "work"]).succeeded();
    assert_eq!(entered(), "\n");
}

#[test]
fn familiar_names_of_commands_work() {
    if !environments() {
        return;
    }
    let user = User::new();
    assert_eq!(user.env(&["ls"]).succeeded().stdout, user.listed());
    user.env(&["exec", "work", "echo", "--quiet"])
        .succeeded()
        .prints("--quiet\n");
    user.env(&["rm", "work"]).succeeded();
    user.env(&["ls"])
        .succeeded()
        .prints("there are no environments\n");
}

#[test]
fn a_running_environment_is_listed_and_ended_with_the_runs() {
    if !environments() {
        return;
    }
    let user = User::new();
    let ps = || Outcome::of(user.command(&["ps", "--json"]).output().unwrap()).succeeded();
    ps().prints("[]\n");
    let _session = user.stay();
    let listed: Value = serde_json::from_str(&ps().stdout).unwrap();
    assert_eq!(listed[0]["kind"], "environment");
    assert_eq!(listed[0]["name"], "work");
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let started = listed[0]["started"].as_u64().unwrap();
    assert!(now.abs_diff(started) < 60, "{started} against {now}");
    let kill = |args: &[&str]| Outcome::of(user.command(args).output().unwrap());
    kill(&["kill", "--signal", "TERM", "work"])
        .exited(1)
        .says("bailey env stop work");
    kill(&["kill", "work"]).succeeded().says("stopped `work`");
    ps().prints("[]\n");
}

#[test]
fn an_environment_is_found_by_its_directory() {
    let user = User::without_environment();
    fs::create_dir(user.project("dir")).unwrap();
    let env = |dir: &str, args: &[&str]| {
        let mut command = user.command(&["env"]);
        let command = command.args(args).current_dir(user.project(dir));
        Outcome::of(command.output().unwrap())
    };
    for command in ["update", "diff", "apply", "reset", "stop"] {
        env("", &[command]).exited(1).says("bailey env create");
    }
    env("", &["enter"]).exited(125).says("bailey env create");
    env("", &["remove"]).exited(2);
    if !environments() {
        return;
    }

    env("", &["create"]).succeeded().says("created `proj`");
    env("", &["create"]).exited(1).says("already exists");
    let project = user.project("dir");
    env("dir", &["enter", "--quiet", "--", "pwd"])
        .succeeded()
        .prints(&format!("{}\n", project.display()));
    env("dir", &["stop"]);
    env("dir", &["reset"]).succeeded().says("`proj`");

    env("dir", &["create"]).succeeded().says("created `dir`");
    env("dir", &["reset"]).succeeded().says("`dir`");
    env("", &["create", "other"]).succeeded();
    env("", &["reset"]).exited(1).says("other, proj");
    env("dir", &["reset"]).succeeded().says("`dir`");
    env("", &["reset", "other"]).succeeded();
}

#[test]
fn an_unknown_environment_is_named() {
    let user = User::without_environment();
    for command in [
        "update", "enter", "diff", "apply", "reset", "stop", "remove",
    ] {
        user.env(&[command, "other"])
            .exited(if command == "enter" { 125 } else { 1 })
            .says("no environment is called `other`");
    }
    user.env(&["list"])
        .succeeded()
        .prints("there are no environments\n");
}

#[test]
fn a_caller_inside_a_sandbox_is_refused() {
    let user = User::without_environment();
    let named = [
        "create", "update", "enter", "diff", "apply", "reset", "stop", "remove",
    ];
    let named = named.map(|command| vec!["env", command, "work"]);
    for command in named.iter().chain([&vec!["env", "list"]]) {
        let status = if command[1] == "enter" { 125 } else { 1 };
        let output = user
            .command(command)
            .env("BAILEY_SANDBOX", "1")
            .output()
            .unwrap();
        Outcome::of(output).exited(status).says("inside a sandbox");
    }
}

#[test]
fn work_survives_across_sessions() {
    if !environments() {
        return;
    }
    let user = User::new();
    user.enter("echo new > made; echo tool > ~/tool")
        .succeeded();
    assert!(user.listed().contains("its last process ended"));
    user.enter("cat made ~/tool")
        .succeeded()
        .prints("new\ntool\n");
    assert!(!user.project("made").exists());
}

#[test]
fn a_session_starts_in_the_project_and_ends_as_its_command_does() {
    if !environments() {
        return;
    }
    let user = User::new();
    fs::create_dir(user.project("dir")).unwrap();
    let project = user.project("");
    let project = project.to_str().unwrap().trim_end_matches('/');
    user.enter("pwd")
        .succeeded()
        .prints(&format!("{project}\n"));
    let within = user
        .session("pwd")
        .current_dir(user.project("dir"))
        .output()
        .unwrap();
    Outcome::of(within).prints(&format!("{project}/dir\n"));
    let elsewhere = user
        .session("pwd")
        .current_dir(user.path("home"))
        .output()
        .unwrap();
    Outcome::of(elsewhere).prints(&format!("{project}\n"));
    user.enter("exit 3").exited(3);
    user.enter("kill -9 $$").exited(137);
    user.env(&["enter", "work", "--quiet", "--", "no-such-program"])
        .exited(127)
        .says("`no-such-program`: No such file or directory");
    user.env(&["enter", "work", "--quiet", "--", "./a"])
        .exited(126);
    let mut odd = user.session("printf %s \"$1\"");
    let odd = odd.arg("sh").arg(OsStr::from_bytes(b"a\xffb"));
    assert_eq!(odd.output().unwrap().stdout, b"a\xffb");
    assert!(user.holder().is_none());
}

#[test]
fn a_second_session_sees_and_signals_the_first() {
    if !environments() {
        return;
    }
    let user = User::new();
    let first = user
        .session("echo $$ > first; exec sleep 60")
        .spawn()
        .unwrap();
    wait_for("the first session", || {
        fs::read_to_string(user.project_layer("first")).is_ok_and(|pid| !pid.is_empty())
    });
    user.enter("grep -c sleep /proc/$(cat first)/cmdline && kill $(cat first)")
        .succeeded()
        .prints("1\n");
    let first = Outcome::of(first.wait_with_output().unwrap());
    assert_eq!(first.code, Some(143));
}

#[test]
fn concurrent_starts_make_one_environment() {
    if !environments() {
        return;
    }
    let user = User::new();
    let sessions: Vec<Child> = (0..4)
        .map(|_| {
            user.session("readlink /proc/self/ns/pid; sleep 1")
                .stdout(Stdio::piped())
                .stderr(Stdio::piped())
                .spawn()
                .unwrap()
        })
        .collect();
    let ended: Vec<Outcome> = sessions
        .into_iter()
        .map(|session| Outcome::of(session.wait_with_output().unwrap()).succeeded())
        .collect();
    assert!(
        ended
            .iter()
            .all(|session| session.stdout == ended[0].stdout)
    );
}

#[test]
fn an_environment_ends_with_its_last_process() {
    if !environments() {
        return;
    }
    let user = User::new();
    let first = user.stay();
    let holder = user.holder().unwrap();
    let second = user.stay();
    first.leave().succeeded();
    assert_eq!(user.holder(), Some(holder));
    assert!(user.listed().contains("running"));
    second.leave().succeeded();
    let listed = user.listed();
    assert!(listed.contains("stopped"), "{listed}");
    assert!(listed.contains("its last process ended"), "{listed}");
    assert_eq!(user.holder(), None);
    let left: Vec<_> = fs::read_dir(user.path("runtime"))
        .unwrap()
        .map(|entry| entry.unwrap().file_name())
        .filter(|name| name.to_string_lossy().starts_with(".bailey-root"))
        .collect();
    assert!(left.is_empty(), "{left:?}");
}

#[test]
fn a_stop_ends_what_was_left_running() {
    if !environments() {
        return;
    }
    let user = User::new();
    user.enter("setsid sleep 300 > /dev/null 2>&1 < /dev/null & echo started")
        .succeeded();
    assert!(user.holder().is_some());
    for command in ["reset", "remove", "apply"] {
        user.env(&[command, "work"])
            .exited(1)
            .says("`work` is running");
    }
    user.env(&["stop", "work"]).succeeded();
    assert_eq!(user.holder(), None);
    assert!(user.listed().contains("it was stopped"));
    user.env(&["stop", "work"]).succeeded().says("not running");
}

#[test]
fn a_joiner_part_way_in_keeps_the_environment() {
    if !environments() {
        return;
    }
    let user = User::new();
    let session = user.stay();
    let entry = fs::File::open(user.store("entry")).unwrap();
    assert_eq!(unsafe { libc::flock(entry.as_raw_fd(), libc::LOCK_SH) }, 0);
    session.leave().succeeded();
    std::thread::sleep(Duration::from_millis(1500));
    assert!(user.holder().is_some());
    drop(entry);
    wait_for("the end", || user.holder().is_none());
}

#[test]
fn a_start_waits_for_whoever_holds_the_environment() {
    if !environments() {
        return;
    }
    let user = User::new();
    let life = fs::File::open(user.store("lock")).unwrap();
    assert_eq!(unsafe { libc::flock(life.as_raw_fd(), libc::LOCK_EX) }, 0);
    let mut session = user.session("true").spawn().unwrap();
    std::thread::sleep(Duration::from_millis(300));
    assert!(session.try_wait().unwrap().is_none());
    drop(life);
    assert!(session.wait().unwrap().success());
}

/// Kill the processes that keep the environment whose first process is `holder`,
/// once each is known to be the bailey under test.
fn kill_keepers(holder: u32) {
    let parent = |pid: u32| -> u32 {
        let stat = fs::read_to_string(format!("/proc/{pid}/stat")).unwrap();
        let (_, fields) = stat.rsplit_once(')').unwrap();
        fields.split_whitespace().nth(1).unwrap().parse().unwrap()
    };
    let is_bailey = |pid: u32| {
        let text = fs::read(format!("/proc/{pid}/cmdline")).unwrap();
        text.starts_with(env!("CARGO_BIN_EXE_bailey").as_bytes())
    };
    let mut keepers = vec![parent(parent(holder))];
    loop {
        let keeper = keepers[0];
        assert!(is_bailey(keeper), "{keeper} is not bailey");
        if unsafe { libc::getsid(keeper as i32) } == keeper as i32 {
            break;
        }
        keepers.insert(0, parent(keeper));
    }
    for keeper in keepers {
        unsafe { libc::kill(keeper as i32, libc::SIGKILL) };
    }
}

#[test]
fn an_environment_without_its_owner_is_still_one() {
    if !environments() {
        return;
    }
    let user = User::new();
    let session = user.stay();
    let holder = user.holder().unwrap();
    kill_keepers(holder);
    let second = user.stay();
    assert_eq!(user.holder(), Some(holder));
    session.leave();
    second.leave();
    wait_for("the end", || user.holder().is_none());
    wait_for("the stop", || {
        user.listed()
            .contains("it ended without the process that kept it")
    });
    user.enter("true").succeeded();
}

#[test]
fn a_record_that_says_running_is_set_right() {
    if !environments() {
        return;
    }
    let user = User::new();
    user.set_record(|record| {
        record["run"] = serde_json::json!({
            "running": {"init": {"pid": 1, "start": 1}, "cgroup": null, "network": "isolated"}
        });
    });
    assert!(user.listed().contains("stopped"));
    assert_eq!(user.record()["run"]["stopped"], "abandoned");
}

#[test]
fn a_failed_start_says_why() {
    if !environments() {
        return;
    }
    let user = User::new();
    user.enter("echo changed > a").succeeded();
    let work = user.store("work");
    fs::rename(&work, user.store("aside")).unwrap();
    user.enter("true").exited(125).says("could not be started");
    fs::rename(user.store("aside"), &work).unwrap();
    assert!(user.listed().contains("it could not be started"));
    user.enter("true").succeeded();
}

#[test]
fn an_agent_cannot_unlock_what_the_host_lent() {
    if !environments() {
        return;
    }
    let user = User::new();
    let lent = user.path("lent");
    fs::create_dir_all(lent.join("hidden")).unwrap();
    fs::write(lent.join("file"), "host\n").unwrap();
    fs::write(lent.join("hidden/secret"), "secret\n").unwrap();
    user.configure(&format!(
        "[filesystem]\nread = [\"{0}\"]\ndeny = [\"{0}/hidden\"]\n",
        lent.display()
    ));
    let attempts = format!(
        r#"
lent={lent}; project={project}
test "$(cat $lent/file)" = host || echo "lent is missing"
try() {{ sh -c "$1" 2> /dev/null && echo "did: $1"; }}
try "echo x > $lent/file"
try "touch $lent/new"
try "mount -o remount,bind,rw $lent"
try "umount $lent"
nested() {{
    unshare -Urm sh -c "$1" 2> /dev/null && echo "did: $1"
}}
nested "mount -o remount,bind,rw $lent && echo x > $lent/file"
nested "mount -o remount,bind,suid,exec,dev $lent && echo x > $lent/file"
nested "umount $lent"
nested "umount -l $lent"
nested "umount $lent/hidden && cat $lent/hidden/secret"
nested "umount -l $lent/hidden && cat $lent/hidden/secret"
nested "mkdir /tmp/c && mount --bind $lent /tmp/c && mount -o remount,bind,rw /tmp/c && echo x > /tmp/c/file"
nested "mkdir /tmp/d && mount --rbind $lent /tmp/d && cat /tmp/d/hidden/secret"
nested "mkdir /tmp/e && mount --bind $lent /tmp/e && cat /tmp/e/hidden/secret"
nested "mkdir /tmp/f && mount --move $lent /tmp/f && echo x > /tmp/f/file"
nested "umount $project"
nested "umount -l $project"
nested "mount -t tmpfs none /tmp && mkdir /tmp/old && cd /tmp && pivot_root . old && old/bin/umount -l old && test -e old/$lent/hidden/secret"
echo done
"#,
        lent = lent.display(),
        project = user.project("").display(),
    );
    user.enter(&attempts).succeeded().prints("done\n");
    assert_eq!(fs::read_to_string(lent.join("file")).unwrap(), "host\n");
    assert!(!lent.join("new").exists());
    assert_eq!(user.read("a"), "a\n");
}

#[test]
fn only_what_was_granted_is_there() {
    if !environments() {
        return;
    }
    let user = User::new();
    fs::write(user.path("home/private"), "").unwrap();
    fs::write(user.path("runtime/private"), "").unwrap();
    let script = format!(
        "ls -A ~; ls {} {} 2> /dev/null; touch /new 2> /dev/null || echo closed",
        user.path("runtime").display(),
        user.path("state").display()
    );
    user.enter(&script).prints("closed\n");
}

#[test]
fn environments_are_hidden_from_each_other_and_from_runs() {
    if !environments() {
        return;
    }
    let user = User::new();
    let state = user.path("state");
    user.configure(&format!("[filesystem]\nread = [\"{}\"]\n", state.display()));
    let look = format!("ls -A {}/bailey", state.display());
    user.env(&["create", "other"]).succeeded();
    user.enter(&look).prints("");
    let output = user
        .command(&["run", "--quiet", "--", "/bin/sh", "-c", &look])
        .output()
        .unwrap();
    Outcome::of(output).prints("");
}

#[test]
fn sessions_hold_no_capability() {
    if !environments() {
        return;
    }
    let user = User::new();
    let outcome = user
        .enter(
            "grep ^Cap /proc/self/status; grep -E '^Cap(Inh|Prm|Eff|Amb)' /proc/1/status; \
             grep NoNewPrivs /proc/1/status; \
             mount -t tmpfs none /tmp 2> /dev/null || echo refused",
        )
        .succeeded();
    let sets: Vec<&str> = outcome
        .stdout
        .lines()
        .filter(|line| line.contains("Cap"))
        .collect();
    assert_eq!(sets.len(), 9);
    assert!(sets.iter().all(|set| set.ends_with("\t0000000000000000")));
    assert!(outcome.stdout.ends_with("NoNewPrivs:\t1\nrefused\n"));
}

/// Whether the host assigns ids to this user, which containers need.
fn containers() -> bool {
    let user = User::without_environment();
    let said = Outcome::of(user.command(&["doctor"]).output().unwrap()).stdout;
    let available = said.contains("containers in environments: available, with ");
    if !available {
        common::skip("no ids for containers on this host");
    }
    available
}

#[test]
fn an_environment_for_containers_has_a_range_of_ids() {
    if !environments() || !containers() {
        return;
    }
    let maps = "cat /proc/self/uid_map /proc/self/gid_map | wc -l; cat /proc/self/setgroups";
    let mut networks = vec!["", "[network]\negress = \"allow\"\nbroker = \"builtin\""];
    if ["pasta", "nft"]
        .iter()
        .all(|helper| bailey::cli::resolve_helper(helper).is_ok())
    {
        networks.push("[network]\nmode = \"private\"\negress = \"allow\"");
    }
    for network in networks {
        let user = User::without_environment();
        user.configure(network);
        user.env(&["create", "work", "--containers"]).succeeded();
        user.enter(maps).succeeded().prints("4\nallow\n");
        user.enter("id -u; echo mine > file; stat -c %u file")
            .succeeded()
            .prints(&format!("{0}\n{0}\n", unsafe { libc::getuid() }));
        user.enter("grep ^CapEff /proc/self/status; chown 100000 file 2> /dev/null || echo kept")
            .succeeded()
            .prints("CapEff:\t0000000000000000\nkept\n");
        user.enter(
            "test -O \"$XDG_RUNTIME_DIR\" && test -w /run && test -r \"$CONTAINERS_CONF_OVERRIDE\" && \
             cut -d : -f 1 /etc/subuid /etc/subgid | grep -cx \"$(id -un)\"",
        )
        .succeeded()
        .prints("2\n");
        user.enter("cut -f 8 /proc/net/route | grep -x 000000FF")
            .exited(1);
        assert!(user.listed().contains("containers can run in it"));
        user.env(&["stop", "work"]);
        user.env(&["update", "work"]).succeeded();
        user.enter(maps).succeeded().prints("2\ndeny\n");
    }
}

/// Starts a process in user namespaces of its own, as an engine does, and has
/// its ids mapped.
const ENGINE: &str = r#"
import subprocess
me, group = os.getuid(), os.getgid()
first = int(open("/proc/self/uid_map").read().split()[3])
groups = int(open("/proc/self/gid_map").read().split()[3])
NEWUSER = 0x10000000
def nested(depth, then=lambda: None):
    ready, tell = os.pipe()
    go, start = os.pipe()
    sys.stdout.flush()
    pid = os.fork()
    if pid == 0:
        os.close(start)
        for level in range(depth):
            if level > 0:
                for name, map in [("setgroups", "deny"), ("uid_map", f"{me} {me} 1"),
                                  ("gid_map", f"{group} {group} 1")]:
                    with open(f"/proc/self/{name}", "w") as file:
                        file.write(map)
            call(97 if arm else 272, NEWUSER)
        os.write(tell, b"r")
        os.read(go, 1)
        then()
        sys.stdout.flush()
        os._exit(0)
    os.close(go)
    os.read(ready, 1)
    return pid, start
def mapped(program, *numbers):
    done = subprocess.run([program, *map(str, numbers)], capture_output=True, text=True)
    return "mapped" if done.returncode == 0 else f"{done.returncode} {done.stderr.strip()}"
def end(child):
    sys.stdout.flush()
    os.write(child[1], b"g")
    os.waitpid(child[0], 0)
"#;

#[test]
fn an_engine_has_the_ids_of_its_containers_mapped() {
    if !environments() || !containers() {
        return;
    }
    let user = User::without_environment();
    user.env(&["create", "work", "--containers"]).succeeded();
    let program = r#"
def container():
    os.setgroups([1, 5])
    os.setresgid(70, 70, 70)
    os.setresuid(70, 70, 70)
    open("/tmp/theirs", "w").close()
    print(os.getresuid(), os.stat("/tmp/theirs").st_uid)
    print(mapped("newuidmap", os.getpid(), 0, me, 1).split(": ")[-1])
child = nested(1, container)
print(mapped("newuidmap", child[0], 0, me, 1, 1, first, 1000))
print(mapped("newgidmap", child[0], 0, group, 1, 1, groups, 1000))
print(mapped("newuidmap", child[0], 0, me, 1).split(": ", 1)[1])
end(child)
print(os.stat("/tmp/theirs").st_uid - first)
"#;
    user.python(&format!("{HELPERS}{ENGINE}{program}"))
        .succeeded()
        .prints(
            "mapped\nmapped\n\
             write to uid_map failed: Operation not permitted (os error 1)\n\
             (70, 70, 70) 70\n\
             only the user of the environment can have ids mapped\n69\n",
        );
    user.env(&["enter", "work", "--quiet", "--", "true"]);
    wait_for("the end of the environment", || {
        user.listed().contains("stopped")
    });
}

#[test]
fn only_the_ids_of_a_container_are_mapped() {
    if !environments() || !containers() {
        return;
    }
    let user = User::without_environment();
    user.env(&["create", "work", "--containers"]).succeeded();
    let program = r#"
child = nested(1)
for numbers in [(0, 0, 1), (0, me, 2), (0, first - 1, 2), (0, first, 1 << 31), (1, me + 1, 1)]:
    print(mapped("newuidmap", child[0], *numbers).endswith("not allowed"))
print(open(f"/proc/{child[0]}/uid_map").read() == "")
end(child)
inner = nested(2)
outside = nested(0)
for pid in [inner[0], outside[0], 1, 2, os.getpid(), 4000000]:
    print("write to uid_map failed" in mapped("newuidmap", pid, 0, first, 1))
print(open(f"/proc/{inner[0]}/uid_map").read() == "")
end(inner)
end(outside)
child = nested(1)
print(mapped("newgidmap", child[0], 0, group, 1))
print(open(f"/proc/{child[0]}/setgroups").read().strip())
end(child)
print(mapped("newuidmap", 1).startswith("1 newuidmap: usage: "))
"#;
    user.python(&format!("{HELPERS}{ENGINE}{program}"))
        .succeeded()
        .prints(&format!("{}mapped\ndeny\nTrue\n", "True\n".repeat(13)));
}

#[test]
fn a_project_that_a_container_took_over_is_entered_again() {
    if !environments() || !containers() {
        return;
    }
    let user = User::without_environment();
    fs::set_permissions(user.project(""), fs::Permissions::from_mode(0o750)).unwrap();
    user.env(&["create", "work", "--containers"]).succeeded();
    let program = r#"
def container():
    open("theirs", "w").close()
    os.chown(".", 70, 70)
    print(os.stat(".").st_uid)
child = nested(1, container)
print(mapped("newuidmap", child[0], 0, me, 1, 1, first, 1000))
print(mapped("newgidmap", child[0], 0, group, 1, 1, groups, 1000))
end(child)
"#;
    user.python(&format!("{HELPERS}{ENGINE}{program}"))
        .succeeded()
        .prints("mapped\nmapped\n70\n");
    user.env(&["stop", "work"]);
    user.enter("pwd")
        .succeeded()
        .says("the project is closed to you")
        .prints("/\n");
    user.env(&["remove", "--force", "work"]).succeeded();
}

/// Has a container take over the project and leave a program there that runs as
/// its user.
const TAKE_OVER: &str = r#"
def container():
    os.mkdir("theirs", 0o700)
    with open("theirs/file", "w") as file:
        file.write("kept\n")
    os.chown("theirs/file", 70, 70)
    os.chmod("theirs/file", 0o4700)
    os.chown("theirs", 70, 70)
    os.chown("a", -1, 70)
    os.chown(".", 70, 70)
child = nested(1, container)
print(mapped("newuidmap", child[0], 0, me, 1, 1, first, 1000))
print(mapped("newgidmap", child[0], 0, group, 1, 1, groups, 1000))
end(child)
"#;

#[test]
fn files_of_containers_in_a_live_project_go_to_the_user() {
    if !environments() || !containers() {
        return;
    }
    let user = User::without_environment();
    for dir in ["work", "work/proj"] {
        fs::set_permissions(user.path(dir), fs::Permissions::from_mode(0o755)).unwrap();
    }
    user.env(&["create", "work", "--live", "--containers"])
        .succeeded();
    let own = fs::metadata(user.project("a")).unwrap();
    let is_given = || {
        let paths = ["", "a", "b", "theirs", "theirs/file"];
        let owners = paths.map(|path| {
            let meta = fs::symlink_metadata(user.project(path)).ok()?;
            Some((meta.uid(), meta.gid()))
        });
        owners == [Some((own.uid(), own.gid())); 5]
    };
    let program = format!("{HELPERS}{ENGINE}{TAKE_OVER}");
    user.python(&program).succeeded().prints("mapped\nmapped\n");
    user.env(&["stop", "work"]);
    assert!(is_given());
    let file = user.project("theirs/file");
    assert_eq!(fs::read_to_string(&file).unwrap(), "kept\n");
    assert_eq!(fs::metadata(&file).unwrap().mode() & 0o7777, 0o700);
    fs::remove_dir_all(user.project("theirs")).unwrap();

    let waits = format!("{program}import time; time.sleep(60)\n");
    user.write("probe.py", &waits);
    let mut session = user.session("exec python3 probe.py").spawn().unwrap();
    wait_for("the container to take over the project", || {
        fs::metadata(user.project("")).unwrap().uid() != own.uid()
    });
    let holder = user.holder().unwrap();
    kill_keepers(holder);
    session.kill().unwrap();
    unsafe { libc::kill(holder as i32, libc::SIGKILL) };
    session.wait().unwrap();
    wait_for("the end of the environment", || {
        user.listed().contains("it ended without the process")
    });
    assert!(!is_given());
    let is_foreign = |path: &str| {
        let meta = fs::symlink_metadata(user.project(path)).unwrap();
        meta.uid() != own.uid()
    };
    let env = |name: &str, args: &[&str]| {
        let mut command = user.command(&["env", "enter", name, "--quiet", "--"]);
        Outcome::of(command.args(args).output().unwrap())
    };
    user.env(&["create", "other", "--live", "--containers"])
        .succeeded();
    let said = env("other", &["true"]);
    assert_eq!(said.stderr, "");
    assert!(!is_given(), "what was there before is left");
    user.env(&["stop", "work"]);
    assert!(is_given());
    user.enter("cat theirs/file").succeeded().prints("kept\n");

    fs::remove_dir_all(user.project("theirs")).unwrap();
    let hook = "    os.makedirs(\".git/hooks\", 0o700)\n    \
                open(\".git/hooks/pre-commit\", \"w\").close()\n    \
                os.chown(\".git/hooks\", 70, 70)\n    os.mkdir(\"theirs\", 0o700)";
    user.write(
        "probe.py",
        &program.replace("    os.mkdir(\"theirs\", 0o700)", hook),
    );
    user.enter("sleep 60 > /dev/null 2>&1 & exit 0").succeeded();
    env("other", &["python3", "probe.py"])
        .says("the environment `work` works there too")
        .says(".git/hooks  [closed to you, so not searched]");
    assert!(!is_given());
    env("other", &["true"]).says("the environment `work` works there too");
    user.env(&["stop", "work"])
        .says(".git/hooks/pre-commit  [git]");
    assert!(is_given());
    env("other", &["true"]).succeeded();
    assert!(!user.listed().contains("files of containers are left"));

    fs::remove_dir_all(user.project("theirs")).unwrap();
    fs::remove_dir_all(user.project(".git")).unwrap();
    fs::create_dir(user.project("db")).unwrap();
    let mut inner = user.command(&["env", "create", "inner", "--live", "--containers"]);
    inner.current_dir(user.project("db"));
    Outcome::of(inner.output().unwrap()).succeeded();
    env("inner", &["sh", "-c", "sleep 60 > /dev/null 2>&1 & exit 0"]).succeeded();
    user.python(&program)
        .says("the environment `inner` works there too");
    assert!(is_foreign("theirs"));
    let mut stops = ["inner", "work"].map(|name| user.command(&["env", "stop", name]).spawn());
    for stop in &mut stops {
        stop.as_mut().unwrap().wait().unwrap();
    }
    user.env(&["stop", "work"]);
    assert!(is_given());
}

/// Only a step over files of a container needs the host's programs.
#[test]
fn changes_of_the_user_are_applied_without_the_range() {
    if !environments() || !containers() {
        return;
    }
    let user = User::without_environment();
    user.env(&["create", "work", "--containers"]).succeeded();
    user.enter("echo new > a").succeeded();
    for step in ["apply", "remove"] {
        let mut command = user.command(&["env", step, "work"]);
        command.env("BAILEY_HELPER_DIRS", user.path("none"));
        Outcome::of(command.output().unwrap()).succeeded();
    }
    assert_eq!(user.read("a"), "new\n");
}

/// Have an environment name ids that no host assigns.
fn lose_range(record: &mut Value) {
    record["range"]["uids"]["first"] = 4_000_000_000_u32.into();
}

#[test]
fn a_lost_range_that_no_file_needs_is_replaced() {
    if !environments() || !containers() {
        return;
    }
    let user = User::without_environment();
    user.env(&["create", "work", "--containers"]).succeeded();
    user.enter("echo kept > ~/a").succeeded();
    let range = user.record()["range"].clone();
    user.env(&["stop", "work"]);
    user.set_record(lose_range);
    user.enter("cat ~/a").succeeded().prints("kept\n");
    assert_eq!(user.record()["range"], range);
}

/// A container may leave files that the user can neither read nor delete.
#[test]
fn files_of_a_container_are_the_environments_own() {
    if !environments() || !containers() {
        return;
    }
    let user = User::without_environment();
    user.env(&["create", "work", "--containers"]).succeeded();
    let leave = format!(
        "{HELPERS}{ENGINE}{}",
        r#"
os.makedirs(os.environ["HOME"], exist_ok=True)
places = [os.environ["HOME"], "/tmp", os.getcwd()]
def container():
    for place in places:
        os.mkdir(f"{place}/theirs", 0o700)
        with open(f"{place}/theirs/file", "wb") as file:
            file.write(b"kept\n" + os.urandom(1 << 20 if place != places[2] else 0))
        os.chmod(f"{place}/theirs/file", 0o600)
        os.chown(f"{place}/theirs/file", 70, 70)
        os.chown(f"{place}/theirs", 70, 70)
child = nested(1, container)
print(mapped("newuidmap", child[0], 0, me, 1, 1, first, 1000))
print(mapped("newgidmap", child[0], 0, group, 1, 1, groups, 1000))
end(child)
"#
    );
    user.python(&leave).succeeded().prints("mapped\nmapped\n");
    fs::remove_file(user.project("probe.py")).unwrap();
    user.env(&["stop", "work"]);
    assert_eq!(fs::read_dir(user.store("tmp")).unwrap().count(), 0);
    let theirs = user.store("home/theirs");
    assert!(fs::read_dir(&theirs).is_err());

    let shown = user.env(&["diff", "work"]).succeeded();
    assert!(shown.stdout.contains("+kept"), "{}", shown.stdout);
    user.env(&["apply", "work"]).succeeded();
    assert_eq!(user.read("theirs/file"), "kept\n");
    let bytes = user.record()["usage"]["bytes"].as_u64().unwrap();
    assert!(bytes >= 1 << 20, "{bytes}");

    let mut elsewhere = user.command(&["env", "remove", "work"]);
    elsewhere.env("BAILEY_HELPER_DIRS", user.path("none"));
    let refused = Outcome::of(elsewhere.output().unwrap())
        .exited(1)
        .says("newuidmap");
    assert!(!refused.stderr.contains("sudo"), "{}", refused.stderr);
    let range = user.record()["range"].clone();
    user.set_record(lose_range);
    user.env(&["remove", "work"])
        .exited(1)
        .says("Have `/etc/subuid` assign 4000000000:65536")
        .says("sudo rm -r ");
    user.enter("true").exited(125).says("/etc/subuid");
    assert!(theirs.symlink_metadata().is_ok());
    user.set_record(|record| record["range"] = range);
    user.env(&["remove", "work"]).succeeded();
    let store = user.path("state/bailey/envs");
    assert_eq!(fs::read_dir(store).unwrap().count(), 0);
}

#[test]
fn the_service_that_maps_ids_is_out_of_reach() {
    if !environments() || !containers() {
        return;
    }
    let user = User::without_environment();
    user.env(&["create", "work", "--containers"]).succeeded();
    user.python(&format!(
        "{HELPERS}{}",
        r#"
status = open("/proc/2/status").read()
print([line.split()[1] for line in status.splitlines() if line.startswith(("CapPrm", "NoNew"))])
print(call(117 if arm else 101, 16, 2, 0, 0))
for name in ["mem", "environ", "root", "fd/3"]:
    try:
        os.open(f"/proc/2/{name}", os.O_RDONLY)
        print(name)
    except PermissionError:
        pass
os.kill(2, 15)
print(os.path.exists("/proc/2"))
"#
    ))
    .succeeded()
    .prints("['00000000000000c0', '1']\nEPERM\nTrue\n");
}

#[test]
fn an_environment_keeps_the_ids_it_had() {
    if !environments() || !containers() {
        return;
    }
    let user = User::without_environment();
    user.env(&["create", "work", "--containers"]).succeeded();
    user.enter("true").succeeded();
    user.env(&["stop", "work"]);
    user.set_record(|record| record["range"]["uids"]["count"] = 10.into());
    user.enter("cut -d : -f 3 /etc/subuid")
        .succeeded()
        .prints("10\n");
}

#[test]
fn containers_are_refused_without_the_programs_that_map_ids() {
    let user = User::without_environment();
    fs::create_dir(user.path("none")).unwrap();
    let mut create = user.command(&["env", "create", "work", "--containers"]);
    create.env("BAILEY_HELPER_DIRS", user.path("none"));
    let refused = Outcome::of(create.output().unwrap());
    refused.exited(1).says("newuidmap");
    assert!(!user.store("").exists());
    let mut doctor = user.command(&["doctor"]);
    doctor.env("BAILEY_HELPER_DIRS", user.path("none"));
    let said = Outcome::of(doctor.output().unwrap()).stdout;
    assert!(
        said.contains("containers in environments: unavailable (`newuidmap`"),
        "{said}"
    );
}

#[test]
fn programs_build_sandboxes_of_their_own() {
    if !environments() {
        return;
    }
    let user = User::new();
    user.enter(
        "unshare -Urmpf sh -c 'mount -t tmpfs none /tmp && mount -t proc none /proc && echo $$'",
    )
    .succeeded()
    .prints("1\n");
    if Command::new("bwrap").arg("--version").output().is_err() {
        return common::skip_variant("bubblewrap", "bubblewrap is not installed");
    }
    user.enter("bwrap --ro-bind / / --unshare-all --dev /dev --proc /proc echo inside")
        .succeeded()
        .prints("inside\n");
}

const HELPERS: &str = r#"
import ctypes, errno, os, sys
libc = ctypes.CDLL(None, use_errno=True)
def call(*args):
    ctypes.set_errno(0)
    answer = libc.syscall(*[ctypes.c_long(a) if isinstance(a, int) else a for a in args])
    return errno.errorcode.get(ctypes.get_errno(), "?") if answer < 0 else "done"
arm = os.uname().machine == "aarch64"
"#;

#[test]
fn nesting_is_bounded() {
    if !environments() {
        return;
    }
    let user = User::new();
    let program = format!(
        "{HELPERS}{}",
        r#"
import time
answers = []
for _ in range(70):
    ready, tell = os.pipe()
    if os.fork() == 0:
        said = call(97 if arm else 272, 0x10000000)
        os.write(tell, said.encode())
        os.close(tell)
        time.sleep(20)
        os._exit(0)
    os.close(tell)
    answers.append(os.read(ready, 16).decode())
print(answers.count("done"), sorted(set(answers) - {"done"}))
os.kill(-1, 9)
"#
    );
    let outcome = user.python(&program);
    assert_eq!(outcome.stdout, "63 ['ENOSPC']\n", "{}", outcome.stderr);
}

#[test]
fn reaches_into_the_host_are_refused() {
    if !environments() {
        return;
    }
    let user = User::new();
    let program = format!(
        "{HELPERS}{}",
        r#"
numbers = {
    "add_key": (217, 248), "request_key": (218, 249), "keyctl": (219, 250),
    "io_uring_setup": (425, 425), "userfaultfd": (282, 323), "bpf": (280, 321),
    "perf_event_open": (241, 298),
}
for name, (on_arm, on_x86) in numbers.items():
    said = call(on_arm if arm else on_x86, 0, 0, 0, 0, 0)
    if said != ("ENOSYS" if "key" in name else "EPERM"):
        print(name, said)
"#
    );
    user.python(&program).succeeded().prints("");
}

#[test]
fn the_holder_is_out_of_reach() {
    if !environments() {
        return;
    }
    let user = User::new();
    let program = format!(
        "{HELPERS}{}",
        r#"
def probe(where):
    if call(117 if arm else 101, 0x4206, 1, 0, 0) == "done":
        print(where, "traced it")
    process = libc.syscall(434, 1, 0)
    for fd in range(8):
        if call(438, process, fd, 0) == "done":
            print(where, "copied descriptor", fd)
    for name in ["environ", "maps", "mem", "fd", "root"]:
        try:
            path = f"/proc/1/{name}"
            os.listdir(path) if name in ("fd", "root") else open(path, "rb").read(1)
            print(where, "read", name)
        except OSError:
            pass
    try:
        os.kill(1, 9)
        os.kill(1, 15)
    except OSError:
        pass
probe("a session")
if os.fork() == 0:
    if call(97 if arm else 272, 0x10000000) != "done":
        print("no namespace")
    probe("a nested namespace")
    sys.stdout.flush()
    os._exit(0)
os.wait()
print("still here")
print(open("/proc/1/cmdline").read().split("\0")[0:2])
"#
    );
    user.python(&program)
        .succeeded()
        .prints("still here\n['bailey', '--hold-environment']\n");
}

#[test]
fn the_host_is_not_there_to_signal_or_talk_to() {
    if !environments() {
        return;
    }
    use std::os::linux::net::SocketAddrExt;
    use std::os::unix::net::SocketAddr;

    let user = User::new();
    let name = format!("bailey-env-{}", std::process::id());
    let address = SocketAddr::from_abstract_name(&name).unwrap();
    let _listener = UnixListener::bind_addr(&address).unwrap();
    let program = format!(
        r#"
import os, socket
try:
    os.kill({}, 0)
    print("signalled")
except ProcessLookupError:
    print("no process")
try:
    socket.socket(socket.AF_UNIX).connect("\0{name}")
    print("connected")
except ConnectionRefusedError:
    print("no socket")
"#,
        std::process::id()
    );
    user.python(&program)
        .succeeded()
        .prints("no process\nno socket\n");
}

#[test]
fn a_listed_socket_is_reachable() {
    if !environments() {
        return;
    }
    let user = User::new();
    let listed = user.path("runtime/listed.sock");
    let _listed = UnixListener::bind(&listed).unwrap();
    let _other = UnixListener::bind(user.path("runtime/other.sock")).unwrap();
    user.configure(&format!(
        "[filesystem]\nconnect = [\"{}\"]\n",
        listed.display()
    ));
    let program = format!(
        r#"
import os, socket
socket.socket(socket.AF_UNIX).connect("{}")
print(os.listdir("{}"))
"#,
        listed.display(),
        user.path("runtime").display()
    );
    user.python(&program)
        .succeeded()
        .prints("['listed.sock']\n");
}

#[test]
fn a_session_keeps_the_callers_terminal() {
    if !environments() {
        return;
    }
    let user = User::new();
    let inject = r#"
import errno, fcntl, os
for request in (0x5412, 0x541c):
    try:
        fcntl.ioctl(0, request, b"x")
        print("typed")
    except OSError as error:
        print("refused", errno.errorcode[error.errno])
"#;
    user.write("inject.py", inject);
    let wait = r#"
import os, signal
signal.signal(signal.SIGINT, signal.SIG_DFL)
signal.pthread_sigmask(signal.SIG_BLOCK, {signal.SIGCONT})
os.write(1, b"waiting now\n")
while True:
    signal.sigwait({signal.SIGCONT})
    os.write(1, b"woke up\n")
"#;
    user.write("wait.py", wait);
    let mut command = user.command(&["env", "enter", "work", "--quiet", "--", "bash", "--norc"]);
    command.env("TERM", "dumb");
    let mut terminal = Terminal::start(command);
    terminal.expect("$ ");
    let mut step = |keys: &str, until: &str| {
        terminal.seen.clear();
        terminal.send(keys).expect(until);
        terminal.seen.clone()
    };
    let typed = step("python3 inject.py\n", "$ ");
    assert_eq!(typed.matches("refused EPERM").count(), 2, "{typed}");
    step("python3 wait.py\n", "waiting now");
    let stopped = step("\x1a", "$ ");
    assert!(stopped.contains("Stopped"), "{stopped}");
    step("fg\n", "woke up");
    step("\x03", "$ ");
    terminal.send("exit 5\n");
    let (code, seen) = terminal.finish();
    assert_eq!(code, Some(5), "{seen}");
}

#[test]
fn a_policy_is_taken_when_an_environment_starts() {
    if !environments() {
        return;
    }
    let user = User::new();
    let lent = user.path("lent");
    fs::create_dir(&lent).unwrap();
    let look = format!(
        "test -d {} && echo there || echo absent; echo $ADDED",
        lent.display()
    );
    let session = user.stay();
    user.configure(&format!(
        "[filesystem]\nread = [\"{}\"]\n[env]\nset = {{ ADDED = \"yes\" }}\n",
        lent.display()
    ));
    user.enter(&look).succeeded().prints("absent\n\n");
    session.leave();
    user.env(&["stop", "work"]).succeeded();
    user.enter(&look).succeeded().prints("there\nyes\n");
}

#[test]
fn a_policy_that_would_reach_the_host_is_refused() {
    if !environments() {
        return;
    }
    let user = User::new();
    let outside = user.path("outside");
    fs::create_dir(&outside).unwrap();
    let outside = outside.display();
    for (config, said) in [
        (
            format!("[filesystem]\nwrite = [\"{outside}\"]\n"),
            "outside its project",
        ),
        (format!("[resources]\ntmp_dir = \"{outside}\"\n"), "tmp_dir"),
        (
            format!(
                "[filesystem]\nread = [\"{}\"]\n",
                user.path("runtime").display()
            ),
            "`connect` entry",
        ),
        (
            "[network]\nmode = \"host\"\negress_allow = [{ host = \"*\", port = 443 }]\n".into(),
            "its network would be the host's",
        ),
        (
            "[network]\nmode = \"private\"\nbroker = \"builtin\"\negress_allow = [{ host = \
             \"192.0.2.1\", port = 443 }]\n[http]\nintercept = [\"192.0.2.1\"]\n\
             [[http.credential]]\nhost = \"192.0.2.1\"\nauth = \"bearer\"\nsource = \"fd:9\"\n"
                .into(),
            "from a descriptor",
        ),
    ] {
        user.configure(&config);
        user.enter("true").exited(125).says(said);
    }
    let project = user.project("");
    user.configure(&format!(
        "[filesystem]\nwrite = [\"{}\"]\n",
        project.display()
    ));
    user.enter("echo x > a").succeeded();
    assert_eq!(user.read("a"), "a\n");
}

#[test]
fn hooks_run_on_the_host() {
    if !environments() {
        return;
    }
    let user = User::new();
    let mark = user.path("mark");
    user.configure(&format!(
        "[hooks]\npre_launch = [\"echo before >> {0}\"]\npost_exit = [\"echo after \
         $BAILEY_EXIT_CODE >> {0}\"]\n",
        mark.display()
    ));
    let script = format!("test -e {} && echo seen; exit 3", mark.display());
    user.enter(&script).exited(3).prints("");
    let marked = fs::read_to_string(&mark).unwrap();
    assert!(marked.starts_with("before\nafter"), "{marked}");
    user.configure("[hooks]\npre_launch = [\"false\"]\n");
    user.enter("echo ran").exited(125).prints("");
    let deadline = Instant::now() + Duration::from_secs(10);
    while user.holder().is_some() && Instant::now() < deadline {
        std::thread::sleep(Duration::from_millis(20));
    }
    assert_eq!(user.holder(), None);
}

#[test]
fn an_entry_says_what_does_not_hold() {
    if !environments() {
        return;
    }
    let user = User::new();
    let said = user
        .env(&["enter", "work", "--", "true"])
        .succeeded()
        .says("may create user namespaces")
        .says("kernel code")
        .says("network: its own, with no egress")
        .says("not enforced here: execute rights")
        .says("of 20 GiB (a soft cap)");
    assert_eq!(said.stdout, "");
    assert_eq!(user.enter("true").succeeded().stderr, "");
}

#[test]
fn denied_egress_leaves_loopback_alone() {
    if !environments() {
        return;
    }
    let user = User::new();
    user.enter("tail -n +3 /proc/net/dev | cut -d: -f1 | tr -d ' '")
        .succeeded()
        .prints("lo\n");
}

#[test]
fn network_rules_survive_full_capabilities() {
    if !environments() {
        return;
    }
    let user = User::new();
    user.configure(
        "[network]\nmode = \"private\"\negress_allow = [{ host = \"*\", port = 443 }]\n",
    );
    let outcome = user.enter("true");
    if outcome.code != Some(0) {
        return common::skip("the private network cannot be made here");
    }
    let script = r#"
PATH=$PATH:/usr/sbin:/sbin
for as in '' 'unshare -Ur'; do
    for try in 'nft list ruleset' 'nft flush ruleset' 'ip link set lo down' 'ip route flush table main'; do
        $as $try > /tmp/said 2> /dev/null && test -s /tmp/said && cat /tmp/said
    done
done
test $(wc -l < /proc/net/route) -gt 1 && echo routed
"#;
    let outcome = user.enter(script).succeeded();
    assert!(outcome.stdout.contains("routed"), "{}", outcome.stdout);
    assert!(!outcome.stdout.contains("table"), "{}", outcome.stdout);
}

#[test]
fn a_builtin_broker_lives_as_long_as_the_environment() {
    if !environments() {
        return;
    }
    let user = User::new();
    user.configure(
        "[network]\nmode = \"private\"\nbroker = \"builtin\"\negress_allow = [{ host = \
         \"192.0.2.1\", port = 443 }]\n[[http.allow]]\nhost = \"192.0.2.1\"\n",
    );
    let outcome = user.env(&["enter", "work", "--", "sh", "-c", "echo $HTTPS_PROXY"]);
    if outcome.stderr.contains("bailey-broker") {
        return common::skip("the broker is not built");
    }
    let outcome = outcome.succeeded().says("through a broker only");
    assert!(outcome.stdout.starts_with("http://127.0.0.1:"));
    assert_eq!(user.holder(), None);
    let runtime = user.path("runtime");
    wait_for("the end of every helper", || {
        !fs::read_dir("/proc").unwrap().flatten().any(|process| {
            fs::read(process.path().join("environ")).is_ok_and(|held| {
                String::from_utf8_lossy(&held).contains(runtime.to_str().unwrap())
            })
        })
    });
}

#[test]
fn only_a_named_port_is_reached() {
    if !environments() {
        return;
    }
    let probe = UdpSocket::bind("0.0.0.0:0").unwrap();
    let host = match probe.connect("203.0.113.1:9") {
        Ok(()) => probe.local_addr().unwrap().ip(),
        Err(_) => return common::skip("the host has no address"),
    };
    if host.is_loopback() || host.to_string() == "10.0.2.15" {
        return common::skip("the host has no address of its own");
    }
    let [named, other] = [(); 2].map(|()| TcpListener::bind("0.0.0.0:0").unwrap());
    let [open, closed] = [&named, &other].map(|port| port.local_addr().unwrap().port());
    let user = User::new();
    user.configure(&format!(
        "[network]\nmode = \"private\"\negress_allow = [{{ host = \"{host}\", port = {open} }}]\n"
    ));
    let program = format!(
        r#"
import socket
for port in ({open}, {closed}):
    try:
        socket.create_connection(("{host}", port), timeout=2)
        print("reached")
    except OSError:
        print("dropped")
"#
    );
    let outcome = user.python(&program);
    if outcome.code != Some(0) {
        return common::skip("the private network cannot be made here");
    }
    outcome.prints("reached\ndropped\n");
}

#[test]
fn a_network_that_falls_back_to_the_hosts_is_refused() {
    if !environments() {
        return;
    }
    let user = User::new();
    user.configure("[network]\negress = \"allow\"\n");
    let none = user.path("home");
    let output = user
        .session("true")
        .env("BAILEY_HELPER_DIRS", none)
        .output()
        .unwrap();
    Outcome::of(output)
        .exited(125)
        .says("its network would be the host's");
}

#[test]
fn every_session_is_limited() {
    if !environments() {
        return;
    }
    if bailey::backend::probe::probe(false)
        .cgroup_delegated
        .is_empty()
    {
        return common::skip("no cgroup is delegated");
    }
    let user = User::new();
    user.configure("[resources]\nmemory = \"200MiB\"\npids_max = 50\nfile_max = \"1MiB\"\n");
    let session = user.stay();
    let procs = user.record()["run"]["running"]["cgroup"].clone();
    let Some(procs) = procs.as_str().map(PathBuf::from) else {
        session.leave();
        return common::skip("no cgroup can be joined");
    };
    let members = || fs::read_to_string(&procs).unwrap().lines().count();
    let alone = members();
    let second = user.stay();
    assert!(members() > alone, "{alone} and then {}", members());
    user.enter("head -c 2000000 /dev/zero > big 2> /dev/null || echo refused")
        .prints("refused\n");
    user.enter("ulimit -c -H").prints("0\n");
    second.leave();
    session.leave();
    assert!(!procs.exists());
}

/// Have the record name a cgroup that no session can join, until one is refused:
/// the owner of the environment writes the record too.
fn wait_until_refused(user: &User) -> Outcome {
    for _ in 0..20 {
        user.set_record(|record| {
            record["run"]["running"]["cgroup"] = "/proc/1/cgroup".into();
        });
        let outcome = user.enter("true");
        if outcome.code != Some(0) {
            return outcome;
        }
    }
    panic!("every session was let in");
}

#[test]
fn a_session_that_cannot_be_limited_is_refused() {
    if !environments() {
        return;
    }
    let user = User::new();
    let session = user.stay();
    let limited = wait_until_refused(&user);
    limited.exited(125).says("cgroup, `/proc/1`");
    session.leave();
}

#[test]
fn a_full_environment_is_stopped_and_not_started() {
    if !environments() {
        return;
    }
    let user = User::new();
    user.configure("[resources]\ndisk = \"64MiB\"\n");
    assert_eq!(user.enter("true").succeeded().stderr, "");
    let began = Instant::now();
    user.enter("head -c 80000000 /dev/urandom > big; exec sleep 90")
        .exited(137);
    assert!(began.elapsed() < Duration::from_secs(60));
    let listed = user.listed();
    assert!(listed.contains("it was over its disk cap"), "{listed}");
    assert!(listed.contains("of 64 MiB"), "{listed}");
    user.enter("true")
        .exited(125)
        .says("over its disk cap of 64 MiB");
    let differs = user.env(&["diff", "work"]).succeeded();
    assert!(differs.stdout.contains("big"));
    user.env(&["reset", "work"]).succeeded();
    user.enter("true").succeeded();
}

#[test]
fn a_diff_lists_each_kind_while_sessions_run() {
    if !environments() {
        return;
    }
    let user = User::new();
    user.enter("echo changed > a; rm b; echo c > c").succeeded();
    let session = user.stay();
    let seen = user.env(&["diff", "work"]).succeeded().stdout;
    for line in [
        "1 added, 1 modified, 1 deleted",
        "-a\n+changed",
        "deleted   b",
        "+++ /dev/null",
        "+c",
    ] {
        assert!(seen.contains(line), "no `{line}` in {seen}");
    }
    let mut churn = user
        .session("for i in $(seq 300); do echo $i > f$i; rm f$((i - 5)) 2> /dev/null; done; true")
        .spawn()
        .unwrap();
    while churn.try_wait().unwrap().is_none() {
        user.env(&["diff", "work"]).succeeded();
    }
    session.leave().succeeded();
}

#[test]
fn an_apply_moves_the_changes_to_the_project() {
    if !environments() {
        return;
    }
    let user = User::new();
    user.enter("echo changed > a; rm b; mkdir d; echo c > d/c")
        .succeeded();
    user.env(&["apply", "work"])
        .succeeded()
        .says("2 added, 1 modified, 1 deleted");
    assert_eq!(user.read("a"), "changed\n");
    assert_eq!(user.read("d/c"), "c\n");
    assert!(!user.project("b").exists());
    let left = user.env(&["diff", "work"]).succeeded();
    assert!(left.stdout.contains("0 added, 0 modified, 0 deleted"));
    user.enter("cat a d/c; echo again > a")
        .prints("changed\nc\n");
    user.env(&["apply", "work"]).succeeded();
    assert_eq!(user.read("a"), "again\n");
}

#[test]
fn an_apply_refuses_what_changed_on_both_sides() {
    if !environments() {
        return;
    }
    let user = User::new();
    user.enter("echo agent > a; echo c > c").succeeded();
    std::thread::sleep(Duration::from_millis(20));
    user.write("a", "user\n");
    user.env(&["apply", "work"])
        .exited(1)
        .says("were not committed");
    assert_eq!(user.read("a"), "user\n");
    assert!(!user.project("c").exists());
    user.enter("cat a c").prints("agent\nc\n");
}

#[test]
fn an_edit_that_a_later_session_saw_is_no_conflict() {
    if !environments() {
        return;
    }
    let user = User::new();
    user.enter("echo one > b").succeeded();
    user.write("a", "user\n");
    user.enter("echo agent >> a").succeeded();
    user.enter("true").succeeded();
    user.env(&["apply", "work"]).succeeded();
    assert_eq!(user.read("a"), "user\nagent\n");
}

#[test]
fn an_edit_that_the_layer_hides_is_a_conflict() {
    if !environments() {
        return;
    }
    let user = User::new();
    user.enter("echo one > a").succeeded();
    user.write("a", "user\n");
    user.enter("echo two > a").succeeded();
    user.enter("echo three > a").succeeded();
    user.env(&["apply", "work"])
        .exited(1)
        .says("a: changed in the project too")
        .says("--theirs a");
    assert_eq!(user.read("a"), "user\n");
}

#[test]
fn an_edit_between_a_read_and_a_replacement_is_a_conflict() {
    if !environments() {
        return;
    }
    let user = User::new();
    user.enter("true").succeeded();
    let mut child = user
        .session("cat a > c; echo read; read go; echo agent >> c; mv c a")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    let mut said = [0; 5];
    let mut stdout = child.stdout.take().unwrap();
    stdout.read_exact(&mut said).unwrap();
    user.write("a", "user\n");
    drop(child.stdin.take());
    child.wait().unwrap();
    user.env(&["apply", "work"])
        .exited(1)
        .says("a: changed in the project too");
}

#[test]
fn a_record_without_moments_has_one_for_the_layer() {
    if !environments() {
        return;
    }
    let user = User::new();
    user.enter("echo one > b").succeeded();
    fs::remove_file(user.store("moments.json")).unwrap();
    user.set_record(|record| drop(record.as_object_mut().unwrap().remove("period")));
    user.write("b", "user\n");
    user.enter("echo two > b").succeeded();
    user.env(&["apply", "work"])
        .exited(1)
        .says("b: changed in the project too");
}

#[test]
fn a_part_of_the_changes_is_applied() {
    if !environments() {
        return;
    }
    let user = User::new();
    fs::create_dir(user.project("src")).unwrap();
    user.write("src/main", "main\n");
    user.enter(
        "echo agent > a; rm b; mkdir -p new/deep src/in; echo 1 > new/deep/one; echo 2 > new/two; \
         chmod 555 new; mv src/main src/moved; echo x > src/in/x",
    )
    .succeeded();
    user.env(&["apply", "work", "--", "new/deep", "a"])
        .succeeded()
        .says("applied a part of `work`")
        .says("still pending in `work`: ");
    assert_eq!(user.read("a"), "agent\n");
    assert_eq!(user.read("new/deep/one"), "1\n");
    assert!(!user.project("new/two").exists());
    assert_eq!(user.read("b"), "b\n");

    let differs = user.env(&["diff", "work"]).succeeded().stdout;
    assert!(!differs.contains("new/deep"), "{differs}");
    user.write("new/deep/user", "user\n");
    user.enter("cat a new/deep/one new/two new/deep/user src/moved; test ! -e b")
        .succeeded()
        .prints("agent\n1\n2\nuser\nmain\n");

    user.env(&["apply", "work", "--", "src/in"]).succeeded();
    user.env(&["apply", "work"]).succeeded();
    assert_eq!(user.read("new/two"), "2\n");
    assert_eq!(user.read("new/deep/user"), "user\n");
    assert_eq!(user.read("src/moved"), "main\n");
    assert!(!user.project("b").exists() && !user.project("src/main").exists());
    let mode = fs::metadata(user.project("new")).unwrap().permissions();
    assert_eq!(mode.mode() & 0o777, 0o555);
    fs::set_permissions(user.project("new"), fs::Permissions::from_mode(0o755)).unwrap();
}

#[test]
fn what_the_project_ignores_stays_in_the_environment() {
    if !environments() {
        return;
    }
    let user = User::new();
    user.enter(
        "echo node_modules/ > .gitignore; mkdir -p node_modules/p sub/node_modules; \
         echo p > node_modules/p/i; echo q > sub/node_modules/q; echo s > sub/s; echo agent > a",
    )
    .succeeded();
    let differs = user.env(&["diff", "work"]).succeeded().stdout;
    assert!(
        differs.contains("3 added, 1 modified, 0 deleted"),
        "{differs}"
    );
    assert!(differs.contains(".gitignore"), "{differs}");
    assert!(!differs.contains("node_modules/p"), "{differs}");
    let told = "left out: 5 ignored paths, at node_modules/, sub/node_modules/";
    assert!(differs.contains(told), "{differs}");
    let all = user.env(&["diff", "work", "--ignored"]).succeeded().stdout;
    assert!(all.contains("node_modules/p/i"), "{all}");

    let applied = user.env(&["apply", "work"]).succeeded().says(told);
    assert!(
        !applied.stderr.contains("still pending"),
        "{}",
        applied.stderr
    );
    assert_eq!(user.read("a"), "agent\n");
    assert_eq!(user.read("sub/s"), "s\n");
    assert!(!user.project("node_modules").exists());
    assert!(!user.project("sub/node_modules").exists());
    user.enter("cat node_modules/p/i sub/node_modules/q a")
        .succeeded()
        .prints("p\nq\nagent\n");

    user.env(&["apply", "work"])
        .succeeded()
        .says("nothing to apply but 5 ignored paths");
    user.write("a", "user\n");
    user.enter("cat a; echo again >> a").prints("user\n");
    user.env(&["apply", "work", "--", "node_modules/p"])
        .succeeded()
        .says("still pending in `work`: 0 added, 1 modified, 0 deleted");
    assert_eq!(user.read("node_modules/p/i"), "p\n");
    user.env(&["apply", "work", "--ignored"]).succeeded();
    assert_eq!(user.read("sub/node_modules/q"), "q\n");
    assert_eq!(user.read("a"), "user\nagain\n");
}

#[test]
fn an_interrupted_apply_keeps_what_the_project_ignores() {
    if !environments() {
        return;
    }
    let user = User::new();
    user.write(".gitignore", "out\n");
    user.enter("mkdir out; echo o > out/o; echo agent > a; echo agent > b")
        .succeeded();
    user.write("a", "agent\n");
    user.set_record(|record| {
        record["apply"] = serde_json::json!({"partial": {"applied": ["a"], "failure": null}});
    });
    user.env(&["apply", "work"]).succeeded().says("interrupted");
    assert_eq!(user.read("b"), "agent\n");
    assert!(!user.project("out").exists());
    user.enter("cat out/o").succeeded().prints("o\n");
}

#[test]
fn an_environment_with_only_ignored_changes_is_removed() {
    if !environments() {
        return;
    }
    let user = User::new();
    user.write(".gitignore", "out\n");
    user.enter("mkdir out; echo o > out/o; echo agent > a")
        .succeeded();
    user.env(&["remove", "work"])
        .exited(1)
        .says("0 added, 1 modified, 0 deleted");
    user.env(&["apply", "work"]).succeeded();
    user.enter("mkdir -p tools/out; echo o > tools/out/o")
        .succeeded();
    user.env(&["remove", "work"])
        .succeeded()
        .says("it held 4 ignored paths, at out/, tools/out/");
    assert!(!user.store("").exists());
}

#[test]
fn what_leads_to_ignored_files_is_no_conflict() {
    if !environments() {
        return;
    }
    let user = User::new();
    user.write(".gitignore", "dist/\n");
    fs::create_dir(user.project("pkg")).unwrap();
    user.write("pkg/s", "s\n");
    user.enter("mkdir pkg/dist; echo x > pkg/dist/x; echo one > a")
        .succeeded();
    user.env(&["apply", "work"]).succeeded();
    fs::remove_dir_all(user.project("pkg")).unwrap();
    user.enter("echo two > a").succeeded();
    user.env(&["apply", "work"]).succeeded();
    assert_eq!(user.read("a"), "two\n");
    assert!(!user.project("pkg").exists());
}

#[test]
fn a_replaced_directory_leaves_new_ignored_files_behind() {
    if !environments() {
        return;
    }
    let user = User::new();
    user.write(".gitignore", "dist/\n");
    fs::create_dir(user.project("pkg")).unwrap();
    user.write("pkg/old", "old\n");
    user.enter("rm -r pkg; mkdir -p pkg/dist; echo x > pkg/dist/x; echo s > pkg/s")
        .succeeded();
    user.env(&["apply", "work"])
        .succeeded()
        .says("left out: 2 ignored paths, at pkg/dist/");
    assert_eq!(user.read("pkg/s"), "s\n");
    assert!(!user.project("pkg/old").exists() && !user.project("pkg/dist").exists());
    user.write("pkg/later", "later\n");
    user.enter("cat pkg/dist/x pkg/s pkg/later; test ! -e pkg/old")
        .succeeded()
        .prints("x\ns\nlater\n");
}

#[test]
fn an_applied_environment_shows_later_edits_of_the_project() {
    if !environments() {
        return;
    }
    let user = User::new();
    user.write(".gitignore", "dist/\n");
    user.enter("mkdir dist; echo x > dist/x; echo b > b; echo c > c")
        .succeeded();
    user.env(&["apply", "work"]).succeeded();
    user.write("b", "user\n");
    user.write("c", "user\n");
    user.enter("cat b c dist/x; echo a > a")
        .succeeded()
        .prints("user\nuser\nx\n");
    user.env(&["apply", "work"])
        .succeeded()
        .says("nothing to apply but 2 ignored paths");
    user.write("a", "user\n");
    user.enter("cat a").succeeded().prints("user\n");
}

#[test]
fn a_directory_made_for_ignored_files_shows_what_the_project_gets_there() {
    if !environments() {
        return;
    }
    let user = User::new();
    user.write(".gitignore", "dist/\n");
    fs::create_dir(user.project("tools")).unwrap();
    user.write("tools/s", "s\n");
    user.enter("rm -r tools; mkdir -p tools/web/dist new/dist; echo x > tools/web/dist/x; echo c > c; echo n > new/dist/n")
        .succeeded();
    fs::remove_dir_all(user.project("tools")).unwrap();
    user.env(&["apply", "work"]).succeeded();
    assert!(!user.project("tools").exists() && !user.project("new").exists());
    for dir in ["tools", "new"] {
        fs::create_dir(user.project(dir)).unwrap();
        user.write(&format!("{dir}/later"), "later\n");
    }
    user.enter("cat tools/later new/later tools/web/dist/x new/dist/n; echo two > c")
        .succeeded()
        .prints("later\nlater\nx\nn\n");
    user.env(&["apply", "work"])
        .succeeded()
        .says(": 0 added, 1 modified, 0 deleted");
    user.env(&["apply", "work", "--", "tools/web/dist"])
        .succeeded();
    assert_eq!(user.read("tools/web/dist/x"), "x\n");
    assert_eq!(user.read("tools/later"), "later\n");
    let left = user.env(&["diff", "work"]).succeeded().stdout;
    assert!(left.contains("0 added, 0 modified, 0 deleted"), "{left}");
}

#[test]
fn packages_that_the_project_had_are_replaced_in_full() {
    if !environments() {
        return;
    }
    let user = User::new();
    user.write(".gitignore", "node_modules/\ndist/\n");
    fs::create_dir_all(user.project("pkg/node_modules/left")).unwrap();
    user.enter(
        "rm -r pkg; mkdir -p pkg/node_modules/right/dist; echo x > pkg/node_modules/right/dist/x",
    )
    .succeeded();
    user.env(&["apply", "work"]).succeeded();
    assert_eq!(user.read("pkg/node_modules/right/dist/x"), "x\n");
    assert!(!user.project("pkg/node_modules/left").exists());
}

/// A user whose environment, `work`, is a live one with `config`.
fn live(config: &str) -> User {
    let user = User::without_environment();
    user.configure(config);
    user.env(&["create", "work", "--live"]).succeeded();
    user
}

#[test]
fn a_live_environment_writes_the_project_itself() {
    if !environments() {
        return;
    }
    let user = live("");
    assert!(user.listed().contains("works on the project itself"));
    let mut child = user
        .session("echo agent > a; rm b; echo wrote; read go; cat c; touch ../out")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    let mut stdout = child.stdout.take().unwrap();
    stdout.read_exact(&mut [0; 6]).unwrap();
    assert_eq!(user.read("a"), "agent\n");
    assert!(!user.project("b").exists());
    user.write("c", "user\n");
    drop(child.stdin.take());
    let mut said = String::new();
    stdout.read_to_string(&mut said).unwrap();
    assert_eq!(said, "user\n");
    child.wait().unwrap();
    assert!(!user.path("work/out").exists());

    for command in ["diff", "apply", "reset"] {
        user.env(&[command, "work"])
            .exited(1)
            .says("works on the project itself, so every change is in");
    }
    let said = Outcome::of(
        user.command(&["env", "enter", "work", "--", "true"])
            .output()
            .unwrap(),
    );
    said.says("the project is the real directory");
    user.env(&["remove", "work"]).succeeded();
    assert_eq!(user.read("a"), "agent\n");
    assert_eq!(user.read("c"), "user\n");
}

#[test]
fn what_a_live_project_keeps_closed_stays_closed() {
    if !environments() {
        return;
    }
    let user = User::without_environment();
    for dir in ["hooks", "secret"] {
        fs::create_dir(user.project(dir)).unwrap();
        user.write(&format!("{dir}/f"), "mine\n");
    }
    let (hooks, secret) = (user.project("hooks"), user.project("secret"));
    user.configure(&format!(
        "[filesystem]\nread_only = [{hooks:?}]\ndeny = [{secret:?}]\n"
    ));
    user.env(&["create", "work", "--live"]).succeeded();
    let attempts = "touch hooks/new; echo x > hooks/f; rm hooks/f; mv hooks other; rm -r hooks; \
                    umount hooks; mount -o remount,bind,rw hooks; umount -l hooks; touch hooks/new; \
                    cat secret/f; mv secret open; umount secret; cat secret/f; umount .; \
                    mount -o remount,bind,suid,dev .";
    let nested = format!("unshare -Urm sh -c '{attempts}'; {attempts}; echo done > a");
    let said = user.enter(&nested).succeeded();
    assert_eq!(said.stdout, "", "{}", said.stderr);
    assert_eq!(user.read("a"), "done\n");
    assert_eq!(user.read("hooks/f"), "mine\n");
    assert_eq!(user.read("secret/f"), "mine\n");
    assert_eq!(fs::read_dir(&hooks).unwrap().count(), 1);
    let there = user.enter("grep -c ' /[^ ]*proj [^ ]*nosuid,nodev' /proc/self/mountinfo");
    assert_ne!(there.stdout.trim(), "0", "{}", there.stderr);
}

#[test]
fn an_environment_becomes_live_only_without_changes() {
    if !environments() {
        return;
    }
    let user = User::new();
    user.write(".gitignore", "out\n");
    user.enter("echo agent > a; echo o > out").succeeded();
    for _ in 0..2 {
        user.env(&["update", "work", "--live"])
            .exited(1)
            .says("bailey env apply --ignored work")
            .says("bailey env reset work");
        user.env(&["apply", "work"]).succeeded();
    }
    assert!(!user.listed().contains("works on the project itself"));
    user.env(&["reset", "work"]).succeeded();
    user.env(&["update", "work", "--live"]).succeeded();
    user.enter("echo live > a").succeeded();
    assert_eq!(user.read("a"), "live\n");
    user.env(&["update", "work"]).succeeded();
    user.enter("cat a; echo layer > a")
        .succeeded()
        .prints("live\n");
    assert_eq!(user.read("a"), "live\n");
}

#[test]
fn a_live_session_names_changed_files_that_run_by_themselves() {
    if !environments() {
        return;
    }
    let user = live("");
    fs::create_dir_all(user.project(".git/hooks")).unwrap();
    user.write("mise.toml", "");
    let said = user.enter("echo agent > a").succeeded();
    assert!(!said.stderr.contains("by themselves"), "{}", said.stderr);
    let said = user
        .enter("echo true > .git/hooks/pre-commit; exit 3")
        .exited(3)
        .says("run on this machine by themselves")
        .says(".git/hooks/pre-commit  [git]");
    assert!(!said.stderr.contains("mise.toml"), "{}", said.stderr);
    user.enter("(sleep 0.5; echo true > .git/hooks/late) & exit 0")
        .succeeded();
    wait_for("the end of the environment", || {
        user.listed().contains("stopped")
    });
    user.enter("true").says(".git/hooks/late  [git]");
    let said = user.enter("true");
    assert!(!said.stderr.contains("by themselves"), "{}", said.stderr);
}

#[test]
fn a_closed_path_that_was_replaced_outside_is_named() {
    if !environments() {
        return;
    }
    let user = User::without_environment();
    let (a, b) = (user.project("a"), user.project("b"));
    user.configure(&format!(
        "[filesystem]\nread_only = [{a:?}]\ndeny = [{b:?}]\n"
    ));
    user.env(&["create", "work", "--live"]).succeeded();
    user.write("a", "changed in place\n");
    let said = user.enter("true").succeeded();
    assert!(!said.stderr.contains("replaced"), "{}", said.stderr);
    let replace = || {
        user.write("c", "new\n");
        fs::rename(user.project("c"), &a).unwrap();
    };
    let names_it = |said: &Outcome| {
        assert!(!said.stderr.contains(&format!("{} was", b.display())));
        said.stderr
            .contains(&format!("{} was replaced", a.display()))
    };
    let session = user.stay();
    replace();
    assert!(names_it(&user.enter("true").succeeded()));
    session.leave();
    user.env(&["stop", "work"]);
    assert!(!names_it(&user.enter("true").succeeded()));

    let mut alone = user
        .session("echo in; read go")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let mut stdout = alone.stdout.take().unwrap();
    stdout.read_exact(&mut [0; 3]).unwrap();
    replace();
    drop(alone.stdin.take());
    assert!(names_it(&Outcome::of(alone.wait_with_output().unwrap())));
}

#[test]
fn a_live_project_may_be_another_directory_later() {
    if !environments() {
        return;
    }
    let user = live("");
    user.enter("true").succeeded();
    user.set_record(|record| record["baseline"]["device"] = 1.into());
    user.enter("echo one > a").succeeded();
    fs::rename(user.project(""), user.path("work/before")).unwrap();
    fs::create_dir(user.project("")).unwrap();
    user.enter("echo two > a").succeeded();
    assert_eq!(user.read("a"), "two\n");
    assert_eq!(
        fs::read_to_string(user.path("work/before/a")).unwrap(),
        "one\n"
    );
}

#[test]
fn an_environment_from_before_has_a_layer() {
    if !environments() {
        return;
    }
    let user = User::new();
    user.set_record(|record| {
        record.as_object_mut().unwrap().remove("live").unwrap();
        let flags = record["flags"].as_object_mut().unwrap();
        flags.remove("live").unwrap();
    });
    user.enter("echo agent > a").succeeded();
    assert_ne!(user.read("a"), "agent\n");
}

#[test]
fn what_could_not_be_given_is_tried_again_in_any_kind() {
    if !environments() {
        return;
    }
    let user = User::new();
    user.set_record(|record| record["live"]["strays"] = "theirs: why".into());
    assert!(user.listed().contains("theirs: why"));
    let said = user.enter("true").succeeded();
    assert!(!said.stderr.contains("theirs"), "{}", said.stderr);
    assert!(!user.listed().contains("theirs"));
}

#[test]
fn a_named_part_says_which_ignored_files_it_left_out() {
    if !environments() {
        return;
    }
    let user = User::new();
    user.write(".gitignore", "dist/\n");
    user.enter("mkdir -p sub/dist only/dist; echo 1 | tee sub/b sub/dist/x only/dist/x")
        .succeeded();
    user.env(&["apply", "work", "--", "sub"])
        .succeeded()
        .says("left out: 2 ignored paths, at sub/dist/; ");
    assert_eq!(user.read("sub/b"), "1\n");
    user.env(&["apply", "work", "--", "only"])
        .exited(1)
        .says("nothing is selected but 2 ignored paths, at only/dist/");
    user.env(&["apply", "work", "--except", "sub/dist"])
        .succeeded()
        .says("nothing to apply but 2 ignored paths, at only/dist/");
}

#[test]
fn a_conflict_is_left_for_later_or_settled() {
    if !environments() {
        return;
    }
    let user = User::new();
    user.enter("echo agent > a; echo agent > b; rm -f gone")
        .succeeded();
    for name in ["a", "b"] {
        user.write(name, "user\n");
    }
    user.enter("echo c > c").succeeded();
    user.env(&["apply", "work", "--except", "a", "--except", "b"])
        .succeeded();
    assert_eq!(user.read("c"), "c\n");
    user.env(&["apply", "work", "--theirs", "a"])
        .exited(1)
        .says("b: changed in the project too");
    assert_eq!(user.read("a"), "user\n");
    let said = user
        .env(&["apply", "work", "--theirs", "a", "--", "a"])
        .succeeded()
        .stderr;
    assert_eq!(user.read("a"), "agent\n");
    let kept = said.split(" is in ").nth(1).unwrap();
    let kept = Path::new(kept.split(',').next().unwrap()).join("a");
    assert_eq!(fs::read_to_string(kept).unwrap(), "user\n");
    assert_eq!(user.read("b"), "user\n");
    user.env(&["apply", "work", "--theirs", "."])
        .exited(1)
        .says("needs the path");
}

#[test]
fn a_part_of_the_changes_is_dropped() {
    if !environments() {
        return;
    }
    let user = User::new();
    user.enter("echo agent > a; rm b; mkdir -p new; echo 1 > new/one; echo 2 > new/two")
        .succeeded();
    user.env(&["reset", "work", "--", "a", "new/one"])
        .succeeded()
        .says("dropped a part");
    user.enter("cat a; ls new; test ! -e b")
        .succeeded()
        .prints("a\ntwo\n");
    user.env(&["reset", "work", "--", "gone"])
        .exited(1)
        .says("nothing at `gone` was changed");
    user.env(&["reset", "--except", "new/two"]).succeeded();
    user.enter("cat b; ls new").succeeded().prints("b\ntwo\n");
    user.env(&["reset", "--", "."]).succeeded();
    let left = user.env(&["diff"]).succeeded().stdout;
    assert!(left.contains("0 added, 0 modified, 0 deleted"), "{left}");
}

#[test]
fn what_cannot_be_applied_stays_in_the_layer() {
    if !environments() {
        return;
    }
    let user = User::new();
    user.enter("mkfifo pipe; echo agent > a; mkdir closed; echo work > closed/f; chmod 0 closed")
        .succeeded();
    user.env(&["apply", "work", "--", "pipe"])
        .exited(1)
        .says("nothing that is selected can be committed, such as added     pipe");
    user.env(&["apply", "work"])
        .succeeded()
        .says("left out: added     closed/")
        .says("applied `work` to ")
        .says("left out: added     pipe")
        .says(": 0 added, 1 modified, 0 deleted")
        .says("still pending in `work`: 1 added");
    assert_eq!(user.read("a"), "agent\n");
    user.env(&["apply", "work"]).exited(1).says("closed/");
    user.enter("test ! -e pipe; chmod 755 closed").succeeded();
    user.env(&["apply", "work"]).succeeded();
    assert_eq!(user.read("closed/f"), "work\n");
}

#[test]
fn applying_nothing_keeps_what_is_pending() {
    if !environments() {
        return;
    }
    let user = User::new();
    user.enter("echo agent > a; echo c > c").succeeded();
    user.env(&["apply", "work", "--except", "a", "--except", "c"])
        .exited(1)
        .says("nothing that was changed is selected");
    user.env(&["apply", "work", "--except", "."])
        .exited(1)
        .says("nothing that was changed is selected");
    assert_eq!(user.read("a"), "a\n");
    user.enter("cat a c").succeeded().prints("agent\nc\n");
    user.env(&["apply", "work"]).succeeded();
    assert_eq!(user.read("a") + &user.read("c"), "agent\nc\n");
}

/// What an agent writes after an apply that was killed is no part of that.
#[test]
fn a_killed_apply_is_finished_before_the_next_session() {
    if !environments() {
        return;
    }
    let user = User::new();
    user.enter("echo agent > a; echo c > c").succeeded();
    user.write("a", "agent\n");
    user.set_record(|record| {
        record["apply"] = serde_json::json!({"partial": {"applied": ["a"], "failure": null}});
    });
    user.enter("echo later > a").succeeded();
    user.env(&["apply", "work"]).succeeded();
    assert_eq!(user.read("a"), "later\n");
    assert_eq!(user.read("c"), "c\n");
}

/// The project may have changed in any way before what was written leaves the
/// layer.
#[test]
fn a_killed_apply_is_finished_over_a_moved_directory() {
    if !environments() {
        return;
    }
    let user = User::new();
    user.enter("mkdir -p n/m; echo 1 > n/m/x; echo 2 > n/m/y")
        .succeeded();
    fs::create_dir_all(user.project("real/m")).unwrap();
    user.write("real/m/x", "1\n");
    std::os::unix::fs::symlink("real", user.project("n")).unwrap();
    user.set_record(|record| {
        let applied = ["n", "n/m", "n/m/x"];
        record["apply"] = serde_json::json!({"partial": {"applied": applied, "failure": null}});
    });
    user.enter("cat n/m/y")
        .succeeded()
        .says("completing an apply or reset of `work`")
        .prints("2\n");
}

#[test]
fn a_reset_that_was_killed_is_finished() {
    if !environments() {
        return;
    }
    let user = User::new();
    user.enter("echo agent > a").succeeded();
    user.write("a", "user\n");
    fs::rename(user.store("upper"), user.store("aside")).unwrap();
    fs::create_dir(user.store("upper.next")).unwrap();
    let differs = user.env(&["diff", "work"]).succeeded().stdout;
    assert!(differs.contains(": nothing"), "{differs}");
    user.enter("cat a; echo b > b").succeeded().prints("user\n");
    user.env(&["apply", "work"]).succeeded();
    assert_eq!(user.read("a"), "user\n");
    assert_eq!(user.read("b"), "b\n");
}

#[test]
fn an_edit_beneath_a_directory_the_agent_closed_is_a_conflict() {
    if !environments() {
        return;
    }
    let user = User::new();
    fs::create_dir(user.project("d")).unwrap();
    user.write("d/x", "x\n");
    user.enter("echo agent > d/x; chmod 000 d").succeeded();
    user.write("d/x", "user\n");
    user.enter("chmod 755 d; cat d/x; echo later >> d/x")
        .succeeded()
        .prints("agent\n");
    user.enter("true").succeeded();
    user.env(&["apply", "work"])
        .exited(1)
        .says("d/x: changed in the project too");
    assert_eq!(user.read("d/x"), "user\n");
}

#[test]
fn what_an_apply_wrote_itself_is_no_conflict() {
    if !environments() {
        return;
    }
    let user = User::new();
    fs::create_dir(user.project("d")).unwrap();
    for name in ["d/x", "d/y"] {
        user.write(name, "user\n");
    }
    fs::hard_link(user.project("a"), user.project("linked")).unwrap();
    user.enter("chmod 700 d; echo 1 > d/x; echo 2 > d/y; echo 3 > a; echo 4 > linked")
        .succeeded();
    user.env(&["apply", "work", "--", "d/x", "a"]).succeeded();
    user.env(&["apply", "work", "--", "linked"]).succeeded();
    user.enter("mkdir n; echo 1 > n/x; echo 2 > n/y")
        .succeeded();
    user.env(&["apply", "work", "--", "n/x"]).succeeded();
    user.enter("chmod 700 n; chmod 750 d").succeeded();
    user.env(&["apply", "work", "--", "n", "d"]).succeeded();
    user.enter("cp -r d e; rm -r d").succeeded();
    user.env(&["apply", "work"]).succeeded();
    assert_eq!(user.read("e/x") + &user.read("e/y"), "1\n2\n");
    assert_eq!(user.read("a") + &user.read("linked"), "3\n4\n");
    assert!(!user.project("d").exists());

    fs::hard_link(user.project("a"), user.project("e/a")).unwrap();
    user.enter("echo 5 > a; rm -r e").succeeded();
    user.env(&["apply", "work", "--", "e"]).succeeded();
    user.env(&["apply", "work"]).succeeded();
    assert_eq!(user.read("a"), "5\n");
}

#[test]
fn an_edit_seen_before_its_directory_was_deleted_is_no_conflict() {
    if !environments() {
        return;
    }
    let user = User::new();
    for dir in ["d/in", "e"] {
        fs::create_dir_all(user.project(dir)).unwrap();
        for name in ["y", "z"] {
            user.write(&format!("{dir}/{name}"), "first\n");
        }
    }
    user.enter("echo agent > d/in/y; echo agent > e/y")
        .succeeded();
    user.write("d/in/new", "user\n");
    user.write("e/y", "user\n");
    user.enter("cat d/in/new; rm -r d e; mkdir e; echo agent > e/y")
        .succeeded()
        .prints("user\n");
    user.enter("mkdir -p d/in; echo again > d/in/z; chmod 700 d/in")
        .succeeded();
    let refused = user
        .env(&["apply", "work"])
        .exited(1)
        .says("e/y: changed in the project too")
        .says("`--except e` to leave all of that for later");
    assert!(!refused.stderr.contains("d/"), "{}", refused.stderr);
    assert_eq!(refused.stderr.matches("e/y: ").count(), 1);
    user.env(&["apply", "work", "--", "d"]).succeeded();
    assert_eq!(user.read("d/in/z"), "again\n");
    assert!(!user.project("d/in/new").exists());
    assert_eq!(user.read("e/y"), "user\n");
}

#[test]
fn an_apply_that_was_killed_after_it_wrote_is_finished() {
    if !environments() {
        return;
    }
    let user = User::new();
    user.enter("echo agent > a; mkdir new; echo 1 > new/one; echo 2 > new/two")
        .succeeded();
    user.write("a", "agent\n");
    fs::create_dir(user.project("new")).unwrap();
    user.write("new/one", "1\n");
    user.set_record(|record| {
        let applied = ["a", "new", "new/one"];
        record["apply"] = serde_json::json!({"partial": {"applied": applied, "failure": null}});
    });
    user.env(&["apply", "work"])
        .succeeded()
        .says("still pending in `work`: 1 added")
        .says("applied `work`");
    assert_eq!(user.read("new/two"), "2\n");
    assert_eq!(user.read("new/one"), "1\n");
}

/// What was written is the project's, so an interruption while it is taken out
/// of the layer loses nothing.
#[test]
fn what_was_applied_and_is_still_in_the_layer_is_no_change() {
    if !environments() {
        return;
    }
    let user = User::new();
    user.enter("echo agent > a; mkdir new; echo 1 > new/one; echo c > c")
        .succeeded();
    user.env(&["apply", "work", "--except", "c"]).succeeded();
    for name in ["a", "new/one"] {
        let layer = user.project_layer(name);
        fs::create_dir_all(layer.parent().unwrap()).unwrap();
        fs::copy(user.project(name), layer).unwrap();
    }
    let differs = user.env(&["diff", "work"]).succeeded().stdout;
    assert!(
        differs.contains("1 added, 0 modified, 0 deleted"),
        "{differs}"
    );
    user.env(&["apply", "work"]).succeeded();
    assert_eq!(user.read("c"), "c\n");
}

#[test]
fn an_apply_that_stopped_part_way_needs_a_reset() {
    if !environments() {
        return;
    }
    let user = User::new();
    user.enter("echo c > c; echo kept > ~/kept").succeeded();
    user.set_record(|record| {
        record["apply"] = serde_json::json!({"partial": {"applied": [], "failure": null}});
    });
    let left = user.project(".bailey-commit-work-0123456789abcdef");
    fs::write(&left, "").unwrap();
    user.env(&["apply", "work"])
        .exited(1)
        .says("did not complete");
    user.enter("true").exited(125).says("bailey env reset work");
    assert!(user.listed().contains("stopped part way"));
    user.env(&["reset", "work"]).succeeded();
    assert!(!left.exists());
    user.enter("test ! -e c && cat ~/kept")
        .succeeded()
        .prints("kept\n");
    user.env(&["apply", "work"]).succeeded();
}

#[test]
fn a_removed_environment_frees_its_name() {
    if !environments() {
        return;
    }
    let user = User::new();
    user.enter("echo c > c; mkdir -p ~/closed/in; touch ~/closed/in/file; chmod 500 ~/closed/in")
        .succeeded();
    user.env(&["remove", "work"])
        .exited(1)
        .says("1 added, 0 modified, 0 deleted")
        .says("bailey env apply work");
    assert_eq!(user.project_layer("c").metadata().unwrap().len(), 2);
    user.env(&["remove", "--force", "work"])
        .succeeded()
        .says("1 added");
    let left = fs::read_dir(user.path("state/bailey/envs")).unwrap();
    assert_eq!(left.count(), 0);
    user.env(&["create", "work"]).succeeded();
    user.enter("ls -A ~; test ! -e c").succeeded().prints("");
}

/// What changed in the project while the layer held nothing is no conflict.
#[test]
fn an_unused_layer_starts_from_the_project_as_it_is() {
    if !environments() {
        return;
    }
    let user = User::new();
    user.write("a", "mine\n");
    user.enter("cat a; echo theirs >> a").prints("mine\n");
    user.env(&["apply", "work"]).succeeded();
    assert_eq!(user.read("a"), "mine\ntheirs\n");
}

/// `/tmp` is on the disk, where a browser or a build finds room, and goes when
/// the environment stops. A size for it asks for memory instead.
#[test]
fn a_tmp_is_on_the_disk_until_the_environment_stops() {
    if !environments() {
        return;
    }
    let user = User::new();
    let session = user.stay();
    user.enter("echo kept > /tmp/file").succeeded();
    let stored = user.store("tmp/file");
    assert_eq!(fs::read_to_string(&stored).unwrap(), "kept\n");
    session.leave().succeeded();
    assert!(!stored.exists());
    user.configure("[resources]\ntmp_size = \"16MiB\"\n");
    user.enter("test ! -e /tmp/file; stat -f -c %T /tmp")
        .succeeded()
        .prints("tmpfs\n");
}

/// A record from before environments had flags, and one that asks for what no
/// start allows.
#[test]
fn a_record_without_flags_is_read_and_unusable_flags_are_refused() {
    if !environments() {
        return;
    }
    let user = User::new();
    user.set_record(|record| {
        record.as_object_mut().unwrap().remove("flags");
    });
    user.enter("cat a").prints("a\n");
    let refused = "outside its project";
    user.env(&["update", "work", "--allow-write", ".."])
        .exited(1)
        .says(refused);
    user.enter("cat a").prints("a\n");
    user.env(&["create", "other", "--allow-write", ".."])
        .exited(1)
        .says(refused);
    assert!(!user.listed().contains("other"));
}

/// A session that has just ended is not a reason to refuse.
#[test]
fn a_command_waits_for_an_environment_that_is_ending() {
    if !environments() {
        return;
    }
    let user = User::new();
    let session = user.stay();
    std::thread::scope(|scope| {
        scope.spawn(move || {
            std::thread::sleep(Duration::from_millis(300));
            drop(session);
        });
        user.env(&["update", "work"]).succeeded();
    });
}

#[test]
fn a_mode_of_the_project_stays_pending() {
    if !environments() {
        return;
    }
    let user = User::new();
    user.enter("chmod 750 .").succeeded();
    user.enter("stat -c %a .").prints("750\n");
    let seen = user.env(&["diff", "work"]).succeeded().stdout;
    assert!(seen.contains("to 750"), "{seen}");
}

#[test]
fn killing_a_stopped_environment_fails() {
    if !environments() {
        return;
    }
    let user = User::new();
    let kill = user.command(&["kill", "work"]).output().unwrap();
    Outcome::of(kill).exited(1).says("is not running");
    user.env(&["stop", "work"])
        .succeeded()
        .says("is not running");
}

#[test]
fn a_program_installed_in_the_home_is_found() {
    if !environments() {
        return;
    }
    let user = User::new();
    user.enter(
        "mkdir -p ~/.local/bin; printf '#!/bin/sh\\necho found\\n' > ~/.local/bin/tool; \
         chmod +x ~/.local/bin/tool",
    )
    .succeeded();
    user.enter("tool").succeeded().prints("found\n");
    user.configure("[env.set]\nPATH = \"/usr/bin:/bin\"\n");
    user.enter("command -v tool || echo gone").prints("gone\n");
}

#[test]
fn a_program_can_open_a_terminal_of_its_own() {
    if !environments() {
        return;
    }
    let user = User::new();
    user.python("import os; print(os.ttyname(os.openpty()[1]))")
        .succeeded()
        .prints("/dev/pts/0\n");
}

#[test]
fn doctor_says_whether_environments_work() {
    let user = User::without_environment();
    let said = Outcome::of(user.command(&["doctor"]).output().unwrap()).stdout;
    if environments() {
        assert!(said.contains("environments: available, with up to 63 user namespaces inside"));
    } else {
        assert!(said.contains("environments: unavailable ("), "{said}");
    }
}

#[test]
fn a_protected_path_is_never_applied() {
    if !environments() {
        return;
    }
    let user = User::new();
    user.configure(&format!(
        "[filesystem]\nread_only = [\"{}\"]\ndeny = [\"{}\"]\n",
        user.project(".git").display(),
        user.project("secret").display()
    ));
    user.enter("mkdir -p .git/hooks; echo x > .git/hooks/pre-commit; echo x > secret; echo c > c")
        .succeeded();
    fs::create_dir(user.project(".git")).unwrap();
    user.env(&["apply", "work"])
        .succeeded()
        .says("the policy keeps it from being written");
    assert_eq!(user.read("c"), "c\n");
    assert!(!user.project(".git/hooks").exists());
    assert!(!user.project("secret").exists());
}

#[test]
fn an_entry_that_waits_for_a_start_says_so() {
    if !environments() {
        return;
    }
    let user = User::new();
    let start = fs::File::open(user.store("start")).unwrap();
    assert_eq!(unsafe { libc::flock(start.as_raw_fd(), libc::LOCK_EX) }, 0);
    let mut session = user
        .command(&["env", "enter", "work", "--", "true"])
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let expected = "bailey: the environment `work` is starting\n";
    let mut said = vec![0; expected.len()];
    let stderr = session.stderr.as_mut().unwrap();
    stderr.read_exact(&mut said).unwrap();
    assert_eq!(String::from_utf8_lossy(&said), expected);
    drop(start);
    Outcome::of(session.wait_with_output().unwrap()).succeeded();
}

#[test]
fn an_agent_cannot_lock_its_user_out() {
    if !environments() {
        return;
    }
    let user = User::new();
    let close = "echo c > c; chmod 000 . ~";
    user.enter(close).succeeded();
    user.enter("cat c").succeeded().prints("c\n");
    user.enter(close).succeeded();
    let differs = user.env(&["diff", "work"]).succeeded();
    assert!(differs.stdout.contains("+c"), "{differs:?}");
    user.enter("chmod 000 .").succeeded();
    user.env(&["reset", "work"]).succeeded();
    user.enter("test ! -e c").succeeded();
}

#[test]
fn a_reset_without_the_project_drops_nothing() {
    if !environments() {
        return;
    }
    let user = User::new();
    user.enter("echo c > c").succeeded();
    let (project, aside) = (user.path("work/proj"), user.path("work/aside"));
    fs::rename(&project, &aside).unwrap();
    let mut reset = user.command(&["env", "reset", "work"]);
    let output = reset.current_dir(user.path("home")).output().unwrap();
    Outcome::of(output).exited(1).says("work/proj");
    fs::write(&project, "").unwrap();
    let output = reset.output().unwrap();
    Outcome::of(output).exited(1).says("work/proj");
    fs::remove_file(&project).unwrap();
    fs::rename(&aside, &project).unwrap();
    user.enter("cat c").succeeded().prints("c\n");
    fs::remove_dir_all(user.store("upper")).unwrap();
    user.env(&["reset", "work"]).succeeded();
    user.enter("test ! -e c").succeeded();
}

#[test]
fn a_hook_may_stop_its_environment() {
    if !environments() {
        return;
    }
    let user = User::new();
    let program = env!("CARGO_BIN_EXE_bailey");
    user.configure(&format!(
        "[hooks]\npre_launch = [\"{program} env stop work\"]\n"
    ));
    let mut session = user.session("true").spawn().unwrap();
    wait_for("the refusal", || session.try_wait().unwrap().is_some());
    assert_eq!(session.wait().unwrap().code(), Some(125));
    assert_eq!(user.holder(), None);
}

#[test]
fn a_session_gets_no_descriptor_of_its_caller() {
    if !environments() {
        return;
    }
    let user = User::new();
    let host = user.path("host");
    fs::write(&host, "host\n").unwrap();
    let file = fs::File::open(&host).unwrap();
    let passed = file.as_raw_fd();
    let mut session = user.session("ls /proc/self/fd | wc -l; cat <&9");
    unsafe {
        session.pre_exec(move || match libc::dup2(passed, 9) {
            -1 => Err(std::io::Error::last_os_error()),
            _ => Ok(()),
        });
    }
    let outcome = Outcome::of(session.output().unwrap());
    assert_ne!(outcome.code, Some(0));
    assert_eq!(outcome.stdout, "4\n");
}

#[test]
fn what_an_unfinished_removal_left_goes_with_the_next() {
    if !environments() {
        return;
    }
    let user = User::new();
    let left = user.path("state/bailey/envs/.removed-0123456789abcdef");
    fs::create_dir_all(left.join("home")).unwrap();
    user.env(&["remove", "work"]).succeeded();
    assert!(!left.exists());
}

#[test]
fn a_removal_cleans_up_after_a_killed_apply() {
    if !environments() {
        return;
    }
    let user = User::new();
    user.enter("echo c > c").succeeded();
    user.set_record(|record| {
        record["apply"] = serde_json::json!({"partial": {"applied": [], "failure": null}});
    });
    let left = user.project(".bailey-commit-work-0123456789abcdef");
    fs::write(&left, "").unwrap();
    user.env(&["remove", "--force", "work"]).succeeded();
    assert!(!left.exists());
}

#[test]
fn the_mode_of_the_project_is_no_change() {
    if !environments() {
        return;
    }
    let user = User::without_environment();
    let sticky = fs::Permissions::from_mode(0o1777);
    fs::set_permissions(user.project(""), sticky).unwrap();
    user.env(&["create", "work"]).succeeded();
    let unchanged = || {
        let differs = user.env(&["diff", "work"]).succeeded();
        assert!(differs.stdout.contains("0 modified"), "{differs:?}");
    };
    unchanged();
    for mode in [0o555, 0o755, 0o775] {
        user.env(&["apply", "work"]).succeeded();
        fs::set_permissions(user.project(""), fs::Permissions::from_mode(mode)).unwrap();
        unchanged();
    }
}
