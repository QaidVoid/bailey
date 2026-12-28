//! Tests for the registry of runs, `bailey ps` and `bailey kill`.
//!
//! Each test gives its runs a runtime directory of their own, so it sees no
//! other run. Cases that need user namespaces, a delegated cgroup or the
//! built-in broker self-skip where the host has none.
mod common;

use std::fs;
use std::io::{BufRead, BufReader};
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Output, Stdio};
use std::time::{Duration, Instant};

use serde_json::Value;

const BROKERED: &str =
    "[network]\negress_allow = [{ host = \"*\", port = 443 }]\nbroker = \"builtin\"\n";

/// A user with a home and a runtime directory of their own.
struct User {
    dir: tempfile::TempDir,
}

impl User {
    fn new() -> Self {
        let dir = tempfile::tempdir().unwrap();
        for private in ["runtime", "home"] {
            let path = dir.path().join(private);
            fs::create_dir(&path).unwrap();
            fs::set_permissions(&path, fs::Permissions::from_mode(0o700)).unwrap();
        }
        fs::write(dir.path().join("bailey.toml"), "").unwrap();
        Self { dir }
    }

    fn path(&self, name: &str) -> PathBuf {
        self.dir.path().join(name)
    }

    fn configure(&self, config: &str) -> &Self {
        fs::write(self.path("bailey.toml"), config).unwrap();
        self
    }

    /// `bailey SUBCOMMAND`, reading this user's config where it takes one.
    fn bailey(&self, subcommand: &str) -> Command {
        let mut command = Command::new(env!("CARGO_BIN_EXE_bailey"));
        command
            .current_dir(self.dir.path())
            .env("HOME", self.path("home"))
            .env("XDG_CONFIG_HOME", self.path("config"))
            .env("XDG_DATA_HOME", self.path("data"))
            .env("XDG_STATE_HOME", self.path("state"))
            .env("XDG_RUNTIME_DIR", self.path("runtime"))
            .env_remove("BAILEY_SANDBOX")
            .arg(subcommand);
        if ["run", "audit", "shell"].contains(&subcommand) {
            command.arg("-c").arg(self.path("bailey.toml"));
        }
        command
    }

    /// Start a run in the background, with its output piped.
    fn start(&self, args: &[&str]) -> Child {
        self.bailey("run")
            .args(args)
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap()
    }

    fn list(&self) -> Vec<Value> {
        let output = self.bailey("ps").arg("--json").output().unwrap();
        assert!(output.status.success(), "{}", stderr(&output));
        serde_json::from_slice(&output.stdout).unwrap()
    }

    fn names(&self) -> Vec<String> {
        let name = |run: &Value| run["name"].as_str().unwrap().to_owned();
        self.list().iter().map(name).collect()
    }

    /// Wait until the run called `name` has executed its target.
    fn wait_running(&self, name: &str) -> Value {
        let found = || {
            self.list()
                .into_iter()
                .find(|run| run["name"] == name && !run["target_pid"].is_null())
        };
        wait_until(&format!("`{name}` runs"), || found().is_some());
        found().unwrap()
    }

    fn kill(&self, args: &[&str]) -> Output {
        self.bailey("kill").args(args).output().unwrap()
    }

    fn registry(&self) -> PathBuf {
        self.path("runtime/bailey/runs")
    }

    fn record(&self, name: &str) -> Value {
        let path = self.registry().join(format!("{name}.json"));
        serde_json::from_slice(&fs::read(path).unwrap()).unwrap()
    }

    fn assert_registry_empty(&self) {
        let left: Vec<_> = fs::read_dir(self.registry())
            .unwrap()
            .map(|entry| entry.unwrap().file_name())
            .collect();
        assert!(left.is_empty(), "{left:?}");
    }
}

fn stderr(output: &Output) -> String {
    String::from_utf8_lossy(&output.stderr).into_owned()
}

fn wait_until(what: &str, check: impl Fn() -> bool) {
    let deadline = Instant::now() + Duration::from_secs(10);
    while !check() {
        assert!(Instant::now() < deadline, "timed out waiting until {what}");
        std::thread::sleep(Duration::from_millis(20));
    }
}

fn isolated() -> bool {
    let available = bailey::backend::isolation::available();
    if !available {
        common::skip("needs user namespaces");
    }
    available
}

/// A sleep no other test starts, so its processes can be told apart.
fn marked_sleep(mark: u32) -> String {
    format!("sleep 60.{}{mark:02}", std::process::id())
}

fn processes_running(command: &str) -> Vec<u32> {
    let wanted: Vec<&str> = command.split(' ').collect();
    fs::read_dir("/proc")
        .unwrap()
        .filter_map(|entry| entry.ok()?.file_name().to_str()?.parse::<u32>().ok())
        .filter(|pid| {
            fs::read_to_string(format!("/proc/{pid}/cmdline")).is_ok_and(|line| {
                line.split('\0')
                    .take(wanted.len())
                    .eq(wanted.iter().copied())
            })
        })
        .collect()
}

fn kill_all(command: &str) {
    for pid in processes_running(command) {
        unsafe { libc::kill(pid as libc::pid_t, libc::SIGKILL) };
    }
}

/// Fields of `/proc/<pid>/stat` after the command name, the state first.
fn stat(pid: u64) -> Vec<String> {
    let text = fs::read_to_string(format!("/proc/{pid}/stat")).unwrap();
    let (_, fields) = text.rsplit_once(')').unwrap();
    fields.split_whitespace().map(str::to_owned).collect()
}

/// The process called `name` whose parent is `parent`.
fn child_called(name: &str, parent: u32) -> Option<u32> {
    fs::read_dir("/proc").unwrap().find_map(|entry| {
        let pid: u32 = entry.ok()?.file_name().to_str()?.parse().ok()?;
        let text = fs::read_to_string(format!("/proc/{pid}/stat")).ok()?;
        let (comm, fields) = text.rsplit_once(')')?;
        let theirs: u32 = fields.split_whitespace().nth(1)?.parse().ok()?;
        (theirs == parent && comm.ends_with(&format!("({name}"))).then_some(pid)
    })
}

#[test]
fn live_runs_are_listed_and_gone_once_they_end() {
    let user = User::new();
    assert_eq!(user.list(), Vec::<Value>::new());
    let one = user.start(&["--no-isolate", "--name", "one", "sleep", "60"]);
    let two = user.start(&["--no-isolate", "--timeout", "1h", "sleep", "61"]);
    let first = user.wait_running("one");
    let second = user.wait_running("sleep");

    assert_eq!(first["pid"], one.id());
    assert_eq!(first["command"], serde_json::json!(["sleep", "60"]));
    assert_eq!(first["isolated"], false);
    assert_eq!(first["deadline"], Value::Null);
    let started = first["started"].as_u64().unwrap();
    let deadline = second["deadline"].as_u64().unwrap();
    assert!((3600..3610).contains(&(deadline - started)), "{second}");

    let table = user.bailey("ps").output().unwrap();
    let table = String::from_utf8(table.stdout).unwrap();
    let lines: Vec<&str> = table.lines().collect();
    assert_eq!(lines.len(), 3, "{table}");
    assert!(lines[0].starts_with("NAME"), "{table}");
    assert!(
        lines[1].starts_with("one ") && lines[1].ends_with(" sleep 60"),
        "{table}"
    );
    assert!(
        lines[2].contains(" 59m") || lines[2].contains(" 1h00m"),
        "{table}"
    );

    for (name, run) in [("one", one), ("sleep", two)] {
        assert!(user.kill(&[name]).status.success());
        assert_eq!(run.wait_with_output().unwrap().status.code(), Some(137));
    }
    assert_eq!(user.list(), Vec::<Value>::new());
    user.assert_registry_empty();
}

#[test]
fn a_record_names_the_runs_processes() {
    if !isolated() {
        return;
    }
    let user = User::new();
    let run = user.start(&["--name", "one", "sleep", "60"]);
    user.wait_running("one");
    let record = user.record("one");
    let running = &record["running"];
    for process in [&record["owner"], &running["target"], &running["init"]] {
        let stat = stat(process["pid"].as_u64().unwrap());
        assert_eq!(stat[19], process["start"].to_string(), "{record}");
    }
    let target = running["target"]["pid"].as_u64().unwrap();
    assert_eq!(stat(target)[1], running["init"]["pid"].to_string());
    let command = fs::read_to_string(format!("/proc/{target}/cmdline")).unwrap();
    assert!(command.ends_with("sleep\x0060\0"), "{command:?}");
    user.kill(&["one"]);
    run.wait_with_output().unwrap();
}

#[test]
fn the_target_reaches_no_descriptor_of_the_registry() {
    if !isolated() {
        return;
    }
    let user = User::new();
    let output = user
        .bailey("run")
        .args(["sh", "-c", "ls -l /proc/[0-9]*/fd"])
        .output()
        .unwrap();
    let listing = String::from_utf8_lossy(&output.stdout);
    assert!(listing.contains(" -> "), "{listing}{}", stderr(&output));
    assert!(!listing.contains(".lock"), "{listing}");
}

#[test]
fn a_taken_name_refuses_the_run_before_anything_of_it_starts() {
    let user = User::new();
    let first = user.start(&["--no-isolate", "--name", "agent", "sleep", "60"]);
    user.wait_running("agent");
    let hooked = user.path("hooked");
    user.configure(&format!(
        "{BROKERED}[hooks]\npre_launch = [\"touch {}\"]\n",
        hooked.display()
    ));
    for subcommand in ["run", "audit"] {
        let second = user
            .bailey(subcommand)
            .args(["--name", "agent", "/bin/true"])
            .output()
            .unwrap();
        assert!(!second.status.success());
        let message = stderr(&second);
        assert!(message.contains("already named `agent`"), "{message}");
        assert!(!message.contains("broker"), "{message}");
        assert!(!hooked.exists());
    }
    user.kill(&["agent"]);
    first.wait_with_output().unwrap();
}

#[test]
fn of_two_runs_started_together_one_gets_the_name() {
    let user = User::new();
    let runs = [(); 2].map(|()| user.start(&["--no-isolate", "--name", "one", "sleep", "3"]));
    let codes = runs.map(|run| run.wait_with_output().unwrap().status.code());
    assert!(codes.contains(&Some(0)), "{codes:?}");
    assert!(codes.contains(&Some(125)), "{codes:?}");
    user.assert_registry_empty();
}

#[test]
fn an_unusable_name_is_refused() {
    let user = User::new();
    for name in ["", "../up", ".hidden", "a b"] {
        let output = user
            .bailey("run")
            .args(["--name", name, "/bin/true"])
            .output()
            .unwrap();
        assert!(!output.status.success(), "{name:?} was accepted");
    }
}

#[test]
fn a_run_is_listed_as_starting_and_not_killed_until_it_runs() {
    let user = User::new();
    user.configure("[hooks]\npre_launch = [\"sleep 2\"]\n");
    let run = user.start(&["--no-isolate", "--name", "slow", "sh", "-c", "exit 4"]);
    wait_until("the run is listed", || user.names() == ["slow"]);
    assert_eq!(user.list()[0]["target_pid"], Value::Null);
    let table = user.bailey("ps").output().unwrap();
    assert!(String::from_utf8_lossy(&table.stdout).contains(" starting "));
    for args in [&["slow"][..], &["--signal", "TERM", "slow"]] {
        let refused = user.kill(args);
        assert!(!refused.status.success());
        assert!(stderr(&refused).contains("still starting"));
    }
    assert_eq!(run.wait_with_output().unwrap().status.code(), Some(4));
}

#[test]
fn killing_an_isolated_run_ends_its_background_processes() {
    if !isolated() {
        return;
    }
    let user = User::new();
    let sleep = marked_sleep(1);
    let script = format!("setsid {sleep} & exec {sleep}");
    let run = user.start(&["--name", "one", "sh", "-c", &script]);
    wait_until("both run", || processes_running(&sleep).len() == 2);
    user.wait_running("one");
    let killed = user.kill(&["one"]);
    assert!(killed.status.success(), "{}", stderr(&killed));
    assert_eq!(stderr(&killed), "");
    let output = run.wait_with_output().unwrap();
    assert_eq!(output.status.code(), Some(137));
    assert!(stderr(&output).contains("enforced:"));
    assert_eq!(processes_running(&sleep), Vec::<u32>::new());
    user.assert_registry_empty();
}

#[test]
fn killing_an_unisolated_run_ends_what_its_cgroup_holds() {
    let user = User::new();
    let sleep = marked_sleep(2);
    let script = format!("setsid {sleep} & exec {sleep}");
    let mut run = user.start(&[
        "--no-isolate",
        "--timeout",
        "1h",
        "--name",
        "one",
        "sh",
        "-c",
        &script,
    ]);
    wait_until("both run", || processes_running(&sleep).len() == 2);
    user.wait_running("one");
    let bounded = !user.record("one")["running"]["cgroup"].is_null();

    if bounded {
        let path = user.registry().join("one.json");
        let mut record = user.record("one");
        let id = record["running"]["cgroup"].as_u64().unwrap();
        record["running"]["cgroup"] = (id + 1).into();
        fs::write(&path, record.to_string()).unwrap();
        let refused = user.kill(&["one"]);
        assert!(!refused.status.success());
        assert_eq!(processes_running(&sleep).len(), 2);
        record["running"]["cgroup"] = id.into();
        fs::write(&path, record.to_string()).unwrap();
    }

    let killed = user.kill(&["one"]);
    assert!(killed.status.success(), "{}", stderr(&killed));
    assert_eq!(run.wait().unwrap().code(), Some(137));
    if bounded {
        assert_eq!(stderr(&killed), "");
        wait_until("both are gone", || processes_running(&sleep).is_empty());
        return;
    }
    assert!(stderr(&killed).contains("only the target process"));
    assert_eq!(processes_running(&sleep).len(), 1);
    kill_all(&sleep);
    common::skip_variant("cgroup", "no delegated cgroup to end a run through");
}

#[test]
fn a_forged_cgroup_does_not_reach_baileys_own() {
    let user = User::new();
    let run = user.start(&["--no-isolate", "--name", "one", "sleep", "60"]);
    let target = user.wait_running("one")["target_pid"].as_u64().unwrap();
    let mut record = user.record("one");
    assert_eq!(record["running"]["cgroup"], Value::Null);
    let own = bailey::backend::cgroup::own().and_then(|own| fs::metadata(own).ok());
    record["running"]["cgroup"] = own.map_or(1, |own| own.ino()).into();
    fs::write(user.registry().join("one.json"), record.to_string()).unwrap();
    let refused = user.kill(&["one"]);
    assert!(!refused.status.success());
    assert_ne!(stat(target)[0], "Z");
    assert!(user.kill(&["--signal", "KILL", "one"]).status.success());
    run.wait_with_output().unwrap();
}

#[test]
fn a_name_no_live_run_holds_is_refused() {
    let user = User::new();
    for name in ["nosuchrun", "../one"] {
        let output = user.kill(&[name]);
        assert!(!output.status.success());
        assert!(stderr(&output).contains("no live run or environment is named"));
    }
}

#[test]
fn a_signal_reaches_the_target_alone_and_once() {
    let user = User::new();
    let saved = user.path("saved");
    let ready = user.path("ready");
    user.configure(&format!(
        "[filesystem]\nwrite = [\"{}\"]\n",
        user.dir.path().display()
    ));
    let script = format!(
        "sleep 60 & trap 'echo saved >> {}; kill $!; exit 0' TERM; echo > {}; wait",
        saved.display(),
        ready.display()
    );
    let modes: &[&[&str]] = if bailey::backend::isolation::available() {
        &[&["--no-isolate"], &[]]
    } else {
        &[&["--no-isolate"]]
    };
    for (mode, signal) in modes.iter().zip(["TERM", "15"]) {
        let _ = fs::remove_file(&saved);
        let _ = fs::remove_file(&ready);
        let args = [mode, &["--name", "one", "sh", "-c", script.as_str()][..]].concat();
        let run = user.start(&args);
        wait_until("the target is ready", || ready.exists());
        user.wait_running("one");
        let output = user.kill(&["--signal", signal, "one"]);
        assert!(output.status.success(), "{}", stderr(&output));
        let output = run.wait_with_output().unwrap();
        assert_eq!(output.status.code(), Some(0), "{}", stderr(&output));
        assert_eq!(fs::read_to_string(&saved).unwrap(), "saved\n");
    }
    assert!(!user.kill(&["--signal", "NOPE", "one"]).status.success());
}

#[test]
fn a_renamed_record_is_found_under_its_new_name_only() {
    let user = User::new();
    let run = user.start(&["--no-isolate", "--name", "old", "sleep", "60"]);
    user.wait_running("old");
    for file in ["lock", "json"] {
        fs::rename(
            user.registry().join(format!("old.{file}")),
            user.registry().join(format!("new.{file}")),
        )
        .unwrap();
    }
    assert_eq!(user.names(), ["new"]);
    assert!(!user.kill(&["old"]).status.success());
    assert!(user.kill(&["new"]).status.success());
    assert_eq!(run.wait_with_output().unwrap().status.code(), Some(137));
}

#[test]
fn a_run_ended_by_its_timeout_leaves_no_record() {
    let user = User::new();
    let output = user
        .bailey("run")
        .args(["--no-isolate", "--timeout", "1s", "sleep", "60"])
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(124));
    user.assert_registry_empty();
}

#[test]
fn a_run_killed_without_cleanup_is_stale() {
    let user = User::new();
    let sleep = marked_sleep(3);
    let args: Vec<&str> = ["--no-isolate", "--name", "one"]
        .into_iter()
        .chain(sleep.split(' '))
        .collect();
    let mut run = user.start(&args);
    user.wait_running("one");
    run.kill().unwrap();
    wait_until("the owner is a zombie", || stat(run.id().into())[0] == "Z");
    assert_eq!(user.list(), Vec::<Value>::new());
    assert!(!user.kill(&["one"]).status.success());
    assert!(user.registry().join("one.lock").exists());
    let again = user
        .bailey("run")
        .args(["--no-isolate", "--name", "one", "/bin/true"])
        .output()
        .unwrap();
    assert!(again.status.success(), "{}", stderr(&again));
    run.wait().unwrap();
    kill_all(&sleep);
}

fn brokered(user: &User) -> bool {
    if !isolated() {
        return false;
    }
    user.configure(BROKERED);
    let probe = user.bailey("run").arg("/bin/true").output().unwrap();
    if !probe.status.success() {
        common::skip(&format!(
            "the built-in broker does not run here: {}",
            stderr(&probe)
        ));
    }
    probe.status.success()
}

#[test]
fn a_name_stays_taken_while_a_killed_owner_leaves_bailey_behind() {
    let user = User::new();
    if !brokered(&user) {
        return;
    }
    let mut run = user
        .bailey("run")
        .args(["--name", "one", "sh", "-c", "echo started; read line"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    let mut line = String::new();
    BufReader::new(run.stdout.take().unwrap())
        .read_line(&mut line)
        .unwrap();
    assert_eq!(line, "started\n");
    user.wait_running("one");
    let creator = child_called("bailey", run.id()).expect("the namespace's creator");
    let stdin = run.stdin.take();
    run.kill().unwrap();
    wait_until("the owner is a zombie", || stat(run.id().into())[0] == "Z");

    if Path::new(&format!("/proc/{creator}")).exists() {
        assert_eq!(user.list(), Vec::<Value>::new());
        let refused = user
            .bailey("run")
            .args(["--name", "one", "/bin/true"])
            .output()
            .unwrap();
        assert!(stderr(&refused).contains("still held by a run"));
    }
    run.wait().unwrap();
    assert_eq!(user.list(), Vec::<Value>::new());
    drop(stdin);
    wait_until("the creator is gone", || {
        !Path::new(&format!("/proc/{creator}")).exists()
    });
    let again = user
        .bailey("run")
        .args(["--name", "one", "/bin/true"])
        .output()
        .unwrap();
    assert!(again.status.success(), "{}", stderr(&again));
}

#[test]
fn killing_a_brokered_run_takes_its_broker_and_relay_with_it() {
    let user = User::new();
    if !brokered(&user) {
        return;
    }
    let _bus = std::os::unix::net::UnixListener::bind(user.path("bus")).unwrap();
    user.configure(&format!(
        "{BROKERED}[[socket]]\nhost = \"{}\"\nat = \"/run/bus\"\n",
        user.path("bus").display()
    ));
    let sleep = marked_sleep(4);
    let args: Vec<&str> = ["--name", "one"]
        .into_iter()
        .chain(sleep.split(' '))
        .collect();
    let run = user.start(&args);
    user.wait_running("one");
    let broker = child_called("bailey-broker", run.id()).expect("the broker runs");
    assert!(user.kill(&["one"]).status.success());
    wait_until("the run is not listed", || user.names().is_empty());
    assert!(!Path::new(&format!("/proc/{broker}")).exists());
    assert_eq!(processes_running(&sleep), Vec::<u32>::new());
    assert_eq!(run.wait_with_output().unwrap().status.code(), Some(137));
    user.assert_registry_empty();
    let left: Vec<_> = fs::read_dir(user.path("runtime"))
        .unwrap()
        .map(|entry| entry.unwrap().file_name())
        .collect();
    assert_eq!(left, ["bailey"]);
}

#[test]
fn a_run_inside_a_sandbox_is_not_registered() {
    let user = User::new();
    let inner = |args: &[&str]| {
        user.bailey("run")
            .env("BAILEY_SANDBOX", "/bin/sh")
            .args(["--no-isolate"])
            .args(args)
            .output()
            .unwrap()
    };
    let output = inner(&["sh", "-c", "exit 5"]);
    assert_eq!(output.status.code(), Some(5));
    let message = stderr(&output);
    assert!(message.contains("not registered"), "{message}");
    assert!(message.contains("runs inside a sandbox"), "{message}");
    let refused = inner(&["--name", "one", "sh", "-c", "exit 5"]);
    assert_eq!(refused.status.code(), Some(125));
    assert!(stderr(&refused).contains("runs inside a sandbox"));
    assert!(!user.registry().exists());
}

#[test]
fn a_run_goes_on_where_no_registry_directory_is_private() {
    if !isolated() {
        return;
    }
    let user = User::new();
    let uid = 54321;
    let shared = PathBuf::from(format!("/tmp/bailey-{uid}"));
    fs::create_dir(&shared).unwrap();
    fs::set_permissions(&shared, fs::Permissions::from_mode(0o755)).unwrap();
    let run = |args: &[&str]| {
        Command::new("unshare")
            .args([
                "--user",
                &format!("--map-user={uid}"),
                env!("CARGO_BIN_EXE_bailey"),
            ])
            .current_dir(user.dir.path())
            .env("HOME", user.path("home"))
            .env_remove("XDG_RUNTIME_DIR")
            .env_remove("BAILEY_SANDBOX")
            .args(["run", "--no-isolate", "-c"])
            .arg(user.path("bailey.toml"))
            .args(args)
            .output()
            .unwrap()
    };
    let output = run(&["/bin/true"]);
    let refused = run(&["--name", "one", "/bin/true"]);
    fs::remove_dir(&shared).unwrap();
    let message = stderr(&output);
    assert!(output.status.success(), "{message}");
    assert!(
        message.contains("no private registry directory could be used"),
        "{message}"
    );
    assert_eq!(refused.status.code(), Some(125), "{}", stderr(&refused));
    assert!(stderr(&refused).contains("cannot be named `one`"));
}

#[test]
fn runs_are_found_in_every_registry_of_the_user() {
    if !isolated() {
        return;
    }
    let user = User::new();
    let uid = 54322;
    let shared = PathBuf::from(format!("/tmp/bailey-{uid}"));
    let script = r#"
        "$1" run --no-isolate -c bailey.toml --name one sleep 60 &
        export XDG_RUNTIME_DIR="$PWD/runtime"
        tries=0
        until "$1" kill --signal 0 one 2>/dev/null; do
            tries=$((tries + 1))
            [ $tries -lt 100 ] || break
            sleep 0.05
        done
        "$1" ps
        "$1" run --no-isolate -c bailey.toml --name one true
        echo "second: $?"
        "$1" kill one
        wait $!
        echo "first: $?"
    "#;
    let output = Command::new("unshare")
        .args(["--user", &format!("--map-user={uid}"), "sh", "-c", script])
        .args(["sh", env!("CARGO_BIN_EXE_bailey")])
        .current_dir(user.dir.path())
        .env("HOME", user.path("home"))
        .env_remove("XDG_RUNTIME_DIR")
        .env_remove("BAILEY_SANDBOX")
        .output()
        .unwrap();
    let _ = fs::remove_dir_all(&shared);
    let said = String::from_utf8_lossy(&output.stdout);
    assert!(said.contains("sleep 60"), "{said}{}", stderr(&output));
    assert!(stderr(&output).contains("already named `one`"), "{said}");
    assert!(said.contains("second: 1"), "{said}");
    assert!(said.contains("first: 137"), "{said}{}", stderr(&output));
}

#[test]
fn the_registry_is_hidden_from_an_isolated_target() {
    if !isolated() {
        return;
    }
    let user = User::new();
    user.configure(&format!(
        "[filesystem]\nwrite = [\"{}\"]\n",
        user.path("runtime").display()
    ));
    let registry = user.registry();
    let script = format!(
        "ls -a {0}; touch {0}/planted && echo planted; \
         mv {1} {1}.old && echo moved; echo done",
        registry.display(),
        registry.parent().unwrap().display()
    );
    let output = user
        .bailey("run")
        .args(["--name", "one", "sh", "-c", &script])
        .output()
        .unwrap();
    let listing = String::from_utf8_lossy(&output.stdout);
    assert!(listing.contains("done"), "{listing}{}", stderr(&output));
    assert!(!listing.contains("one."), "{listing}");
    assert!(!listing.contains("planted"), "{listing}");
    assert!(!listing.contains("moved"), "{listing}");
    user.assert_registry_empty();
}

#[test]
fn the_registry_is_hidden_beneath_a_temporary_directory_on_disk() {
    if !isolated() {
        return;
    }
    let user = User::new();
    user.configure(&format!(
        "[resources]\ntmp_dir = \"{}\"\n",
        user.path("runtime").display()
    ));
    let output = user
        .bailey("run")
        .args(["--name", "one", "sh", "-c", "ls -aR /tmp; echo done"])
        .output()
        .unwrap();
    let listing = String::from_utf8_lossy(&output.stdout);
    assert!(listing.contains("done"), "{listing}{}", stderr(&output));
    assert!(listing.contains("bailey"), "{listing}");
    assert!(!listing.contains("one."), "{listing}");
}

#[test]
fn an_unconfined_audit_takes_no_name() {
    let user = User::new();
    let output = user
        .bailey("audit")
        .args(["--unconfined", "--name", "one", "/bin/true"])
        .output()
        .unwrap();
    assert!(!output.status.success());
    let output = user
        .bailey("audit")
        .args(["--unconfined", "/bin/true"])
        .output()
        .unwrap();
    assert!(stderr(&output).contains("this run is not registered"));
}

#[test]
fn an_audit_is_listed_and_killed_by_name() {
    let user = User::new();
    let audit = |target: &[&str]| {
        let mut command = user.bailey("audit");
        command
            .args(["--observer", "seccomp", "--name", "one"])
            .args(target)
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        command
    };
    let probe = audit(&["/bin/true"]).output().unwrap();
    if !probe.status.success() {
        common::skip("the seccomp observer cannot record here");
        return;
    }
    let run = audit(&["sleep", "60"]).spawn().unwrap();
    assert_eq!(user.wait_running("one")["pid"], run.id());
    assert!(user.kill(&["one"]).status.success());
    assert_eq!(run.wait_with_output().unwrap().status.code(), Some(137));
    user.assert_registry_empty();
}
