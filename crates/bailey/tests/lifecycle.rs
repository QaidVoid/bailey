//! What a run was set up with is undone, however the run ends.
mod common;

use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::os::unix::process::{CommandExt, ExitStatusExt};
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::time::{Duration, Instant};

/// A policy with a mount and hooks, all of which write what they do to a log.
struct Fixture {
    dir: tempfile::TempDir,
}

impl Fixture {
    /// Stands in for a FUSE filesystem: the mount command notes where it ran,
    /// and the program that would undo the mount notes that it was asked to.
    fn new(network: &str, second: &str) -> Self {
        let dir = tempfile::tempdir().unwrap();
        let made = Self { dir };
        let unmount = made.path("bin/fusermount3");
        fs::create_dir(made.path("bin")).unwrap();
        fs::write(
            &unmount,
            format!(
                "#!/bin/sh\necho unmounted >> {}\n",
                made.path("log").display()
            ),
        )
        .unwrap();
        fs::set_permissions(&unmount, fs::Permissions::from_mode(0o755)).unwrap();
        let log = made.path("log").display().to_string();
        let config = format!(
            "[hooks]\n\
             pre_launch = [\"echo before >> {log}\"]\n\
             post_exit = [\"echo after $BAILEY_EXIT_CODE >> {log}\"]\n\
             {network}\n\
             [[fuse]]\n\
             mount = 'echo mounted >> {log}; readlink /proc/self/ns/net > {ns}; echo \"$BAILEY_MOUNTPOINT\" > {at}'\n\
             at = \"/mnt/first\"\n\
             {second}",
            ns = made.path("ns").display(),
            at = made.path("at").display(),
        );
        fs::write(made.path("bailey.toml"), config).unwrap();
        made
    }

    fn path(&self, name: &str) -> PathBuf {
        self.dir.path().join(name)
    }

    fn command(&self, args: &[&str]) -> Command {
        let path = std::env::var("PATH").unwrap();
        let mut command = Command::new(env!("CARGO_BIN_EXE_bailey"));
        command
            .current_dir(self.dir.path())
            .env("HOME", self.dir.path())
            .env("XDG_CONFIG_HOME", self.path("config"))
            .env("XDG_DATA_HOME", self.path("data"))
            .env("XDG_STATE_HOME", self.path("state"))
            .env("PATH", format!("{}:{path}", self.path("bin").display()))
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .args(["run", "-c", "bailey.toml"])
            .args(args);
        command
    }

    fn run(&self, args: &[&str]) -> Output {
        self.command(args).output().unwrap()
    }

    /// Start a run in a process group of its own, send it `signal` once its
    /// target is up, and return how it ended.
    fn interrupted(&self, signal: i32, whole_group: bool, args: &[&str]) -> Output {
        let mut command = self.command(args);
        command.process_group(0);
        // A shell that starts the tests in the background has it ignored, which
        // the target would inherit.
        unsafe {
            command.pre_exec(move || {
                libc::signal(signal, libc::SIG_DFL);
                Ok(())
            });
        }
        let child = command.spawn().unwrap();
        let pid = child.id() as i32;
        let up = Instant::now() + Duration::from_secs(20);
        let ready = self.path("data/ready");
        while !ready.exists() {
            assert!(Instant::now() < up, "the target did not start");
            std::thread::sleep(Duration::from_millis(10));
        }
        unsafe { libc::kill(if whole_group { -pid } else { pid }, signal) };
        child.wait_with_output().unwrap()
    }

    /// The mount was made and undone between the hooks, which were told `code`.
    #[track_caller]
    fn undone(&self, code: i32, output: &Output) {
        let said = String::from_utf8_lossy(&output.stderr);
        let log = fs::read_to_string(self.path("log")).unwrap();
        assert_eq!(
            log,
            format!("before\nmounted\nunmounted\nafter {code}\n"),
            "{said}"
        );
        let at = fs::read_to_string(self.path("at")).unwrap();
        let run_dir = Path::new(at.trim()).parent().unwrap();
        assert!(!run_dir.exists(), "{} was left: {said}", run_dir.display());
    }
}

fn isolation() -> bool {
    if bailey::backend::isolation::available() {
        return true;
    }
    common::skip("namespace isolation unavailable on this host");
    false
}

/// The networks a run can have, by whether one is made for it outside of the
/// process that starts the target.
fn networks() -> Vec<&'static str> {
    let mut networks = vec!["", "[network]\nbroker = \"builtin\"\negress = \"allow\""];
    if ["pasta", "nft"]
        .iter()
        .all(|helper| bailey::cli::resolve_helper(helper).is_ok())
    {
        networks.push("[network]\nmode = \"private\"\negress = \"allow\"");
    }
    networks
}

/// Traps the signals that end a run, and takes a moment to act on them.
const GRACEFUL: &str = "trap 'sleep 0.3; echo finished; exit 7' INT TERM; \
                        touch data/ready; while :; do sleep 0.05; done";

#[test]
fn a_mount_command_runs_on_the_host() {
    if !isolation() {
        return;
    }
    let host = fs::read_link("/proc/self/ns/net").unwrap();
    for network in networks() {
        let fixture = Fixture::new(network, "");
        let output = fixture.run(&["/bin/sh", "-c", "test -d /mnt/first"]);
        let said = String::from_utf8_lossy(&output.stderr);
        assert!(output.status.success(), "{network}: {said}");
        let ns = fs::read_to_string(fixture.path("ns")).unwrap();
        assert_eq!(ns.trim(), host.to_str().unwrap(), "{network}");
        fixture.undone(0, &output);
    }
}

#[test]
fn a_mount_is_undone_however_the_target_ends() {
    if !isolation() {
        return;
    }
    for network in networks() {
        for (args, code) in [
            (&["/bin/sh", "-c", "exit 3"][..], 3),
            (&["/bin/sh", "-c", "kill -KILL $$"], 137),
            (&["--timeout", "1", "/bin/sleep", "60"], 124),
        ] {
            let fixture = Fixture::new(network, "");
            let output = fixture.run(args);
            assert_eq!(output.status.code(), Some(code), "{network} {args:?}");
            fixture.undone(code, &output);
        }
    }
}

/// A signal that would end bailey is the target's to act on. bailey waits for
/// it, undoes what it did, and exits as the target did.
#[test]
fn a_signal_is_left_to_the_target() {
    if !isolation() {
        return;
    }
    for network in networks() {
        for (signal, whole_group) in [
            (libc::SIGTERM, false),
            (libc::SIGINT, false),
            (libc::SIGINT, true),
        ] {
            let fixture = Fixture::new(network, "");
            fs::create_dir(fixture.path("data")).unwrap();
            let args = ["--allow-write", "data", "--allow-read", "."];
            let args = [&args[..], &["/bin/sh", "-c", GRACEFUL]].concat();
            let output = fixture.interrupted(signal, whole_group, &args);
            let said = String::from_utf8_lossy(&output.stderr);
            assert_eq!(output.status.signal(), None, "{network} {signal}: {said}");
            assert_eq!(output.status.code(), Some(7), "{network} {signal}: {said}");
            assert_eq!(output.stdout, b"finished\n", "{network} {signal}: {said}");
            assert!(!said.contains("exited early"), "{network} {signal}: {said}");
            fixture.undone(7, &output);
        }
    }
}

#[test]
fn a_signal_around_the_start_is_always_reported() {
    if !isolation() {
        return;
    }
    for network in networks() {
        for delay in ["0", "0.01", "0.03", "0.1"] {
            let run = Fixture::new(network, "");
            let config = fs::read_to_string(run.path("bailey.toml")).unwrap();
            let late = format!("mount = '(sleep {delay}; kill -TERM $PPID) & ");
            fs::write(run.path("bailey.toml"), config.replace("mount = '", &late)).unwrap();
            let output = run.run(&["--report", "report.json", "/bin/sleep", "20"]);
            let said = String::from_utf8_lossy(&output.stderr);
            let code = output.status.code().unwrap_or(-1);
            assert!(
                [125, 143].contains(&code),
                "{network} {delay}: {code} {said}"
            );
            let log = fs::read_to_string(run.path("log")).unwrap();
            assert!(
                log.ends_with(&format!("after {code}\n")),
                "{network} {delay}: {log} {said}"
            );
            let report = fs::read_to_string(run.path("report.json")).unwrap();
            let status = format!("\"status\":{code}");
            assert!(
                report.contains(&status),
                "{network} {delay}: {report} {said}"
            );
        }
    }
}

#[test]
fn a_mount_is_undone_when_the_target_cannot_be_executed() {
    if !isolation() {
        return;
    }
    for network in networks() {
        let fixture = Fixture::new(network, "");
        let broken = fixture.path("broken");
        fs::write(&broken, "\x7fELF, but not really").unwrap();
        fs::set_permissions(&broken, fs::Permissions::from_mode(0o755)).unwrap();
        let output = fixture.run(&["--allow-read", ".", "./broken"]);
        assert_eq!(output.status.code(), Some(126));
        fixture.undone(126, &output);
    }
}

#[test]
fn a_mount_is_undone_when_a_later_one_fails() {
    if !isolation() {
        return;
    }
    for network in networks() {
        let fixture = Fixture::new(
            network,
            "[[fuse]]\nmount = \"exit 9\"\nat = \"/mnt/second\"\n",
        );
        let output = fixture.run(&["/bin/true"]);
        let said = String::from_utf8_lossy(&output.stderr);
        assert_eq!(output.status.code(), Some(125), "{said}");
        assert!(said.contains("exited with status 9"), "{said}");
        fixture.undone(125, &output);
    }
}

#[test]
fn a_signal_during_a_hook_keeps_the_target_from_starting() {
    if !isolation() {
        return;
    }
    let hanging = Fixture::new("", "");
    let config = fs::read_to_string(hanging.path("bailey.toml")).unwrap();
    let hook = "pre_launch = [\"kill -TERM $PPID; exec sleep 20\", ";
    let config = config.replace("pre_launch = [", hook);
    fs::write(hanging.path("bailey.toml"), config).unwrap();
    let began = Instant::now();
    let output = hanging.run(&["/bin/true"]);
    let said = String::from_utf8_lossy(&output.stderr);
    assert_eq!(output.status.code(), Some(125), "{said}");
    assert!(said.contains("SIGTERM ended the run"), "{said}");
    assert!(began.elapsed() < Duration::from_secs(15));

    let mounting = Fixture::new(
        "",
        "[[fuse]]\nmount = 'kill -TERM $PPID; exec sleep 20'\nat = \"/mnt/second\"\n",
    );
    let output = mounting.run(&["/bin/true"]);
    let said = String::from_utf8_lossy(&output.stderr);
    assert_eq!(output.status.code(), Some(125), "{said}");
    assert!(said.contains("SIGTERM ended the run"), "{said}");
    mounting.undone(125, &output);

    let run = Fixture::new("", "");
    let config = fs::read_to_string(run.path("bailey.toml")).unwrap();
    let hook = "pre_launch = [\"trap : TERM; kill -TERM $PPID; sleep 0.1\", ";
    fs::write(
        run.path("bailey.toml"),
        config.replace("pre_launch = [", hook),
    )
    .unwrap();
    let output = run.run(&["/bin/echo", "started"]);
    let said = String::from_utf8_lossy(&output.stderr);
    assert_eq!(output.status.code(), Some(125), "{said}");
    assert!(output.stdout.is_empty(), "{said}");
    assert!(said.contains("SIGTERM"), "{said}");
}
