//! What a script sees of a run: its status, its report, and its arguments.
mod common;

use std::ffi::OsStr;
use std::fs;
use std::os::fd::AsRawFd;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::PermissionsExt;
use std::os::unix::process::CommandExt;
use std::path::Path;
use std::process::{Command, Output, Stdio};

use serde_json::Value;

fn bailey(dir: &Path) -> Command {
    let path = std::env::var("PATH").unwrap();
    let mut command = Command::new(env!("CARGO_BIN_EXE_bailey"));
    command
        .current_dir(dir)
        .env("PATH", format!("{path}:{}", dir.join("bin").display()))
        .env("HOME", dir)
        .env("XDG_CONFIG_HOME", dir.join("config"))
        .env("XDG_DATA_HOME", dir.join("data"))
        .env("XDG_STATE_HOME", dir.join("state"))
        .stdin(Stdio::null());
    command
}

fn output(dir: &Path, args: &[&str]) -> Output {
    bailey(dir).args(args).output().unwrap()
}

fn report(path: &Path) -> Value {
    let text = fs::read_to_string(path).unwrap();
    assert_eq!(text.lines().count(), 1, "{text}");
    serde_json::from_str(&text).unwrap()
}

/// The ways to start a target that need no more than Landlock and seccomp, and
/// the one that adds namespaces where the host has them.
fn starts() -> Vec<Vec<&'static str>> {
    let mut starts = vec![
        vec!["run", "--no-isolate"],
        vec!["audit", "--observer", "seccomp"],
    ];
    if bailey::backend::isolation::available() {
        starts.push(vec!["run"]);
        starts.push(vec!["run", "--egress-proxy", "builtin"]);
    } else {
        common::skip("namespace isolation unavailable on this host");
    }
    starts
}

#[test]
fn the_failures_of_bailey_have_statuses_of_their_own() {
    let dir = tempfile::tempdir().unwrap();
    fs::write(dir.path().join("broken.toml"), "[filesystem\n").unwrap();
    fs::write(dir.path().join("text"), "words\n").unwrap();
    fs::write(dir.path().join("orphan"), "#!/no/such/interpreter\n").unwrap();
    fs::create_dir(dir.path().join("bin")).unwrap();
    fs::write(dir.path().join("bin/plain"), "words\n").unwrap();
    let executable = fs::Permissions::from_mode(0o755);
    fs::set_permissions(dir.path().join("orphan"), executable).unwrap();
    for start in starts() {
        for (args, status) in [
            (&["-c", "broken.toml", "/bin/true"][..], 125),
            (&["--no-such-flag", "/bin/true"], 125),
            (&["--profile", "no-such-profile", "/bin/true"], 125),
            (&["no-such-program"], 127),
            (&["./no-such-program"], 127),
            (&["./text"], 126),
            (&["plain"], 126),
            (&["/dev/null"], 126),
            (&["./text/below"], 127),
            (&["./orphan"], 126),
            (&["/usr"], 126),
            (&["/bin/sh", "-c", "exit 1"], 1),
        ] {
            let args = [&start[..], args].concat();
            let output = output(dir.path(), &args);
            let said = String::from_utf8_lossy(&output.stderr);
            assert_eq!(output.status.code(), Some(status), "{args:?}: {said}");
        }
    }
}

#[test]
fn a_shell_and_an_environment_have_the_same_statuses() {
    let dir = tempfile::tempdir().unwrap();
    for (args, status) in [
        (&["shell", "--shell", "no-such-shell"][..], 127),
        (&["shell", "--no-such-flag"], 125),
        (&["env", "enter", "no-such-environment"], 125),
        (&["env", "remove", "no-such-environment"], 1),
        (&["show", "no-such-program"], 1),
    ] {
        let output = output(dir.path(), args);
        let said = String::from_utf8_lossy(&output.stderr);
        assert_eq!(output.status.code(), Some(status), "{args:?}: {said}");
    }
}

#[test]
fn a_mistyped_option_is_not_taken_for_a_program() {
    let dir = tempfile::tempdir().unwrap();
    for command in ["run", "show"] {
        let output = output(dir.path(), &[command, "--alow-read", ".", "sh"]);
        let said = String::from_utf8_lossy(&output.stderr);
        assert!(!output.status.success(), "{command}");
        assert!(said.contains("is not an option"), "{command}: {said}");
    }
}

#[test]
fn a_report_says_whose_status_it_is() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("report.json");
    for start in starts().iter().filter(|start| start[0] == "run") {
        for (args, status, from) in [
            (&["/bin/sh", "-c", "echo out; exit 125"][..], 125, "target"),
            (&["/bin/sh", "-c", "kill -TERM $$"], 143, "target"),
            (&["--timeout", "1", "/bin/sleep", "60"], 124, "bailey"),
            (&["no-such-program"], 127, "bailey"),
            (
                &["--profile", "no-such-profile", "/bin/true"],
                125,
                "bailey",
            ),
        ] {
            let args = [&start[..], &["--report", "report.json"], args].concat();
            let output = output(dir.path(), &args);
            assert_eq!(output.status.code(), Some(status), "{args:?}");
            let report = report(&path);
            assert_eq!(report["status"], status, "{args:?}: {report}");
            assert_eq!(report["status_from"], from, "{args:?}: {report}");
            let refused = matches!(status, 127) || args.contains(&"no-such-profile");
            assert_eq!(report["error"].is_string(), refused, "{args:?}: {report}");
            assert_eq!(report["exit_code"].is_null(), refused, "{args:?}: {report}");
        }
    }
}

/// The descriptor is the script's. The target neither writes to it nor has it.
#[test]
fn a_report_goes_to_a_descriptor_and_not_to_the_target() {
    let dir = tempfile::tempdir().unwrap();
    for start in starts().iter().filter(|start| start[0] == "run") {
        let path = dir.path().join("report.json");
        let file = fs::File::create(&path).unwrap();
        let fd = file.as_raw_fd();
        let mut command = bailey(dir.path());
        command.args(start).args(["--report", "fd:9", "/bin/sh"]);
        command.args(["-c", "echo out; echo no 2>/dev/null >&9"]);
        unsafe {
            command.pre_exec(move || {
                match libc::dup2(fd, 9) == 9 && libc::fcntl(9, libc::F_SETFD, 0) == 0 {
                    true => Ok(()),
                    false => Err(std::io::Error::last_os_error()),
                }
            });
        }
        let output = command.output().unwrap();
        assert_eq!(output.stdout, b"out\n", "{start:?}");
        assert!(!output.status.success(), "{start:?}");
        assert_eq!(report(&path)["status_from"], "target", "{start:?}");
    }
}

#[test]
fn a_report_that_has_nowhere_to_go_refuses_the_run() {
    let dir = tempfile::tempdir().unwrap();
    for to in ["fd:1", "fd:200", "fd:x", "missing/report.json"] {
        let output = output(
            dir.path(),
            &["run", "--no-isolate", "--report", to, "/bin/echo", "ran"],
        );
        assert_eq!(output.status.code(), Some(125), "{to}");
        assert!(output.stdout.is_empty(), "{to}");
    }
}

#[test]
fn an_argument_reaches_the_target_as_it_is() {
    let dir = tempfile::tempdir().unwrap();
    let odd = OsStr::from_bytes(b"a\xffb");
    for start in starts() {
        let output = bailey(dir.path())
            .args(&start)
            .args(["/bin/sh", "-c", "printf '%s' \"$1\"", "sh"])
            .arg(odd)
            .output()
            .unwrap();
        let said = String::from_utf8_lossy(&output.stderr);
        assert!(
            output.stdout.starts_with(odd.as_bytes()),
            "{start:?}: {said}"
        );
    }
}
