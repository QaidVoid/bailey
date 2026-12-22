//! Tests for the handle to a running sandbox, through the library.
//!
//! The isolated cases self-skip where user namespaces are unavailable, and the
//! one that ends a run through its cgroup where none can be created.
mod common;

use std::fs;
use std::io::{PipeReader, PipeWriter};
use std::os::fd::AsRawFd;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::{Duration, Instant};

use bailey::backend::Target;
use bailey::backend::enforce::{EnforceBackend, Reach, RunHandle, Summary};
use bailey::policy::{Access, FsRule, Policy, PortForward};

/// The system paths a dynamically linked program loads through, and `extra`.
fn policy(extra: Option<&Path>) -> Policy {
    let mut policy = Policy::default();
    policy.filesystem.push(FsRule {
        path: PathBuf::from("/dev/null"),
        access: Access::READ | Access::WRITE,
        at: None,
    });
    for dir in ["/usr", "/lib", "/lib64", "/bin", "/sbin", "/proc"] {
        policy.filesystem.push(FsRule {
            path: PathBuf::from(dir),
            access: Access::READ | Access::EXECUTE,
            at: None,
        });
    }
    if let Some(extra) = extra {
        policy.filesystem.push(FsRule {
            path: extra.to_path_buf(),
            access: Access::READ | Access::WRITE,
            at: None,
        });
    }
    policy
}

fn shell(script: &str) -> Target {
    Target {
        program: PathBuf::from("/bin/sh"),
        args: vec!["-c".into(), script.into()],
        cwd: None,
    }
}

fn backend(isolate: bool) -> EnforceBackend {
    let mut backend = EnforceBackend::default();
    backend.isolate = isolate;
    backend.summary = Summary::Quiet;
    backend
}

fn start(isolate: bool, script: &str) -> RunHandle {
    backend(isolate)
        .spawn(&policy(None), &shell(script))
        .expect("the run starts")
}

/// The modes this host can run in: isolated only where namespaces work.
fn modes() -> Vec<bool> {
    if bailey::backend::isolation::available() {
        return vec![false, true];
    }
    common::skip_variant("isolated", "needs user namespaces");
    vec![false]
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

fn wait_until(what: &str, check: impl Fn() -> bool) {
    let deadline = Instant::now() + Duration::from_secs(5);
    while !check() {
        assert!(Instant::now() < deadline, "timed out waiting until {what}");
        std::thread::sleep(Duration::from_millis(10));
    }
}

#[test]
fn a_running_target_is_polled_signalled_and_waited_on_once() {
    for isolate in modes() {
        let mut run = start(isolate, "sleep 60 & trap 'kill $!; exit 7' TERM; wait");
        assert_eq!(run.try_wait().unwrap(), None);
        let handler = format!("/proc/{}/status", run.pid());
        wait_until("the target traps SIGTERM", || {
            fs::read_to_string(&handler).unwrap().lines().any(|line| {
                line.strip_prefix("SigCgt:").is_some_and(|mask| {
                    u64::from_str_radix(mask.trim(), 16).unwrap() & (1 << (libc::SIGTERM - 1)) != 0
                })
            })
        });
        run.signal(libc::SIGTERM).unwrap();
        let first = run.wait().unwrap();
        assert_eq!(first.exit.code, 7);
        assert_eq!(first.exit.timed_out, None);
        assert!(!first.usage.unmeasured.is_empty());
        assert_eq!(run.wait().unwrap(), first);
        assert_eq!(run.try_wait().unwrap(), Some(first));
        let gone = run.signal(libc::SIGTERM).unwrap_err();
        assert_eq!(gone.raw_os_error(), Some(libc::ESRCH));
    }
}

#[test]
fn dropping_the_handle_leaves_the_target_running() {
    let run = start(false, "exec sleep 60");
    let pid = run.pid();
    drop(run);
    assert_eq!(unsafe { libc::kill(pid as libc::pid_t, 0) }, 0);
    unsafe { libc::kill(pid as libc::pid_t, libc::SIGKILL) };
    let mut status = 0;
    assert_eq!(
        unsafe { libc::waitpid(pid as libc::pid_t, &mut status, 0) },
        pid as libc::pid_t
    );
    assert!(libc::WIFSIGNALED(status));
}

#[test]
fn an_isolated_run_is_handed_over_while_its_target_runs() {
    if !bailey::backend::isolation::available() {
        common::skip("needs user namespaces");
        return;
    }
    let dir = tempfile::tempdir().unwrap();
    let told = dir.path().join("told");
    let script = format!(
        "until test -e '{}'; do sleep 0.05; done; exit 3",
        told.display()
    );
    let mut run = backend(true)
        .spawn(&policy(Some(dir.path())), &shell(&script))
        .expect("the run starts");
    assert_eq!(run.try_wait().unwrap(), None);
    let shown = || fs::read_to_string(format!("/proc/{}/cmdline", run.pid())).unwrap();
    wait_until("the target shows its command line", || !shown().is_empty());
    let line = shown();
    assert!(line.starts_with("/bin/sh\0-c\0until"), "{line:?}");
    let info = fs::read_to_string(format!("/proc/self/fdinfo/{}", run.pidfd().as_raw_fd()));
    assert!(
        info.unwrap()
            .lines()
            .any(|line| line == format!("Pid:\t{}", run.pid()))
    );
    fs::write(&told, "").unwrap();
    assert_eq!(run.wait().unwrap().exit.code, 3);
}

#[test]
fn a_target_that_cannot_execute_fails_the_spawn() {
    for isolate in modes() {
        let target = Target {
            program: PathBuf::from("/usr/bin/no-such-program"),
            args: Vec::new(),
            cwd: None,
        };
        let error = backend(isolate)
            .spawn(&policy(None), &target)
            .err()
            .expect("the spawn is refused");
        assert!(
            error.to_string().contains("No such file or directory"),
            "{error}"
        );
    }
}

#[test]
fn killing_an_isolated_run_ends_every_process_in_it() {
    if !bailey::backend::isolation::available() {
        common::skip("needs user namespaces");
        return;
    }
    let sleep = marked_sleep(1);
    let mut run = start(true, &format!("setsid {sleep} & exec {sleep}"));
    wait_until("both processes run", || {
        processes_running(&sleep).len() == 2
    });
    assert_eq!(run.kill().unwrap(), Reach::Run);
    assert_eq!(run.wait().unwrap().exit.code, 137);
    assert_eq!(processes_running(&sleep), Vec::<u32>::new());
}

#[test]
fn killing_a_run_in_a_cgroup_ends_every_process_in_it() {
    if bailey::backend::cgroup::usable_root(&[]).is_none() {
        common::skip("no delegated cgroup to end a run through");
        return;
    }
    let sleep = marked_sleep(2);
    let mut backend = backend(false);
    backend.always_cgroup = true;
    let mut run = backend
        .spawn(
            &policy(None),
            &shell(&format!("setsid {sleep} & exec {sleep}")),
        )
        .unwrap();
    wait_until("both processes run", || {
        processes_running(&sleep).len() == 2
    });
    assert_eq!(run.kill().unwrap(), Reach::Run);
    run.wait().unwrap();
    wait_until("both processes are gone", || {
        processes_running(&sleep).is_empty()
    });
}

#[test]
fn killing_a_run_without_a_cgroup_says_it_reached_the_target_only() {
    let mut run = start(false, "exec sleep 60");
    match run.kill().unwrap() {
        Reach::Target(reason) => assert!(reason.contains("no cgroup of its own"), "{reason}"),
        Reach::Run => panic!("a run without a namespace or a cgroup cannot be ended whole"),
    }
    let exit = run.wait().unwrap().exit;
    assert_eq!(exit.signal, Some(libc::SIGKILL));
}

#[test]
fn a_timeout_ends_an_isolated_run_whole() {
    if !bailey::backend::isolation::available() {
        common::skip("needs user namespaces");
        return;
    }
    let sleep = marked_sleep(3);
    let mut backend = backend(true);
    backend.timeout = Some(Duration::from_secs(1));
    let mut run = backend
        .spawn(&policy(None), &shell(&format!("{sleep} & {sleep}")))
        .unwrap();
    let exit = run.wait().unwrap().exit;
    assert_eq!((exit.code, exit.timed_out), (124, backend.timeout));
    assert_eq!(processes_running(&sleep), Vec::<u32>::new());
}

#[test]
fn a_timeout_ends_a_run_without_isolation() {
    let sleep = marked_sleep(4);
    let mut backend = backend(false);
    backend.timeout = Some(Duration::from_secs(1));
    let mut run = backend
        .spawn(&policy(None), &shell(&format!("{sleep} & {sleep}")))
        .unwrap();
    let bounded = run.cgroup_id().is_some();
    let exit = run.wait().unwrap().exit;
    assert_eq!((exit.code, exit.timed_out), (124, backend.timeout));
    if bounded {
        wait_until("both processes are gone", || {
            processes_running(&sleep).is_empty()
        });
        return;
    }
    for pid in processes_running(&sleep) {
        unsafe { libc::kill(pid as libc::pid_t, libc::SIGKILL) };
    }
    common::skip_variant("cgroup", "no delegated cgroup to end a run through");
}

#[test]
fn a_target_that_ends_before_its_timeout_is_unaffected() {
    for isolate in modes() {
        let mut backend = backend(isolate);
        backend.timeout = Some(Duration::from_secs(30));
        let exit = backend
            .spawn(&policy(None), &shell("exit 5"))
            .unwrap()
            .wait()
            .unwrap()
            .exit;
        assert_eq!((exit.code, exit.timed_out), (5, None));
    }
}

#[test]
fn a_target_cannot_be_held_under_isolation() {
    let mut backend = backend(true);
    backend.stop_before_exec = true;
    let error = backend.spawn(&policy(None), &shell("exit 0")).err();
    assert!(error.unwrap().to_string().contains("cannot be held"));
}

#[test]
fn a_caller_that_ignores_child_exits_still_gets_the_status() {
    let dir = tempfile::tempdir().unwrap();
    for isolate in modes() {
        let flag = if isolate { "--isolate" } else { "--no-isolate" };
        let script = r#"trap "" CHLD; "$@"; echo "status $?""#;
        let output = Command::new("sh")
            .args([
                "-c",
                script,
                "sh",
                env!("CARGO_BIN_EXE_bailey"),
                "run",
                flag,
            ])
            .args(["/bin/sh", "-c", "exit 7"])
            .current_dir(dir.path())
            .env("XDG_CONFIG_HOME", dir.path())
            .output()
            .unwrap();
        let said = String::from_utf8_lossy(&output.stdout);
        assert!(said.contains("status 7"), "isolated: {isolate}, {said}");
    }
}

#[test]
fn a_finished_run_stops_carrying_its_forwards() {
    if !bailey::backend::isolation::available() {
        common::skip("needs user namespaces");
        return;
    }
    let threads = || {
        fs::read_dir("/proc/self/task")
            .unwrap()
            .filter_map(|task| fs::read_to_string(task.ok()?.path().join("comm")).ok())
            .filter(|name| name.trim_end() == "bailey-forward")
            .count()
    };
    let mut policy = policy(None);
    policy.forwards.push(PortForward {
        port: 4100,
        host_port: 4100,
    });
    let mut run = backend(true).spawn(&policy, &shell("sleep 0.3")).unwrap();
    wait_until("the forward is served", || threads() == 1);
    run.wait().unwrap();
    wait_until("the forward has stopped", || threads() == 0);
}

#[test]
fn a_run_without_a_timeout_asks_for_no_cgroup() {
    let mut run = start(false, "exit 0");
    assert_eq!(run.cgroup_id(), None);
    run.wait().unwrap();
}

#[test]
fn pid_one_keeps_only_the_descriptors_it_is_told_to() {
    if !bailey::backend::isolation::available() {
        common::skip("needs user namespaces");
        return;
    }
    let dir = tempfile::tempdir().unwrap();
    let listing = dir.path().join("listing");
    let (kept, kept_writer) = std::io::pipe().unwrap();
    let (other, other_writer) = std::io::pipe().unwrap();
    let name = |writer: &PipeWriter| {
        let link = format!("/proc/self/fd/{}", writer.as_raw_fd());
        fs::read_link(link).unwrap().display().to_string()
    };
    let names = [name(&kept_writer), name(&other_writer)];
    let mut backend = backend(true);
    backend.keep_in_init = vec![kept_writer.as_raw_fd()];
    let script = format!("ls -l /proc/self/fd > {}; sleep 60", listing.display());
    let mut run = backend
        .spawn(&policy(Some(dir.path())), &shell(&script))
        .unwrap();
    drop((kept_writer, other_writer));

    let limit = Duration::from_secs(10);
    assert!(
        closed_within(&other, limit),
        "an unnamed descriptor is held"
    );
    assert!(!closed_within(&kept, Duration::ZERO), "a named one is not");
    let deadline = Instant::now() + limit;
    while !fs::read_to_string(&listing).is_ok_and(|listing| listing.contains(" -> ")) {
        assert!(Instant::now() < deadline, "the target listed nothing");
        std::thread::sleep(Duration::from_millis(20));
    }
    let listing = fs::read_to_string(&listing).unwrap();
    assert!(
        !names.iter().any(|name| listing.contains(name)),
        "{listing}"
    );

    run.kill().unwrap();
    run.wait().unwrap();
    assert!(closed_within(&kept, limit), "the init outlived its run");
}

/// Whether every process holding the other end of `pipe` lets go of it in time.
fn closed_within(pipe: &PipeReader, limit: Duration) -> bool {
    let mut poll = libc::pollfd {
        fd: pipe.as_raw_fd(),
        events: libc::POLLIN,
        revents: 0,
    };
    unsafe { libc::poll(&mut poll, 1, limit.as_millis() as i32) == 1 }
}

/// A process whose name is `comm` and whose command line mentions `needle`.
fn process_mentioning(comm: &str, needle: &str) -> bool {
    let output = Command::new("ps").args(["-eo", "comm,args"]).output();
    String::from_utf8_lossy(&output.unwrap().stdout)
        .lines()
        .any(|line| line.starts_with(comm) && line.contains(needle))
}

fn helpers(dir: &Path, name: &str, script: &str) -> PathBuf {
    use std::os::unix::fs::PermissionsExt;

    let helpers = dir.join("helpers");
    fs::create_dir_all(&helpers).unwrap();
    let path = helpers.join(name);
    fs::write(&path, script).unwrap();
    fs::set_permissions(&path, fs::Permissions::from_mode(0o755)).unwrap();
    helpers
}

/// Run bailey with stand-in helpers and a config, returning its output and how
/// long it took.
fn run_with_helpers(
    dir: &Path,
    helpers: &Path,
    config: &str,
    target: &[&str],
) -> (std::process::Output, Duration) {
    let path = dir.join("bailey.toml");
    fs::write(&path, config).unwrap();
    let started = Instant::now();
    let output = Command::new(env!("CARGO_BIN_EXE_bailey"))
        .current_dir(dir)
        .env("HOME", dir)
        .env("XDG_CONFIG_HOME", dir.join("config"))
        .env("XDG_DATA_HOME", dir.join("data"))
        .env("BAILEY_HELPER_DIRS", helpers)
        .args(["run", "-c"])
        .arg(&path)
        .args(target)
        .output()
        .unwrap();
    (output, started.elapsed())
}

const BROKERED: &str =
    "[network]\negress_allow = [{ host = \"*\", port = 443 }]\nbroker = \"builtin\"\n";

fn ready_line() -> String {
    let ready = serde_json::json!({
        "version": bailey::broker::BROKER_PROTOCOL_VERSION,
        "ca_pem": null,
        "layers": { "seccomp": true, "landlock": true, "landlock_network": true },
    });
    ready.to_string()
}

fn refused_in_time(output: &std::process::Output, took: Duration, marker: &Path, why: &str) {
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(!output.status.success(), "{stderr}");
    assert!(stderr.contains(why), "{stderr}");
    assert!(stderr.contains("no answer within 10 seconds"), "{stderr}");
    assert!(took >= Duration::from_secs(10), "refused after {took:?}");
    assert!(took < Duration::from_secs(20), "refused after {took:?}");
    assert!(!marker.exists(), "the target ran");
}

#[test]
fn a_broker_that_never_answers_refuses_the_run() {
    if !bailey::backend::isolation::available() {
        common::skip("needs user namespaces");
        return;
    }
    let dir = tempfile::tempdir().unwrap();
    let sleep = marked_sleep(5);
    let helpers = helpers(
        dir.path(),
        "bailey-broker",
        &format!("#!/bin/sh\nexec {sleep}\n"),
    );
    let marker = dir.path().join("ran");
    let (output, took) = run_with_helpers(
        dir.path(),
        &helpers,
        BROKERED,
        &["/usr/bin/touch", marker.to_str().unwrap()],
    );
    refused_in_time(&output, took, &marker, "could not start");
    assert_eq!(processes_running(&sleep), Vec::<u32>::new());
    assert!(!process_mentioning("bailey", marker.to_str().unwrap()));
}

#[test]
fn a_broker_that_ignores_sigterm_is_killed_after_the_run() {
    if !bailey::backend::isolation::available() {
        common::skip("needs user namespaces");
        return;
    }
    let dir = tempfile::tempdir().unwrap();
    let helpers = helpers(
        dir.path(),
        "bailey-broker",
        &format!(
            "#!/bin/sh\ntrap '' TERM\ncat > /dev/null\necho '{}'\nwhile :; do sleep 0.2; done\n",
            ready_line()
        ),
    );
    let (output, took) =
        run_with_helpers(dir.path(), &helpers, BROKERED, &["/bin/sh", "-c", "exit 3"]);
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert_eq!(output.status.code(), Some(3), "{stderr}");
    assert!(!stderr.contains("exited early"), "{stderr}");
    assert!(took >= Duration::from_secs(5), "ended after {took:?}");
    assert!(took < Duration::from_secs(10), "ended after {took:?}");
    let script = helpers.join("bailey-broker");
    assert!(!process_mentioning(
        "bailey-broker",
        script.to_str().unwrap()
    ));
}

const PUBLISHING: &str = "[network]\nmode = \"private\"\npublish_ports = [18099]\n\
                          egress_allow = [{ host = \"*\", port = 443 }]\n";

#[test]
fn a_pasta_that_never_answers_refuses_the_run() {
    if !bailey::backend::isolation::available() {
        common::skip("needs user namespaces");
        return;
    }
    std::thread::scope(|scope| {
        for (mark, answers_help) in [(6, false), (7, true)] {
            scope.spawn(move || {
                let dir = tempfile::tempdir().unwrap();
                let sleep = marked_sleep(mark);
                let help = if answers_help {
                    "[ \"$1\" = --help ] && { echo --host-lo-to-ns-lo; exit 0; }\n"
                } else {
                    ""
                };
                let helpers = helpers(
                    dir.path(),
                    "pasta",
                    &format!("#!/bin/sh\n{help}exec {sleep}\n"),
                );
                std::os::unix::fs::symlink("/bin/true", helpers.join("nft")).unwrap();
                let marker = dir.path().join("ran");
                let (output, took) = run_with_helpers(
                    dir.path(),
                    &helpers,
                    PUBLISHING,
                    &["/usr/bin/touch", marker.to_str().unwrap()],
                );
                refused_in_time(&output, took, &marker, "the run is refused");
                assert_eq!(processes_running(&sleep), Vec::<u32>::new());
                assert!(!process_mentioning("bailey", marker.to_str().unwrap()));
            });
        }
    });
}
