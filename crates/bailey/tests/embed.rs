//! Tests for the embedding surface, as an ordinary user.
//!
//! What only a root caller can do is in `embed_root.rs`.
#[path = "common/embedding.rs"]
mod embedding;

use std::fs;
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::time::Duration;

use bailey::embed::{
    Capability, Confinement, Entry, Error, Identity, InPlaceError, Restriction, SyscallGroup,
    Target, confine_in_place, spawn,
};
use bailey::policy::{
    Access, Destination, DeviceRule, DnsSetting, Egress, EgressRule, NetworkMode, Policy,
    PortForward, Protocol, SharedCache,
};
use embedding::*;

fn refusal(confinement: &Confinement, target: Target) -> String {
    match spawn(confinement, target) {
        Err(Error::Refused(reason)) => reason,
        Err(other) => panic!("not a refusal: {other}"),
        Ok(_) => panic!("the target was started"),
    }
}

fn lost(confinement: &Confinement) -> Vec<Restriction> {
    match spawn(confinement, shell("exit 0")) {
        Err(Error::Degraded(lost)) => lost.into_iter().map(|(lost, _)| lost).collect(),
        Err(other) => panic!("not a degradation: {other}"),
        Ok(run) => panic!("the target was started: {:?}", run.report()),
    }
}

fn connecting_to(port: u16) -> Egress {
    Egress::Allow(vec![EgressRule {
        host: Destination::Any,
        port: Some(port),
        protocol: Protocol::Tcp,
    }])
}

#[test]
fn a_spawn_reads_no_config_and_enforces_what_it_reports() {
    let dir = tempfile::tempdir().unwrap();
    let config = "[filesystem]\ndeny = [\".\"]\n[network]\nallow_net = [443]\n";
    fs::create_dir(dir.path().join("bailey")).unwrap();
    for path in ["bailey.toml", "bailey/config.toml"] {
        fs::write(dir.path().join(path), config).unwrap();
    }
    fs::write(dir.path().join("granted"), "readable\n").unwrap();
    let ran = alone(|command| {
        command
            .current_dir(dir.path())
            .env("XDG_CONFIG_HOME", dir.path());
    });
    if ran.is_some() {
        return;
    }
    let mut confinement = tolerant(confinement());
    confinement
        .policy
        .filesystem
        .push(grant(std::env::current_dir().unwrap(), Access::READ));
    let mut target = shell("cat granted; cat /etc/passwd > /dev/null || echo refused");
    let output = piped(&mut target);
    let mut run = spawn(&confinement, target).unwrap();
    let said = read_all(output);
    assert_eq!(run.wait().unwrap().exit.code, 0);
    assert!(said.contains("readable"), "{said}");
    assert_eq!(
        said.contains("refused"),
        bailey::backend::probe::landlock_abi().is_some(),
        "{said}"
    );
}

#[test]
fn a_spawn_says_nothing_and_reports_everything() {
    let dir = tempfile::tempdir().unwrap();
    if let Some(output) = alone(|_| {}) {
        assert_eq!(String::from_utf8(output.stderr).unwrap(), "");
        let printed = String::from_utf8(output.stdout).unwrap();
        assert!(!printed.contains("bailey"), "{printed}");
        return;
    }
    let secret = dir.path().join("secret");
    let absent = dir.path().join("absent");
    fs::write(&secret, "").unwrap();
    let mut confinement = tolerant(confinement());
    confinement.policy.filesystem.extend([
        grant(dir.path(), Access::READ | Access::WRITE),
        grant(&absent, Access::READ),
    ]);
    confinement.policy.denied.push(secret.clone());
    confinement.policy.network.egress = connecting_to(443);
    confinement.allow_degraded.extend([
        Restriction::BeneathGrant,
        Restriction::OtherProtocols,
        Restriction::BoundingSet,
    ]);
    let mut run = spawn(&confinement, shell("exit 0")).unwrap();
    run.wait().unwrap();
    let report = format!("{:?}", run.report().entries());
    if bailey::backend::probe::landlock_abi().is_some() {
        assert!(report.contains(absent.to_str().unwrap()), "{report}");
    }
    for expected in [
        secret.to_str().unwrap(),
        "OtherProtocols",
        "shares the host's network",
    ] {
        assert!(report.contains(expected), "{expected}: {report}");
    }
}

#[test]
fn a_running_target_is_polled_signalled_and_waited_on() {
    let mut run = spawn(&tolerant(confinement()), shell("exec sleep 60")).unwrap();
    assert_eq!(run.try_wait().unwrap(), None);
    run.signal(libc::SIGTERM).unwrap();
    assert_eq!(run.wait().unwrap().exit.signal, Some(libc::SIGTERM));
    assert!(run.report().is_enforced(Restriction::Seccomp));
    let gone = run.signal(0).unwrap_err();
    assert_eq!(gone.raw_os_error(), Some(libc::ESRCH));
}

#[test]
fn a_dropped_handle_leaves_the_target_running() {
    let run = spawn(&tolerant(confinement()), shell("exec sleep 60")).unwrap();
    let pid = run.pid() as libc::pid_t;
    drop(run);
    std::thread::sleep(Duration::from_millis(100));
    let mut status = 0;
    unsafe {
        assert_eq!(libc::waitpid(pid, &mut status, libc::WNOHANG), 0);
        libc::kill(pid, libc::SIGKILL);
        assert_eq!(libc::waitpid(pid, &mut status, 0), pid);
    }
}

#[test]
fn a_program_that_cannot_be_executed_fails_the_spawn() {
    let error = spawn(
        &tolerant(confinement()),
        Target::new("/usr/bin/no-such-program"),
    );
    let error = error.err().unwrap().to_string();
    assert!(error.contains("execute the target"), "{error}");
    assert!(refusal(&confinement(), Target::new("sh")).contains("PATH"));
}

#[test]
fn what_needs_isolation_is_refused() {
    let asking: [fn(&mut Policy); 8] = [
        |policy| policy.filesystem[0].at = Some("/elsewhere".into()),
        |policy| policy.resources.tmp_bytes = Some(1 << 20),
        |policy| policy.resources.disk_bytes = Some(1 << 20),
        |policy| policy.self_fuse = true,
        |policy| {
            policy.caches.push(SharedCache {
                name: "tool".into(),
                at: "/home/user/.tool".into(),
            })
        },
        |policy| policy.network.mode = NetworkMode::Private,
        |policy| {
            policy.forwards.push(PortForward {
                port: 80,
                host_port: 80,
            })
        },
        |policy| {
            policy.network.egress = Egress::Allow(vec![EgressRule {
                host: Destination::Any,
                port: Some(53),
                protocol: Protocol::Udp,
            }])
        },
    ];
    for ask in asking {
        let mut confinement = confinement();
        ask(&mut confinement.policy);
        let reason = refusal(&confinement, shell("exit 0"));
        assert!(reason.contains("isolation is not available"), "{reason}");
    }
}

#[test]
fn a_capability_that_undoes_the_confinement_is_refused() {
    for capability in [
        Capability::SysAdmin,
        Capability::SysModule,
        Capability::SysRawio,
        Capability::SysPtrace,
        Capability::Bpf,
        Capability::Setpcap,
        Capability::MacAdmin,
        Capability::MacOverride,
    ] {
        let mut target = shell("exit 0");
        target.capabilities = vec![Capability::NetRaw, capability];
        let reason = refusal(&confinement(), target);
        assert!(reason.contains(&capability.to_string()), "{reason}");
    }
}

#[test]
fn a_gap_the_caller_did_not_allow_fails_the_spawn() {
    let mut limited = tolerant_of_landlock(confinement());
    limited.policy.network.egress = connecting_to(443);
    assert_eq!(lost(&limited), [Restriction::OtherProtocols]);

    limited.policy.resources.memory_bytes = Some(1 << 30);
    limited.allow_degraded.push(Restriction::OtherProtocols);
    assert_eq!(lost(&limited), [Restriction::ResourceLimits]);

    let mut denying = tolerant_of_landlock(confinement());
    denying.policy.denied.push("/usr/share".into());
    assert_eq!(lost(&denying), [Restriction::BeneathGrant]);
}

#[test]
fn a_caller_that_cannot_trim_the_bounding_set_is_told() {
    let mut open = tolerant_of_landlock(confinement());
    open.policy.network.egress = Egress::AllowAll;
    assert_eq!(lost(&open), [Restriction::BoundingSet]);

    open.allow_degraded.push(Restriction::BoundingSet);
    let mut run = spawn(&open, shell("exit 0")).unwrap();
    assert_eq!(run.wait().unwrap().exit.code, 0);
    let degraded: Vec<Restriction> = run.report().degraded().map(|(lost, _)| lost).collect();
    assert!(degraded.contains(&Restriction::BoundingSet), "{degraded:?}");
    assert!(!run.report().is_enforced(Restriction::BoundingSet));
}

#[test]
fn what_landlock_lacks_is_named() {
    let abi = bailey::backend::probe::landlock_abi().unwrap_or(0);
    let mut binding = confinement();
    binding.policy.network.bind_ports.push(8080);
    binding
        .allow_degraded
        .extend([Restriction::OtherProtocols, Restriction::BoundingSet]);
    let expected: Vec<Restriction> = [
        (Restriction::LandlockFilesystem, 5),
        (Restriction::LandlockNetwork, 4),
        (Restriction::LandlockScoping, 6),
    ]
    .into_iter()
    .filter_map(|(restriction, needed)| (abi < needed).then_some(restriction))
    .collect();
    if !expected.is_empty() {
        assert_eq!(lost(&binding), expected);
        return;
    }
    let mut run = spawn(&binding, shell("exit 0")).unwrap();
    run.wait().unwrap();
    for restriction in [
        Restriction::LandlockFilesystem,
        Restriction::LandlockNetwork,
        Restriction::LandlockScoping,
    ] {
        assert!(run.report().is_enforced(restriction), "{:?}", run.report());
    }
}

#[test]
fn memory_files_need_their_group() {
    let script = "import os\ntry:\n  os.memfd_create('x'); print('made')\n\
                  except PermissionError: print('refused')";
    for (groups, expected) in [
        (vec![], "refused\n"),
        (vec![SyscallGroup::MemoryFiles], "made\n"),
    ] {
        let mut confinement = tolerant(confinement());
        confinement.syscall_groups = groups;
        let mut target = Target::new("/usr/bin/python3");
        target.args = vec!["-c".into(), script.into()];
        let output = piped(&mut target);
        spawn(&confinement, target).unwrap().wait().unwrap();
        assert_eq!(read_all(output), expected);
    }
}

#[test]
fn only_the_descriptors_named_reach_the_target() {
    let secret = tempfile::NamedTempFile::new().unwrap();
    let canary = fs::File::open(secret.path()).unwrap();
    let inherited: std::os::fd::OwnedFd = canary.into();
    unsafe {
        use std::os::fd::AsRawFd;
        libc::fcntl(inherited.as_raw_fd(), libc::F_SETFD, 0);
    }
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let mut target = Target::new("/usr/bin/python3");
    target.args = vec![
        "-c".into(),
        "import os, socket\n\
         open_ = sorted(int(n) for n in os.listdir('/proc/self/fd'))\n\
         print([n for n in open_ if os.path.exists(f'/proc/self/fd/{n}')], flush=True)\n\
         peer, _ = socket.socket(fileno=3).accept()\n\
         peer.sendall(b'served')"
            .into(),
    ];
    let output = piped(&mut target);
    target.descriptors.push((3, listener.into()));
    let mut confinement = tolerant(confinement());
    confinement.policy.network.egress = Egress::AllowAll;
    confinement.allow_degraded.push(Restriction::BoundingSet);
    let mut run = spawn(&confinement, target).unwrap();
    let mut served = String::new();
    TcpStream::connect(("127.0.0.1", port))
        .unwrap()
        .read_to_string(&mut served)
        .unwrap();
    assert_eq!(served, "served");
    assert_eq!(run.wait().unwrap().exit.code, 0);
    assert_eq!(read_all(output), "[0, 1, 2, 3]\n");
}

#[test]
fn the_environment_is_the_callers_and_the_marker() {
    let dir = tempfile::tempdir().unwrap();
    let mut confinement = tolerant(confinement());
    confinement.policy.filesystem.push(grant(
        dir.path().join("wayland-0"),
        Access::READ | Access::WRITE | Access::CONNECT,
    ));
    let mut target = Target::new("/usr/bin/env");
    target.env = vec![("PATH".into(), "/usr/bin".into())];
    let output = piped(&mut target);
    spawn(&confinement, target).unwrap().wait().unwrap();
    assert_eq!(read_all(output), "PATH=/usr/bin\nBAILEY_SANDBOX=1\n");
}

#[test]
fn a_process_confined_in_place_keeps_its_pid_and_says_what_it_lost_first() {
    let mut confinement = tolerant(confinement());
    confinement.policy.network.egress = Egress::AllowAll;
    confinement.allow_degraded.push(Restriction::BoundingSet);
    let (pid, said, status) = in_child(|| {
        let mut target = shell("echo \"pid $$\"; cat /proc/self/status; exit 7");
        for number in [1, 2] {
            use std::os::fd::{AsFd, BorrowedFd};
            let own = unsafe { BorrowedFd::borrow_raw(number) };
            target
                .descriptors
                .push((number, own.as_fd().try_clone_to_owned().unwrap()));
        }
        let confined = confine_in_place(&confinement, target).unwrap();
        for (restriction, _) in confined.report().degraded() {
            say(&format!("lost {restriction}"));
        }
        let error = confined.exec();
        say(&format!("not executed: {error}"));
    });
    assert_eq!(libc::WEXITSTATUS(status), 7, "{said}");
    let (before, after) = said.split_once(&format!("pid {pid}\n")).expect(&said);
    assert!(before.contains("lost capability bounding set"), "{said}");
    assert_eq!(status_field(after, "NoNewPrivs"), "1");
    assert_eq!(status_field(after, "Seccomp"), "2");
}

#[test]
fn a_close_on_exec_pipe_closes_when_the_target_is_executed() {
    let (mut read, write) = std::io::pipe().unwrap();
    let confinement = tolerant(confinement());
    let dir = tempfile::tempdir().unwrap();
    let pid_file = &dir.path().join("pid");
    std::thread::scope(|scope| {
        let launcher = scope.spawn(move || {
            in_child(|| {
                fs::write(pid_file, std::process::id().to_string()).unwrap();
                let confined = confine_in_place(&confinement, shell("exec sleep 60")).unwrap();
                (&write).write_all(b"confined").unwrap();
                confined.exec();
            })
        });
        let mut text = [0; 8];
        read.read_exact(&mut text).unwrap();
        assert_eq!(&text, b"confined");
        let pid = fs::read_to_string(pid_file).unwrap().parse().unwrap();
        wait_until("the target is executed", || {
            fs::read_to_string(format!("/proc/{pid}/comm")).is_ok_and(|name| name == "sleep\n")
        });
        wait_until("it holds its own three descriptors alone", || {
            fs::read_dir(format!("/proc/{pid}/fd")).unwrap().count() == 3
        });
        unsafe { libc::kill(pid, libc::SIGKILL) };
        launcher.join().unwrap();
    });
}

#[test]
fn a_process_with_threads_is_not_confined_in_place() {
    let before = fs::read_to_string("/proc/thread-self/status").unwrap();
    std::thread::scope(|scope| {
        let (done, waiting) = std::sync::mpsc::channel::<()>();
        scope.spawn(move || waiting.recv());
        match confine_in_place(&confinement(), shell("exit 0")) {
            Err(InPlaceError::Unchanged(Error::Refused(reason))) => {
                assert!(reason.contains("thread"), "{reason}")
            }
            _ => panic!("the process was confined"),
        }
        drop(done);
    });
    let after = fs::read_to_string("/proc/thread-self/status").unwrap();
    for field in ["Uid", "Gid", "CapBnd", "NoNewPrivs", "Seccomp"] {
        assert_eq!(status_field(&before, field), status_field(&after, field));
    }
}

#[test]
fn a_failure_in_place_says_whether_the_process_was_changed() {
    let mut open = tolerant_of_landlock(confinement());
    open.policy.network.egress = Egress::AllowAll;
    let mut limited = tolerant_of_landlock(confinement());
    limited.policy.network.egress = connecting_to(443);
    let (_, said, status) = in_child(|| {
        match confine_in_place(&limited, shell("exit 0")) {
            Err(InPlaceError::Unchanged(error)) => say(&format!("unchanged: {error}")),
            _ => say("not unchanged"),
        }
        match confine_in_place(&open, shell("exit 0")) {
            Err(InPlaceError::Changed(error)) => say(&format!("changed: {error}")),
            _ => say("not changed"),
        }
    });
    assert_eq!(status, 0, "{said}");
    assert!(
        said.contains("unchanged: the host cannot enforce protocols other than TCP"),
        "{said}"
    );
    assert!(
        said.contains("\nchanged: the host cannot enforce capability bounding set"),
        "{said}"
    );
}

#[test]
fn a_report_lists_each_restriction_asked_for_once() {
    let abi = bailey::backend::probe::landlock_abi().unwrap_or(0);
    let namespaces = bailey::backend::isolation::available();
    let mut confinement = tolerant(confinement());
    confinement.policy.resources.open_files = Some(64);
    let mut run = spawn(&confinement, shell("exit 0")).unwrap();
    run.wait().unwrap();
    let report = run.report();
    for (restriction, holds) in [
        (Restriction::LandlockFilesystem, abi >= 5),
        (Restriction::LandlockScoping, abi >= 6),
        (Restriction::OtherProtocols, namespaces),
        (Restriction::ResourceLimits, true),
        (Restriction::BoundingSet, namespaces),
        (Restriction::Seccomp, true),
    ] {
        assert_eq!(report.is_enforced(restriction), holds, "{report:?}");
        let lost = report.degraded().filter(|(lost, _)| *lost == restriction);
        assert_eq!(lost.count(), usize::from(!holds), "{report:?}");
    }
    assert_eq!(report.is_enforced(Restriction::LandlockNetwork), abi >= 4);
    let layers = report
        .entries()
        .iter()
        .filter(|entry| !matches!(entry, Entry::Note(_)));
    assert_eq!(layers.count(), 6 + usize::from(abi >= 4), "{report:?}");
}

#[test]
fn a_descriptor_with_no_room_above_it_fails_the_spawn() {
    let (_, said, status) = in_child(|| {
        let limit = libc::rlimit {
            rlim_cur: 1024,
            rlim_max: 1024,
        };
        unsafe { libc::setrlimit(libc::RLIMIT_NOFILE, &limit) };
        let mut target = shell("exit 0");
        let null = fs::File::open("/dev/null").unwrap();
        target.descriptors.push((1023, null.into()));
        let error = spawn(&tolerant(confinement()), target).err().unwrap();
        say(&error.to_string());
    });
    assert_eq!(status, 0, "{said}");
    assert!(said.contains("place the target's descriptors"), "{said}");
}

/// What came of a target that read `secret` under a grant and a denial.
#[derive(Debug, PartialEq)]
enum Outcome {
    Refused,
    Failed,
    Done,
}

#[test]
fn a_denial_holds_whatever_name_reaches_it() {
    let dir = tempfile::tempdir().unwrap();
    let granted = dir.path().join("granted");
    let secret = granted.join("secret");
    let link = dir.path().join("link");
    let outside = dir.path().join("outside");
    let leading_out = granted.join("leading-out");
    fs::create_dir(&granted).unwrap();
    fs::create_dir(&outside).unwrap();
    fs::write(&secret, "secret").unwrap();
    std::os::unix::fs::symlink(&granted, &link).unwrap();
    std::os::unix::fs::symlink(&outside, &leading_out).unwrap();
    let reads = |granted: &std::path::Path, denied: &std::path::Path, device: bool| {
        let mut confinement = tolerant(confinement());
        if device {
            confinement.policy.devices.push(DeviceRule {
                path: granted.into(),
                access: Access::READ,
            });
        } else {
            confinement
                .policy
                .filesystem
                .push(grant(granted, Access::READ));
        }
        confinement.policy.denied.push(denied.into());
        let mut target = Target::new("/bin/cat");
        target.args = vec![secret.clone().into()];
        match spawn(&confinement, target) {
            Ok(mut run) => match run.wait().unwrap().exit.code {
                0 => Outcome::Done,
                _ => Outcome::Failed,
            },
            Err(Error::Degraded(lost)) => {
                assert_eq!(lost.len(), 1);
                assert_eq!(lost[0].0, Restriction::BeneathGrant);
                Outcome::Refused
            }
            Err(other) => panic!("{other}"),
        }
    };
    if bailey::backend::probe::landlock_abi().is_some() {
        assert_eq!(reads(&granted, &granted, false), Outcome::Failed);
        assert_eq!(reads(&secret, &granted, false), Outcome::Failed);
        assert_eq!(reads(&secret, &link, false), Outcome::Failed);
    }
    assert_eq!(reads(&granted, &secret, false), Outcome::Refused);
    assert_eq!(reads(&granted, &secret, true), Outcome::Refused);
    assert_eq!(reads(&link, &secret, false), Outcome::Refused);
    assert_eq!(
        reads(&granted, &link.join("secret"), false),
        Outcome::Refused
    );
    assert_eq!(reads(&granted, &leading_out, false), Outcome::Refused);
    assert_eq!(
        reads(&link, &leading_out.join("x"), false),
        Outcome::Refused
    );
    let chained = dir.path().join("chained");
    std::os::unix::fs::symlink(&leading_out, &chained).unwrap();
    assert_eq!(reads(&granted, &chained, false), Outcome::Refused);
    if bailey::backend::probe::landlock_abi().is_some() {
        let around = outside.join("../granted");
        assert_eq!(reads(&around, &outside, false), Outcome::Done);
    }
    assert_eq!(
        reads(&granted, &dir.path().join("elsewhere"), false),
        Outcome::Done
    );
}

#[test]
fn a_relative_path_is_taken_from_the_callers_directory() {
    let mut confinement = tolerant(confinement());
    confinement.policy.filesystem.push(grant(
        std::env::current_dir().unwrap(),
        Access::READ | Access::WRITE,
    ));
    confinement.policy.denied.push("not-there-yet".into());
    let error = spawn(&confinement, shell("exit 0")).err().unwrap();
    assert!(error.to_string().contains("not-there-yet"), "{error}");
}

#[test]
fn a_read_only_path_in_a_denied_directory_needs_nothing_more() {
    let dir = tempfile::tempdir().unwrap();
    let mut confinement = tolerant(confinement());
    confinement
        .policy
        .filesystem
        .push(grant(dir.path(), Access::READ | Access::WRITE));
    confinement.policy.denied.push(dir.path().into());
    confinement.policy.read_only.push(dir.path().join("kept"));
    let mut run = spawn(&confinement, shell("exit 0")).unwrap();
    assert_eq!(run.wait().unwrap().exit.code, 0);
}

#[test]
fn a_read_only_path_takes_write_from_the_grants_it_covers() {
    if bailey::backend::probe::landlock_abi().is_none() {
        return;
    }
    let dir = tempfile::tempdir().unwrap();
    let mut confinement = tolerant(confinement());
    confinement
        .policy
        .filesystem
        .push(grant(dir.path(), Access::READ | Access::WRITE));
    confinement.policy.read_only.push(dir.path().into());
    let mut target = shell("echo x > made");
    target.cwd = Some(dir.path().into());
    let mut run = spawn(&confinement, target).unwrap();
    assert_ne!(run.wait().unwrap().exit.code, 0);
    assert!(!dir.path().join("made").exists());
}

#[test]
fn a_rule_that_could_not_hold_as_written_is_refused() {
    let mut any_port = confinement();
    any_port.policy.network.egress = Egress::Allow(vec![EgressRule {
        host: Destination::Any,
        port: None,
        protocol: Protocol::Tcp,
    }]);
    assert!(refusal(&any_port, shell("exit 0")).contains("by port"));

    let mut names = confinement();
    names.policy.network.dns = DnsSetting::Allow;
    assert!(refusal(&names, shell("exit 0")).contains("private network"));

    let mut target = shell("exit 0");
    let null = fs::File::open("/dev/null").unwrap();
    target.descriptors.push((i32::MAX, null.into()));
    assert!(refusal(&confinement(), target).contains("number of its own"));

    let mut address_space = confinement();
    address_space.policy.resources.address_space_bytes = Some(1 << 30);
    assert!(refusal(&address_space, shell("exit 0")).contains("address space"));

    for (user, group) in [(u32::MAX, 1), (1, u32::MAX)] {
        let mut target = shell("exit 0");
        target.identity = Some(Identity {
            user,
            group,
            groups: Vec::new(),
        });
        assert!(refusal(&confinement(), target).contains("not a user or group id"));
    }
}

#[test]
fn a_caller_can_name_the_identity_it_has() {
    let mut target = shell("id -u");
    let mut groups = vec![0; 256];
    let count = unsafe { libc::getgroups(256, groups.as_mut_ptr()) };
    groups.truncate(count as usize);
    target.identity = Some(Identity {
        user: unsafe { libc::getuid() },
        group: unsafe { libc::getgid() },
        groups,
    });
    let output = piped(&mut target);
    spawn(&tolerant(confinement()), target)
        .unwrap()
        .wait()
        .unwrap();
    let own = unsafe { libc::getuid() };
    assert_eq!(read_all(output), format!("{own}\n"));
}

#[test]
fn limits_that_need_no_cgroup_are_set() {
    let mut confinement = tolerant(confinement());
    confinement.policy.resources.file_bytes = Some(1 << 20);
    confinement.policy.resources.open_files = Some(32);
    let mut target = Target::new("/bin/cat");
    target.args = vec!["/proc/self/limits".into()];
    let output = piped(&mut target);
    let mut run = spawn(&confinement, target).unwrap();
    let said = read_all(output);
    run.wait().unwrap();
    assert!(run.report().is_enforced(Restriction::ResourceLimits));
    let limit = |name: &str| {
        let line = said.lines().find_map(|line| line.strip_prefix(name));
        line.unwrap().split_whitespace().next().unwrap().to_owned()
    };
    assert_eq!(limit("Max file size"), "1048576");
    assert_eq!(limit("Max open files"), "32");
    assert_eq!(limit("Max core file size"), "0");
}

#[test]
fn the_callers_signal_state_does_not_reach_the_target() {
    let (_, said, status) = in_child(|| {
        unsafe {
            libc::signal(libc::SIGTERM, libc::SIG_IGN);
            let mut set: libc::sigset_t = std::mem::zeroed();
            libc::sigaddset(&mut set, libc::SIGUSR1);
            libc::sigprocmask(libc::SIG_BLOCK, &set, std::ptr::null_mut());
        }
        let mut target = Target::new("/bin/cat");
        target.args = vec!["/proc/self/status".into()];
        let output = piped(&mut target);
        spawn(&tolerant(confinement()), target)
            .unwrap()
            .wait()
            .unwrap();
        say(&read_all(output));
    });
    assert_eq!(status, 0, "{said}");
    for field in ["SigBlk", "SigIgn"] {
        assert_eq!(status_field(&said, field), "0000000000000000", "{field}");
    }
}

#[test]
fn no_private_home_is_made() {
    let dir = tempfile::tempdir().unwrap();
    let ran = alone(|command| {
        for name in ["HOME", "XDG_DATA_HOME", "XDG_RUNTIME_DIR"] {
            command.env(name, dir.path());
        }
    });
    if ran.is_some() {
        assert_eq!(fs::read_dir(dir.path()).unwrap().count(), 0);
        return;
    }
    spawn(&tolerant(confinement()), shell("exit 0"))
        .unwrap()
        .wait()
        .unwrap();
}

#[test]
fn a_ruleset_that_cannot_be_installed_loses_all_it_carries() {
    use landlock::{ABI, Access as _, AccessFs, Ruleset, RulesetAttr};

    if bailey::backend::probe::landlock_abi().is_none_or(|abi| abi < 6) {
        return;
    }
    let mut confinement = confinement();
    confinement.allow_degraded = vec![
        Restriction::LandlockFilesystem,
        Restriction::LandlockNetwork,
        Restriction::OtherProtocols,
        Restriction::BoundingSet,
    ];
    let (_, said, status) = in_child(|| {
        unsafe { libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) };
        for _ in 0..16 {
            Ruleset::default()
                .handle_access(AccessFs::from_all(ABI::V1) & AccessFs::MakeBlock)
                .unwrap()
                .create()
                .unwrap()
                .restrict_self()
                .unwrap();
        }
        match spawn(&confinement, shell("exit 0")) {
            Err(Error::Degraded(lost)) => say(&format!("{lost:?}")),
            _ => say("started"),
        }
    });
    assert_eq!(status, 0, "{said}");
    assert!(said.contains("LandlockScoping"), "{said}");
    assert!(said.contains("Argument list too long"), "{said}");
}
