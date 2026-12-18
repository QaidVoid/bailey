//! Tests for the embedding surface that take a root caller.
//!
//! They change identities, network namespaces and cgroups under
//! `/sys/fs/cgroup`, so they are ignored unless asked for. The kernel matrix
//! runs them as root in its guests:
//!
//! ```sh
//! cargo test --test embed_root -- --ignored
//! ```
#[path = "common/embedding.rs"]
mod embedding;

use std::fs;
use std::io::{self, BufRead, BufReader};
use std::os::fd::{AsFd, BorrowedFd};
use std::os::unix::fs::{PermissionsExt, chown, symlink};
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::Command;

use bailey::embed::{
    Capability, Error, Identity, InPlaceError, Restriction, SyscallGroup, Target, confine_in_place,
    spawn,
};
use bailey::policy::{Access, DeviceRule, ResourceLimits};
use embedding::*;

const SETS: [&str; 5] = ["CapPrm", "CapEff", "CapInh", "CapAmb", "CapBnd"];

fn identity(user: u32, groups: &[u32]) -> Option<Identity> {
    Some(Identity {
        user,
        group: user,
        groups: groups.to_vec(),
    })
}

fn python(script: &str) -> Target {
    let mut target = Target::new("/usr/bin/python3");
    target.args = vec!["-c".into(), script.into()];
    target
}

/// A directory every user can enter.
fn open_dir() -> tempfile::TempDir {
    let dir = tempfile::tempdir().unwrap();
    fs::set_permissions(dir.path(), fs::Permissions::from_mode(0o755)).unwrap();
    dir
}

/// A cgroup of one test, removed after it.
struct Cgroup(PathBuf);

impl Cgroup {
    fn new(name: &str) -> Self {
        let root = Path::new("/sys/fs/cgroup");
        fs::write(root.join("cgroup.subtree_control"), "+pids +memory").unwrap();
        let path = root.join(format!("bailey-test-{}-{name}", std::process::id()));
        fs::create_dir(&path).unwrap();
        Self(path)
    }

    fn read(&self, file: &str) -> String {
        fs::read_to_string(self.0.join(file)).unwrap()
    }
}

impl Drop for Cgroup {
    fn drop(&mut self) {
        let _ = fs::write(self.0.join("cgroup.kill"), "1");
        wait_until("the cgroup is empty", || {
            self.read("cgroup.procs").is_empty()
        });
        let _ = fs::remove_dir(&self.0);
    }
}

fn has_children() -> bool {
    let reaped = unsafe { libc::waitpid(-1, std::ptr::null_mut(), libc::WNOHANG) };
    reaped != -1 || io::Error::last_os_error().raw_os_error() != Some(libc::ECHILD)
}

/// Take every capability but those in `kept` out of the effective set.
fn lower_effective(kept: u64) {
    #[repr(C)]
    struct Header(u32, i32);
    let header = Header(0x2008_0522, 0);
    let mut sets = [[0u32; 3]; 2];
    unsafe {
        assert_eq!(
            libc::syscall(libc::SYS_capget, &header, sets.as_mut_ptr()),
            0
        );
        sets[0][0] &= kept as u32;
        sets[1][0] &= (kept >> 32) as u32;
        assert_eq!(libc::syscall(libc::SYS_capset, &header, sets.as_ptr()), 0);
    }
}

#[test]
#[ignore = "only root can change identity"]
fn a_service_runs_as_its_account_and_no_other_group() {
    let dir = open_dir();
    for group in [50, 60] {
        let file = dir.path().join(group.to_string());
        fs::write(&file, format!("of group {group}\n")).unwrap();
        chown(&file, Some(0), Some(group)).unwrap();
        fs::set_permissions(&file, fs::Permissions::from_mode(0o640)).unwrap();
    }
    let mut confinement = tolerant(confinement());
    confinement
        .policy
        .filesystem
        .push(grant(dir.path(), Access::READ));
    let (_, said, status) = in_child(|| {
        assert_eq!(unsafe { libc::setgroups(1, [60].as_ptr()) }, 0);
        let mut target = shell("cat /proc/self/status 50; cat 60 || echo refused");
        target.cwd = Some(dir.path().to_path_buf());
        target.identity = identity(1001, &[50]);
        let output = piped(&mut target);
        let mut run = spawn(&confinement, target).unwrap();
        say(&read_all(output));
        run.wait().unwrap();
        assert!(run.report().is_enforced(Restriction::BoundingSet));
    });
    assert_eq!(status, 0, "{said}");
    assert_eq!(status_field(&said, "Uid"), "1001\t1001\t1001\t1001");
    assert_eq!(status_field(&said, "Gid"), "1001\t1001\t1001\t1001");
    assert_eq!(status_field(&said, "Groups"), "50");
    for set in SETS {
        assert_eq!(status_field(&said, set), "0000000000000000", "{set}");
    }
    assert!(said.contains("of group 50"), "{said}");
    assert!(!said.contains("of group 60"), "{said}");
    assert!(said.contains("refused"), "{said}");
}

#[test]
#[ignore = "only root can be refused for naming no identity"]
fn a_root_caller_has_to_name_an_identity() {
    let cgroup = Cgroup::new("no-identity");
    let mut confinement = tolerant(confinement());
    confinement.policy.resources.pids_max = Some(16);
    confinement.cgroup = Some(cgroup.0.clone());
    let (_, said, status) = in_child(|| {
        let before = fs::read_to_string("/proc/self/status").unwrap();
        for in_place in [false, true] {
            let error = if in_place {
                match confine_in_place(&confinement, shell("exit 0")) {
                    Err(InPlaceError::Unchanged(error)) => error,
                    _ => panic!("the process was changed"),
                }
            } else {
                spawn(&confinement, shell("exit 0")).err().unwrap()
            };
            assert!(matches!(error, Error::Refused(_)), "{error}");
            assert!(error.to_string().contains("identity"), "{error}");
        }
        assert!(!has_children());
        let after = fs::read_to_string("/proc/self/status").unwrap();
        for field in SETS.iter().chain(&["Uid", "Gid", "NoNewPrivs", "Seccomp"]) {
            assert_eq!(status_field(&before, field), status_field(&after, field));
        }
    });
    assert_eq!(status, 0, "{said}");
    assert_eq!(cgroup.read("pids.max"), "max\n");
}

#[test]
#[ignore = "only root can be refused by the command line"]
fn the_command_line_still_refuses_root() {
    let run = Command::new(env!("CARGO_BIN_EXE_bailey"))
        .args(["run", "--", "/bin/true"])
        .output()
        .unwrap();
    assert!(!run.status.success());
    let said = String::from_utf8_lossy(&run.stderr);
    assert!(said.contains("uid 0"), "{said}");
}

#[test]
#[ignore = "only root can run a target as root"]
fn a_target_named_root_has_no_capability_and_is_reported() {
    let mut target = shell("cat /proc/self/status; cat /etc/shadow > /dev/null || echo refused");
    target.identity = identity(0, &[]);
    let output = piped(&mut target);
    let mut run = spawn(&tolerant(confinement()), target).unwrap();
    let said = read_all(output);
    run.wait().unwrap();
    assert_eq!(status_field(&said, "Uid"), "0\t0\t0\t0");
    for set in SETS {
        assert_eq!(status_field(&said, set), "0000000000000000", "{set}");
    }
    if run.report().is_enforced(Restriction::LandlockFilesystem) {
        assert!(said.contains("refused"), "{said}");
    }
    assert!(
        run.report()
            .notes()
            .any(|note| note.contains("runs as root"))
    );
}

#[test]
#[ignore = "only root can hand out capabilities"]
fn a_network_service_keeps_what_it_names() {
    let dir = open_dir();
    let file = dir.path().join("of-root");
    fs::write(&file, "").unwrap();
    let mut confinement = tolerant(confinement());
    confinement
        .policy
        .filesystem
        .push(grant(dir.path(), Access::READ | Access::WRITE));
    let mut target = python(&format!(
        "import ctypes, fcntl, os, socket, struct\n\
         print(open('/proc/self/status').read())\n\
         print('securebits', ctypes.CDLL(None).prctl(27, 0, 0, 0, 0))\n\
         raw = socket.socket(socket.AF_INET, socket.SOCK_RAW, 1)\n\
         fcntl.ioctl(raw, 0x8922, struct.pack('16si20x', b'lo', 1400))\n\
         print('configured')\n\
         try: os.chown({file:?}, 1002, 1002)\n\
         except PermissionError: print('refused')"
    ));
    target.identity = identity(1002, &[]);
    target.capabilities = vec![Capability::NetAdmin, Capability::NetRaw];
    let output = piped(&mut target);
    let mut run = spawn(&confinement, target).unwrap();
    let said = read_all(output);
    run.wait().unwrap();
    for set in SETS {
        assert_eq!(status_field(&said, set), "0000000000003000", "{set}");
    }
    assert_eq!(status_field(&said, "NoNewPrivs"), "1");
    assert!(said.contains(&format!("securebits {}\n", 0xef)), "{said}");
    assert!(said.contains("configured\nrefused"), "{said}");
}

#[test]
#[ignore = "only root can make a program setuid root"]
fn a_setuid_program_gains_nothing() {
    let dir = tempfile::tempdir_in(env!("CARGO_TARGET_TMPDIR")).unwrap();
    fs::set_permissions(dir.path(), fs::Permissions::from_mode(0o755)).unwrap();
    let program = dir.path().join("cat");
    let copied = Command::new("cp")
        .arg("/usr/bin/cat")
        .arg(&program)
        .status()
        .unwrap();
    assert!(copied.success());
    fs::set_permissions(&program, fs::Permissions::from_mode(0o4755)).unwrap();
    let unconfined = Command::new(&program)
        .arg("/proc/self/status")
        .uid(1001)
        .gid(1001)
        .output()
        .unwrap();
    let unconfined = String::from_utf8(unconfined.stdout).unwrap();
    assert_eq!(status_field(&unconfined, "Uid"), "1001\t0\t0\t0");

    let mut confinement = tolerant(confinement());
    confinement
        .policy
        .filesystem
        .push(grant(dir.path(), Access::READ | Access::EXECUTE));
    let mut target = Target::new(&program);
    target.args = vec!["/proc/self/status".into()];
    target.identity = identity(1001, &[]);
    let output = piped(&mut target);
    spawn(&confinement, target).unwrap().wait().unwrap();
    let said = read_all(output);
    assert_eq!(status_field(&said, "Uid"), "1001\t1001\t1001\t1001");
    assert_eq!(status_field(&said, "CapPrm"), "0000000000000000");
}

#[test]
#[ignore = "only root can own a cgroup"]
fn a_service_and_its_children_stay_in_the_callers_cgroup() {
    let cgroup = Cgroup::new("joined");
    let mut confinement = tolerant(confinement());
    confinement.policy.resources.pids_max = Some(64);
    confinement.cgroup = Some(cgroup.0.clone());
    confinement
        .policy
        .filesystem
        .push(grant("/sys/fs/cgroup", Access::READ | Access::WRITE));
    let mut target = shell(
        "echo 0 > /sys/fs/cgroup/cgroup.procs || echo refused; \
         cat /proc/self/cgroup; sleep 60 & exec sleep 60",
    );
    target.identity = identity(1001, &[]);
    let output = piped(&mut target);
    let mut run = spawn(&confinement, target).unwrap();
    let name = cgroup.0.file_name().unwrap().to_str().unwrap();
    let mut refused = false;
    for line in BufReader::new(output).lines() {
        let line = line.unwrap();
        refused |= line == "refused";
        if line.ends_with(name) {
            break;
        }
    }
    assert!(refused);
    wait_until("both processes are members", || {
        cgroup.read("cgroup.procs").lines().count() == 2
    });
    assert!(
        cgroup
            .read("cgroup.procs")
            .lines()
            .any(|pid| pid == run.pid().to_string())
    );
    assert_eq!(cgroup.read("pids.max"), "64\n");
    assert!(run.report().is_enforced(Restriction::ResourceLimits));
    run.kill().unwrap();
    run.wait().unwrap();
    drop(run);
    assert!(cgroup.0.is_dir());
}

#[test]
#[ignore = "only root can own a cgroup"]
fn a_kill_reaches_a_child_in_a_session_of_its_own() {
    let cgroup = Cgroup::new("killed");
    let mut confinement = tolerant(confinement());
    confinement.cgroup = Some(cgroup.0.clone());
    let mut target = shell("setsid sleep 60 & exec sleep 60");
    target.identity = identity(1001, &[]);
    let mut run = spawn(&confinement, target).unwrap();
    wait_until("both processes are members", || {
        cgroup.read("cgroup.procs").lines().count() == 2
    });
    run.kill().unwrap();
    assert_eq!(run.wait().unwrap().exit.signal, Some(libc::SIGKILL));
    wait_until("the cgroup is empty", || {
        cgroup.read("cgroup.procs").is_empty()
    });
    assert!(cgroup.0.is_dir());
}

#[test]
#[ignore = "only root can own a cgroup"]
fn a_link_to_a_cgroup_is_refused() {
    let cgroup = Cgroup::new("linked");
    let dir = open_dir();
    let link = dir.path().join("cgroup");
    symlink(&cgroup.0, &link).unwrap();
    for name in ["cgroup", "cgroup/", "cgroup/."] {
        let mut confinement = tolerant(confinement());
        confinement.policy.resources.pids_max = Some(16);
        confinement.cgroup = Some(dir.path().join(name));
        let mut target = shell("exit 0");
        target.identity = identity(1001, &[]);
        let error = spawn(&confinement, target).err().unwrap().to_string();
        assert!(error.contains("use the cgroup"), "{error}");
    }
    assert_eq!(cgroup.read("pids.max"), "max\n");
}

#[test]
#[ignore = "only root can make a network namespace without a user namespace"]
fn a_target_without_network_cannot_send_a_datagram() {
    let mut target = python(
        "import os, socket\n\
         print(os.readlink('/proc/self/ns/user'), os.readlink('/proc/self/ns/net'))\n\
         try: socket.socket(socket.AF_INET, socket.SOCK_DGRAM).sendto(b'x', ('192.0.2.1', 9))\n\
         except OSError as error: print(error)",
    );
    target.identity = identity(1001, &[]);
    let output = piped(&mut target);
    let mut run = spawn(&tolerant(confinement()), target).unwrap();
    let said = read_all(output);
    run.wait().unwrap();
    let own = |kind: &str| {
        let link = fs::read_link(format!("/proc/self/ns/{kind}")).unwrap();
        link.to_str().unwrap().to_owned()
    };
    assert!(said.contains(&own("user")), "{said}");
    assert!(!said.contains(&own("net")), "{said}");
    assert!(said.contains("Network is unreachable"), "{said}");
    assert!(run.report().is_enforced(Restriction::OtherProtocols));
}

#[test]
#[ignore = "only root has CAP_SYS_ADMIN to lack"]
fn a_network_namespace_that_cannot_be_made_fails_the_spawn() {
    let dir = open_dir();
    let mut confinement = tolerant(confinement());
    confinement
        .policy
        .filesystem
        .push(grant(dir.path(), Access::WRITE));
    fs::set_permissions(dir.path(), fs::Permissions::from_mode(0o777)).unwrap();
    let started = dir.path().join("started");
    let (_, said, status) = in_child(|| {
        lower_effective(!(1 << Capability::SysAdmin as u8));
        let mut target = shell(&format!("touch {}", started.display()));
        target.identity = identity(1001, &[]);
        match spawn(&confinement, target) {
            Err(Error::Degraded(lost)) => {
                let lost: Vec<Restriction> = lost.into_iter().map(|(lost, _)| lost).collect();
                assert_eq!(lost, [Restriction::OtherProtocols]);
            }
            _ => panic!("the missing namespace went unnoticed"),
        }
        assert!(!has_children());

        let mut allowing = confinement.clone();
        allowing.allow_degraded.push(Restriction::OtherProtocols);
        let mut target = shell("exit 0");
        target.identity = identity(1001, &[]);
        let mut run = spawn(&allowing, target).unwrap();
        run.wait().unwrap();
        let tcp = bailey::backend::probe::landlock_abi().is_some_and(|abi| abi >= 4);
        assert_eq!(run.report().is_enforced(Restriction::LandlockNetwork), tcp);
        assert!(run.report().notes().any(|note| note.contains("shares")));
    });
    assert_eq!(status, 0, "{said}");
    assert!(!started.exists());
}

#[test]
#[ignore = "only root can own a cgroup"]
fn every_kind_of_rule_holds_together() {
    let cgroup = Cgroup::new("together");
    let mut confinement = tolerant(confinement());
    confinement.policy.devices.push(DeviceRule {
        path: "/dev/zero".into(),
        access: Access::READ,
    });
    confinement.policy.network.bind_ports.push(8080);
    confinement.policy.resources = ResourceLimits {
        pids_max: Some(16),
        ..ResourceLimits::default()
    };
    confinement.syscall_groups.push(SyscallGroup::MemoryFiles);
    confinement.cgroup = Some(cgroup.0.clone());
    confinement.allow_degraded.push(Restriction::OtherProtocols);
    let mut target = python(
        "import os, signal, socket\n\
         print('read', open('/dev/zero', 'rb').read(1))\n\
         socket.socket().bind(('127.0.0.1', 8080)); print('bound')\n\
         try: socket.socket().bind(('127.0.0.1', 8081)); print('unlisted port bound')\n\
         except PermissionError: print('unlisted port refused')\n\
         os.memfd_create('x'); print('made')\n\
         children = []\n\
         try:\n\
         \x20 while len(children) < 40:\n\
         \x20   child = os.fork()\n\
         \x20   if child == 0: signal.pause()\n\
         \x20   children.append(child)\n\
         except BlockingIOError: print('forked', len(children))\n\
         for child in children: os.kill(child, 9)",
    );
    target.identity = identity(1001, &[]);
    let output = piped(&mut target);
    let mut run = spawn(&confinement, target).unwrap();
    let tcp = bailey::backend::probe::landlock_abi().is_some_and(|abi| abi >= 4);
    assert_eq!(run.report().is_enforced(Restriction::LandlockNetwork), tcp);
    let unlisted = if tcp { "refused" } else { "bound" };
    assert_eq!(
        read_all(output),
        format!("read b'\\x00'\nbound\nunlisted port {unlisted}\nmade\nforked 15\n"),
        "{:?}",
        run.report()
    );
    run.wait().unwrap();
}

/// This process's own standard output and error, for a target confined in
/// place.
fn keep_output(target: &mut Target) {
    for number in [1, 2] {
        let own = unsafe { BorrowedFd::borrow_raw(number) };
        target
            .descriptors
            .push((number, own.as_fd().try_clone_to_owned().unwrap()));
    }
}

#[test]
#[ignore = "only root can hand out capabilities"]
fn a_service_confined_in_place_keeps_its_pid_and_capability() {
    let confinement = tolerant(confinement());
    let (pid, said, status) = in_child(|| {
        let mut target = shell("echo \"pid $$\"; cat /proc/self/status; exit 7");
        target.identity = identity(1002, &[]);
        target.capabilities = vec![Capability::NetAdmin];
        keep_output(&mut target);
        let error = confine_in_place(&confinement, target).unwrap().exec();
        say(&format!("not executed: {error}"));
    });
    assert_eq!(libc::WEXITSTATUS(status), 7, "{said}");
    assert!(said.contains(&format!("pid {pid}\n")), "{said}");
    assert_eq!(status_field(&said, "Uid"), "1002\t1002\t1002\t1002");
    for set in SETS {
        assert_eq!(status_field(&said, set), "0000000000001000", "{set}");
    }
    assert_eq!(status_field(&said, "NoNewPrivs"), "1");
    assert_eq!(status_field(&said, "Seccomp"), "2");
}

#[test]
#[ignore = "only root can change identity"]
fn a_failure_after_the_identity_change_says_so() {
    let dir = tempfile::tempdir().unwrap();
    fs::set_permissions(dir.path(), fs::Permissions::from_mode(0o700)).unwrap();
    let confinement = tolerant(confinement());
    let (_, said, status) = in_child(|| {
        let mut target = shell("exit 0");
        target.identity = identity(1001, &[]);
        target.cwd = Some(dir.path().to_path_buf());
        match confine_in_place(&confinement, target) {
            Err(InPlaceError::Changed(error)) => say(&format!("changed: {error}")),
            _ => say("not changed"),
        }
        say(&format!("uid {}", unsafe { libc::getuid() }));
    });
    assert_eq!(status, 0, "{said}");
    assert!(said.contains("changed: could not enter"), "{said}");
    assert!(said.contains("uid 1001"), "{said}");
}

#[test]
#[ignore = "only root has another identity to hide behind"]
fn a_caller_with_root_behind_its_effective_uid_has_to_name_an_identity() {
    let (_, said, status) = in_child(|| {
        assert_eq!(unsafe { libc::seteuid(1001) }, 0);
        let error = spawn(&tolerant(confinement()), shell("exit 0"));
        assert!(matches!(error.err().unwrap(), Error::Refused(_)));
    });
    assert_eq!(status, 0, "{said}");
}

#[test]
#[ignore = "only root can change identity"]
fn a_target_runs_as_what_its_caller_has_become() {
    let (_, said, status) = in_child(|| {
        let mut target = shell("exit 0");
        target.identity = identity(1001, &[]);
        spawn(&tolerant(confinement()), target)
            .unwrap()
            .wait()
            .unwrap();
        unsafe {
            assert_eq!(libc::setgroups(0, std::ptr::null()), 0);
            assert_eq!(libc::setresgid(1002, 1002, 1002), 0);
            assert_eq!(libc::setresuid(1002, 1002, 1002), 0);
            libc::prctl(libc::PR_SET_DUMPABLE, 1, 0, 0, 0);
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
    assert_eq!(status_field(&said, "Uid"), "1002\t1002\t1002\t1002");
}

#[test]
#[ignore = "only root can hand out capabilities"]
fn a_directory_is_entered_with_what_the_target_keeps() {
    let dir = open_dir();
    let enter = |owner: u32, user: u32, capabilities: Vec<Capability>| {
        chown(dir.path(), Some(owner), Some(owner)).unwrap();
        fs::set_permissions(dir.path(), fs::Permissions::from_mode(0o700)).unwrap();
        let mut target = shell("exit 0");
        target.identity = identity(user, &[]);
        target.capabilities = capabilities;
        target.cwd = Some(dir.path().to_path_buf());
        spawn(&tolerant(confinement()), target).map(|mut run| run.wait().unwrap().exit.code)
    };
    assert_eq!(enter(0, 1001, vec![Capability::DacReadSearch]).unwrap(), 0);
    assert!(enter(0, 1001, Vec::new()).is_err());
    assert!(enter(1001, 0, Vec::new()).is_err());
}
