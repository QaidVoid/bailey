//! Helpers for the tests of the embedding surface.
#![allow(dead_code)]

use std::fs::File;
use std::io::{self, Read, Write};
use std::os::fd::OwnedFd;
use std::path::Path;
use std::process::{Command, Output};
use std::time::{Duration, Instant};

use bailey::embed::{Confinement, Restriction, Target};
use bailey::policy::{Access, FsRule, Policy};

pub fn grant(path: impl AsRef<Path>, access: Access) -> FsRule {
    FsRule {
        path: path.as_ref().to_path_buf(),
        access,
        at: None,
    }
}

/// A confinement in which a system program runs, without network.
pub fn confinement() -> Confinement {
    let mut policy = Policy::default();
    for path in ["/usr", "/bin", "/sbin", "/lib", "/lib64", "/proc"] {
        policy
            .filesystem
            .push(grant(path, Access::READ | Access::EXECUTE));
    }
    policy
        .filesystem
        .push(grant("/dev/null", Access::READ | Access::WRITE));
    Confinement {
        policy,
        ..Confinement::default()
    }
}

/// Allow what this kernel's Landlock lacks, so that a test of something else
/// runs on it.
pub fn tolerant_of_landlock(mut confinement: Confinement) -> Confinement {
    confinement.allow_degraded.extend([
        Restriction::LandlockFilesystem,
        Restriction::LandlockNetwork,
        Restriction::LandlockScoping,
    ]);
    confinement
}

/// Allow in addition what needs a user namespace, on a host that gives none.
pub fn tolerant(confinement: Confinement) -> Confinement {
    let mut confinement = tolerant_of_landlock(confinement);
    if !bailey::backend::isolation::available() {
        confinement
            .allow_degraded
            .extend([Restriction::OtherProtocols, Restriction::BoundingSet]);
    }
    confinement
}

pub fn shell(script: &str) -> Target {
    let mut target = Target::new("/bin/sh");
    target.args = vec!["-c".into(), script.into()];
    target.env = vec![("PATH".into(), "/usr/bin:/bin".into())];
    target
}

/// Give `target` a pipe as its standard output and error, returning the end to
/// read once it has started.
pub fn piped(target: &mut Target) -> File {
    let (read, write) = io::pipe().unwrap();
    target
        .descriptors
        .push((1, write.try_clone().unwrap().into()));
    target.descriptors.push((2, write.into()));
    File::from(OwnedFd::from(read))
}

pub fn read_all(mut file: File) -> String {
    let mut text = String::new();
    file.read_to_string(&mut text).unwrap();
    text
}

/// The value of `field` in the text of a `/proc/<pid>/status`.
pub fn status_field<'a>(status: &'a str, field: &str) -> &'a str {
    status
        .lines()
        .find_map(|line| line.strip_prefix(field)?.strip_prefix(':'))
        .unwrap_or_else(|| panic!("no {field} in {status}"))
        .trim()
}

/// Run `body` in a forked child, which has one thread, with a pipe as its
/// standard output and error. Returns what was written there and how the child
/// ended.
pub fn in_child(body: impl FnOnce()) -> (u32, String, i32) {
    let (read, write) = io::pipe().unwrap();
    let pid = unsafe { libc::fork() };
    assert!(pid >= 0);
    if pid == 0 {
        use std::os::fd::AsRawFd;
        unsafe {
            libc::dup2(write.as_raw_fd(), 1);
            libc::dup2(write.as_raw_fd(), 2);
        }
        drop((read, write));
        let ended = std::panic::catch_unwind(std::panic::AssertUnwindSafe(body));
        unsafe { libc::_exit(i32::from(ended.is_err())) };
    }
    drop(write);
    let said = read_all(File::from(OwnedFd::from(read)));
    let mut status = 0;
    assert_eq!(unsafe { libc::waitpid(pid, &mut status, 0) }, pid);
    (pid as u32, said, status)
}

/// Run the calling test again in a process of its own, which `prepare` sets up,
/// and return what it wrote. Returns `None` in that process.
///
/// This is for a test that needs an environment of its own, which a child
/// forked beside other threads cannot safely change, or that has to see what
/// the test harness would keep.
pub fn alone(prepare: impl FnOnce(&mut Command)) -> Option<Output> {
    const ALONE: &str = "BAILEY_TEST_ALONE";
    if std::env::var_os(ALONE).is_some() {
        return None;
    }
    let mut command = Command::new(std::env::current_exe().unwrap());
    command
        .args(["--exact", std::thread::current().name().unwrap()])
        .arg("--nocapture")
        .env(ALONE, "1");
    prepare(&mut command);
    let output = command.output().unwrap();
    assert!(output.status.success(), "{output:?}");
    Some(output)
}

/// Write to this process's own standard error, past the test harness.
pub fn say(text: &str) {
    use std::os::fd::FromRawFd;

    let mut stderr = std::mem::ManuallyDrop::new(unsafe { File::from_raw_fd(2) });
    writeln!(stderr, "{text}").unwrap();
}

pub fn wait_until(what: &str, check: impl Fn() -> bool) {
    let deadline = Instant::now() + Duration::from_secs(10);
    while !check() {
        assert!(Instant::now() < deadline, "timed out waiting until {what}");
        std::thread::sleep(Duration::from_millis(10));
    }
}
