//! The container engines of the host stay out of reach.
mod common;

use std::fs;
use std::os::unix::fs::{PermissionsExt, symlink};
use std::os::unix::net::UnixListener;
use std::path::PathBuf;
use std::process::{Command, Output, Stdio};

/// A home and a runtime directory with the sockets of two engines.
struct Host {
    dir: tempfile::TempDir,
    _engines: [UnixListener; 2],
}

impl Host {
    fn new() -> Self {
        let dir = tempfile::tempdir().unwrap();
        for made in ["home/.docker/run", "home/work", "run/podman"] {
            fs::create_dir_all(dir.path().join(made)).unwrap();
        }
        let private = fs::Permissions::from_mode(0o700);
        fs::set_permissions(dir.path().join("run"), private).unwrap();
        fs::write(dir.path().join("home/.docker/config.json"), "{}\n").unwrap();
        let listen = |at| UnixListener::bind(dir.path().join(at)).unwrap();
        let engines = [
            listen("home/.docker/run/docker.sock"),
            listen("run/podman/podman.sock"),
        ];
        Self {
            dir,
            _engines: engines,
        }
    }

    fn path(&self, name: &str) -> PathBuf {
        self.dir.path().join(name)
    }

    fn run(&self, args: &[&str]) -> Output {
        Command::new(env!("CARGO_BIN_EXE_bailey"))
            .current_dir(self.path("home/work"))
            .env("HOME", self.path("home"))
            .env("XDG_RUNTIME_DIR", self.path("run"))
            .env("XDG_CONFIG_HOME", self.path("config"))
            .env("XDG_DATA_HOME", self.path("data"))
            .env("XDG_STATE_HOME", self.path("state"))
            .stdin(Stdio::null())
            .args(args)
            .output()
            .unwrap()
    }
}

#[test]
fn a_grant_of_an_engine_is_refused_by_every_command() {
    let host = Host::new();
    symlink(host.path("run/podman"), host.path("home/work/link")).unwrap();
    let configs = [
        "[filesystem]\nconnect = [\"${XDG_RUNTIME_DIR}/podman/podman.sock\"]\n",
        "[filesystem]\nread = [\"/var/run/docker.sock\"]\n",
        "[filesystem]\nwrite = [\"~/.docker/run\"]\n",
        "[filesystem]\nread = [\"~/work/link/podman.sock\"]\n",
        "[[socket]]\nhost = \"${XDG_RUNTIME_DIR}/podman/podman.sock\"\nat = \"/run/engine.sock\"\n",
    ];
    for config in configs {
        fs::write(host.path("home/work/policy.toml"), config).unwrap();
        for command in ["run", "show", "audit"] {
            let output = host.run(&[command, "-c", "policy.toml", "/bin/true"]);
            let said = String::from_utf8_lossy(&output.stderr);
            assert!(!output.status.success(), "{command} {config}: {said}");
            assert!(
                said.contains("container engine"),
                "{command} {config}: {said}"
            );
        }
    }
}

#[test]
fn an_engine_in_a_granted_directory_is_covered() {
    if !bailey::backend::isolation::available() {
        common::skip("needs user namespaces");
        return;
    }
    let host = Host::new();
    let home = host.path("home");
    let run = host.path("run");
    let script = "cat \"$1/.docker/config.json\"; \
                  for socket in \"$1/.docker/run/docker.sock\" \"$2/podman/podman.sock\"; do \
                  test -e \"$socket\" || echo gone; done";
    let (home, run) = (home.to_str().unwrap(), run.to_str().unwrap());
    let grants = [
        "--allow-read",
        home,
        "--allow-read",
        run,
        "--allow-write",
        run,
    ];
    let program = ["/bin/sh", "-c", script, "sh", home, run];
    let output = host.run(&[&["run"], &grants[..], &program[..]].concat());
    let said = String::from_utf8_lossy(&output.stderr);
    assert_eq!(output.stdout, b"{}\ngone\ngone\n", "{said}");
}

#[test]
fn an_engine_that_cannot_be_covered_refuses_the_run() {
    let host = Host::new();
    let mediated = bailey::backend::probe::landlock_abi().is_some_and(|abi| abi >= 9);
    for (flag, refused) in [("--allow-read", !mediated), ("--allow-connect", true)] {
        let args = ["run", "--no-isolate", flag, "../.docker", "/bin/true"];
        let output = host.run(&args);
        let said = String::from_utf8_lossy(&output.stderr);
        assert_eq!(output.status.success(), !refused, "{flag}: {said}");
        assert_eq!(said.contains("container engine"), refused, "{flag}: {said}");
    }
}

/// An engine shared by a group is often in a directory that only root writes.
#[test]
fn a_socket_in_a_closed_directory_refuses_the_run() {
    let host = Host::new();
    let engine = host.path("home/.docker/run");
    for mode in [0o555, 0o111] {
        fs::set_permissions(&engine, fs::Permissions::from_mode(mode)).unwrap();
        let args = ["run", "--no-isolate", "--allow-connect", "../.docker"];
        let output = host.run(&[&args[..], &["/bin/true"]].concat());
        let said = String::from_utf8_lossy(&output.stderr);
        assert_eq!(output.status.code(), Some(125), "{mode:o}: {said}");
        assert!(said.contains("container engine"), "{mode:o}: {said}");
    }
    fs::set_permissions(&engine, fs::Permissions::from_mode(0o755)).unwrap();
}
