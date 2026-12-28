//! Podman works in an environment for containers, and is bound by it.
mod common;

use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::PathBuf;
use std::process::{Command, Output, Stdio};

/// An environment with an image called `base`, which is nothing but links into
/// `/usr`. Its containers get that directory as a volume.
struct Engine {
    dir: tempfile::TempDir,
}

const EVERY_NETWORK: [&str; 3] = [
    "",
    "[network]\negress = \"allow\"\nbroker = \"builtin\"",
    "[network]\negress = \"allow\"\nmode = \"private\"",
];

impl Engine {
    fn new(config: &str) -> Self {
        let dir = tempfile::tempdir().unwrap();
        for private in ["runtime", "home", "proj", "config/bailey"] {
            let path = dir.path().join(private);
            fs::create_dir_all(&path).unwrap();
            fs::set_permissions(&path, fs::Permissions::from_mode(0o700)).unwrap();
        }
        let engine = Self { dir };
        fs::write(engine.path("config/bailey/config.toml"), config).unwrap();
        for made in ["image/usr", "image/tmp", "image/etc"] {
            fs::create_dir_all(engine.path("proj").join(made)).unwrap();
        }
        for name in ["bin", "sbin", "lib", "lib64"] {
            let to = format!("usr/{name}");
            std::os::unix::fs::symlink(to, engine.path("proj/image").join(name)).unwrap();
        }
        fs::write(
            engine.path("proj/image/etc/passwd"),
            "root:x:0:0::/:/bin/sh\napp:x:70:70::/:/bin/sh\n",
        )
        .unwrap();
        for (name, text) in [("file", "host\n"), ("secret", "secret\n")] {
            fs::write(engine.path("proj").join(name), text).unwrap();
        }
        let output = engine.bailey(&["env", "create", "work", "--containers"]);
        assert!(output.status.success(), "{output:?}");
        engine.session("tar -C image -c . | podman import -q - base");
        engine
    }

    fn path(&self, name: &str) -> PathBuf {
        self.dir.path().canonicalize().unwrap().join(name)
    }

    fn command(&self, args: &[&str]) -> Command {
        let mut command = Command::new(env!("CARGO_BIN_EXE_bailey"));
        command
            .current_dir(self.path("proj"))
            .env("HOME", self.path("home"))
            .env("SHELL", "/bin/sh")
            .env("XDG_CONFIG_HOME", self.path("config"))
            .env("XDG_DATA_HOME", self.path("data"))
            .env("XDG_STATE_HOME", self.path("state"))
            .env("XDG_RUNTIME_DIR", self.path("runtime"))
            .stdin(Stdio::null())
            .args(args);
        command
    }

    fn bailey(&self, args: &[&str]) -> Output {
        self.command(args).output().unwrap()
    }

    /// Run `script` in the environment, where `run` starts a container.
    #[track_caller]
    fn session(&self, script: &str) -> String {
        let script = format!("run() {{ podman run -v /usr:/usr:ro \"$@\"; }}\n{script}");
        let output = self.bailey(&[
            "env", "enter", "work", "--quiet", "--", "sh", "-ec", &script,
        ]);
        let said = String::from_utf8_lossy(&output.stderr);
        assert!(output.status.success(), "{script}\n{said}");
        String::from_utf8(output.stdout).unwrap()
    }
}

impl Drop for Engine {
    fn drop(&mut self) {
        self.bailey(&["env", "stop", "work"]);
        self.bailey(&["env", "remove", "--force", "work"]);
    }
}

fn podman() -> bool {
    if !common::environments() {
        return false;
    }
    let doctor = Command::new(env!("CARGO_BIN_EXE_bailey"))
        .arg("doctor")
        .output()
        .unwrap();
    let said = String::from_utf8_lossy(&doctor.stdout).into_owned();
    if !said.contains("containers in environments: available") {
        common::skip("no ids for containers on this host");
        return false;
    }
    if Command::new("podman").arg("--version").output().is_err() {
        common::skip("podman is not installed");
        return false;
    }
    true
}

#[test]
fn an_image_is_built_and_runs_as_several_users() {
    if !podman() {
        return;
    }
    let engine = Engine::new("");
    let said = engine.session(
        "mkdir built\n\
         printf 'FROM base\\nRUN echo made > /made && chown app /made\\nUSER app\\n' > built/Containerfile\n\
         podman build -q -v /usr:/usr:ro -t web built > /dev/null\n\
         run --rm web sh -c 'id -u; stat -c %U /made'\n\
         run --rm base id -u",
    );
    assert_eq!(said, "70\napp\n0\n");
}

/// Podman 4 makes no network without one.
#[test]
fn an_engine_finds_a_var_directory() {
    if !podman() {
        return;
    }
    let engine = Engine::new("");
    assert_eq!(engine.session("test -d /var && echo there"), "there\n");
}

#[test]
fn a_volume_of_the_project_stays_copy_on_write() {
    if !podman() {
        return;
    }
    let engine = Engine::new("");
    let file = engine.path("proj/file");
    engine.session(
        "run --rm -v \"$PWD:/work\" base sh -c 'echo changed > /work/file; chown 70 /work/file'",
    );
    assert_eq!(engine.session("cat file"), "changed\n");
    assert_eq!(fs::read_to_string(&file).unwrap(), "host\n");
    engine.bailey(&["env", "stop", "work"]);
    let applied = engine.bailey(&["env", "apply", "work"]);
    assert!(applied.status.success(), "{applied:?}");
    assert_eq!(fs::read_to_string(&file).unwrap(), "changed\n");
}

#[test]
fn containers_find_each_other_and_publish_to_every_session() {
    if !podman() {
        return;
    }
    for network in EVERY_NETWORK {
        if network.contains("private") && bailey::cli::resolve_helper("pasta").is_err() {
            common::skip_variant("private", "pasta is not installed");
            continue;
        }
        let engine = Engine::new(network);
        engine.session(
            "mkdir served; echo hello > served/index\n\
             podman network create two > /dev/null\n\
             run -d --name web --network two -p 127.0.0.1:8090:80 -v \"$PWD/served:/served\" \
             base python3 -m http.server -d /served 80 > /dev/null",
        );
        let fetch = |from: &str| {
            format!(
                "python3 -c 'import time, urllib.request as r\n\
                 r.install_opener(r.build_opener(r.ProxyHandler({{}})))\n\
                 for left in range(50, -1, -1):\n\
                 \x20try: print(r.urlopen(\"http://{from}/index\").read().decode(), end=\"\"); break\n\
                 \x20except OSError:\n\
                 \x20 if not left: raise\n\
                 \x20 time.sleep(0.1)'"
            )
        };
        let named = engine.session(&format!("run --rm --network two base {}", fetch("web")));
        assert_eq!(named, "hello\n", "{network}");
        let published = engine.session(&fetch("127.0.0.1:8090"));
        assert_eq!(published, "hello\n", "{network}");
    }
}

/// A connection that is refused at once can look made for a moment, so only one
/// with a peer counts.
#[test]
fn a_container_reaches_no_more_than_its_environment() {
    if !podman() {
        return;
    }
    let engine = Engine::new("");
    let secret = engine.path("proj/secret");
    let config = format!("[filesystem]\ndeny = [\"{}\"]\n", secret.display());
    engine.bailey(&["env", "stop", "work"]);
    fs::write(engine.path("config/bailey/config.toml"), config).unwrap();
    let said = engine.session(
        "run --rm -v \"$PWD:/work\" base sh -c 'cat /work/secret' 2> /dev/null || echo closed\n\
         run --rm base python3 -c 'import socket\n\
         try: socket.create_connection((\"192.0.2.1\", 80), 2).getpeername(); print(\"reached\")\n\
         except OSError: print(\"denied\")'",
    );
    assert!(!said.contains("secret"), "{said}");
    assert!(said.ends_with("denied\n"), "{said}");
}
