//! Profiles that are combined, on the command line and in config files.
mod common;

use std::fs;
use std::path::PathBuf;
use std::process::{Command, Output, Stdio};

/// A home with a global config and profiles of its own.
struct User {
    dir: tempfile::TempDir,
}

impl User {
    fn new(config: &str, profiles: &[(&str, &str)]) -> Self {
        let user = Self {
            dir: tempfile::tempdir().unwrap(),
        };
        fs::create_dir_all(user.path("config/bailey/profiles")).unwrap();
        fs::create_dir(user.path("work")).unwrap();
        fs::write(user.path("config/bailey/config.toml"), config).unwrap();
        for (name, text) in profiles {
            let path = user.path(&format!("config/bailey/profiles/{name}.toml"));
            fs::write(path, text).unwrap();
        }
        user
    }

    fn path(&self, name: &str) -> PathBuf {
        self.dir.path().canonicalize().unwrap().join(name)
    }

    fn bailey(&self, args: &[&str]) -> Output {
        Command::new(env!("CARGO_BIN_EXE_bailey"))
            .current_dir(self.path("work"))
            .env("HOME", self.path(""))
            .env("XDG_CONFIG_HOME", self.path("config"))
            .env("XDG_DATA_HOME", self.path("data"))
            .env("XDG_STATE_HOME", self.path("state"))
            .stdin(Stdio::null())
            .args(args)
            .output()
            .unwrap()
    }

    #[track_caller]
    fn shown(&self, args: &[&str]) -> String {
        let output = self.bailey(&[&["show"], args, &["/bin/true"]].concat());
        let said = String::from_utf8_lossy(&output.stderr);
        assert!(output.status.success(), "{args:?}: {said}");
        String::from_utf8(output.stdout).unwrap()
    }
}

/// Each sets the same variable, so that the last to apply can be told.
fn three() -> [(&'static str, &'static str); 3] {
    [
        ("one", "[env]\nset = { LAST = \"one\", ONE = \"1\" }\n"),
        ("two", "[env]\nset = { LAST = \"two\", TWO = \"2\" }\n"),
        (
            "three",
            "[env]\nset = { LAST = \"three\", THREE = \"3\" }\n",
        ),
    ]
}

#[test]
fn profiles_apply_in_order_beneath_the_files() {
    let user = User::new("", &three());
    let script = "echo $LAST $ONE $TWO $THREE";
    let run = ["run", "--no-isolate", "--quiet"];
    let last = |profiles: &[&str]| {
        let args = [&run[..], profiles, &["/bin/sh", "-c", script]].concat();
        String::from_utf8(user.bailey(&args).stdout).unwrap()
    };
    assert_eq!(last(&["-p", "one", "-p", "two"]), "two 1 2\n");
    assert_eq!(last(&["-p", "two", "-p", "one"]), "one 1 2\n");

    fs::write(
        user.path("config/bailey/config.toml"),
        "profiles = [\"two\", \"three\"]\n",
    )
    .unwrap();
    assert_eq!(last(&[]), "three 2 3\n");
    assert_eq!(last(&["-p", "one"]), "one 1 2 3\n");
    assert_eq!(last(&["-p", "one", "-p", "two"]), "two 1 2 3\n");

    fs::write(
        user.path("config/bailey/config.toml"),
        "profiles = [\"two\"]\n[env]\nset = { LAST = \"file\" }\n",
    )
    .unwrap();
    assert_eq!(last(&["-p", "one"]), "file 1 2\n");
}

#[test]
fn show_names_every_profile_once() {
    let user = User::new("profiles = [\"one\", \"two\"]\n", &three());
    let base = |args: &[&str]| user.shown(args).lines().next().unwrap().to_owned();
    assert_eq!(base(&[]), "profile base: one, two");
    let args = ["-p", "one", "-p", "ai-agent", "-p", "one"];
    assert_eq!(base(&args), "profile base: two, one, ai-agent");
    let plain = User::new("", &[]);
    assert_eq!(
        plain.shown(&[]).lines().next(),
        Some("profile base: untrusted")
    );
}

#[test]
fn a_profile_that_cannot_be_used_starts_nothing() {
    let nested = ("nested", "profiles = [\"one\"]\n");
    let user = User::new("", &[nested, ("one", "")]);
    for (args, said) in [
        (
            &["run", "-p", "one", "-p", "gone", "/bin/echo", "ran"][..],
            "unknown profile `gone`",
        ),
        (
            &["audit", "-p", "gone", "-p", "one", "/bin/echo", "ran"],
            "unknown profile `gone`",
        ),
        (
            &["run", "-p", "nested", "/bin/echo", "ran"],
            "a profile cannot name other profiles",
        ),
    ] {
        let output = user.bailey(args);
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert_eq!(output.status.code(), Some(125), "{args:?}: {stderr}");
        assert!(output.stdout.is_empty(), "{args:?}");
        assert!(stderr.contains(said), "{args:?}: {stderr}");
    }
}

/// A project may name a profile, and what that profile holds then counts as the
/// project's, which may not choose which secrets leave.
#[test]
fn a_project_cannot_bind_a_credential_through_a_profile() {
    let bound = "[network]\negress = \"allow\"\nbroker = \"builtin\"\n\
                 [http]\nintercept = [\"example.com\"]\n\
                 [[http.credential]]\nhost = \"example.com\"\nauth = \"bearer\"\n\
                 source = \"env:TOKEN\"\n";
    let user = User::new("", &[("bound", bound), ("one", "")]);
    let config = user.path("work/bailey.toml");
    let show = || user.bailey(&["show", "/bin/true"]);
    fs::write(&config, "profiles = [\"one\"]\n").unwrap();
    let trusted = user.bailey(&["trust", config.to_str().unwrap()]);
    assert!(trusted.status.success());
    let shown = String::from_utf8(show().stdout).unwrap();
    assert!(shown.starts_with("profile base: one\n"), "{shown}");

    fs::write(&config, "profiles = [\"bound\"]\n").unwrap();
    user.bailey(&["trust", config.to_str().unwrap()]);
    let output = show();
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(!output.status.success());
    assert!(stderr.contains("credential"), "{stderr}");
    assert!(
        user.bailey(&["show", "-p", "bound", "/bin/true"])
            .status
            .success()
    );
}
