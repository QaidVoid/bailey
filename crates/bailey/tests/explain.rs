//! What an audit and `bailey run --explain` say about a run, and the command
//! they print, which is run as a user would paste it.
#![cfg(target_os = "linux")]

mod common;

use std::fs;
use std::path::PathBuf;
use std::process::Command;

use bailey::backend::probe::fallback_status;

/// A home and a project outside it, with nothing granted.
struct User {
    dir: tempfile::TempDir,
}

struct Outcome {
    code: Option<i32>,
    stdout: String,
    stderr: String,
}

impl Outcome {
    /// The command that is said to grant what was missing.
    fn command(&self) -> &str {
        let said = [&self.stdout, &self.stderr];
        let found = said.iter().find_map(|text| {
            let (_, after) = text.split_once("This command grants it:\n")?;
            after.lines().next()
        });
        found.unwrap_or_else(|| panic!("no command in: {}{}", self.stdout, self.stderr))
    }
}

impl User {
    /// `None` where nothing can observe a run without privilege, or a run is
    /// not isolated.
    fn new() -> Option<Self> {
        if let Some(reason) = fallback_status().reason() {
            common::skip(&format!("no fallback observer: {reason}"));
            return None;
        }
        if !bailey::backend::isolation::available() {
            common::skip("isolation unavailable on this host");
            return None;
        }
        let user = Self {
            dir: tempfile::tempdir().unwrap(),
        };
        for dir in ["home", "project/data", "project/out", "bin"] {
            fs::create_dir_all(user.path(dir)).unwrap();
        }
        let bin = user.path("bin/bailey");
        std::os::unix::fs::symlink(env!("CARGO_BIN_EXE_bailey"), bin).unwrap();
        for name in ["a", "b", "c", "d"] {
            user.write(&format!("project/data/{name}"), name);
        }
        Some(user)
    }

    fn path(&self, name: &str) -> PathBuf {
        self.dir.path().join(name)
    }

    fn write(&self, name: &str, text: &str) {
        let path = self.path(name);
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(path, text).unwrap();
    }

    /// Run `line` in a shell in the project.
    fn shell(&self, line: &str) -> Outcome {
        let path = format!("{}:/usr/bin:/bin", self.path("bin").display());
        let mut command = Command::new("/bin/sh");
        command
            .args(["-c", line])
            .current_dir(self.path("project"))
            .env_clear()
            .env("PATH", path)
            .env("HOME", self.path("home"));
        let output = command.output().unwrap();
        Outcome {
            code: output.status.code(),
            stdout: String::from_utf8(output.stdout).unwrap(),
            stderr: String::from_utf8(output.stderr).unwrap(),
        }
    }

    /// Run `target` as `bailey` does, and expect the command it then prints to
    /// have the flags in `grants` and to work.
    #[track_caller]
    fn is_told(&self, bailey: &str, target: &str, grants: &str) -> Outcome {
        let refused = self.shell(&format!("bailey {bailey} {target}"));
        assert_ne!(refused.code, Some(0), "{}", refused.stderr);
        let command = refused.command();
        assert_eq!(command.trim(), format!("bailey run {grants} {target}"));
        let worked = self.shell(command);
        assert_eq!(worked.code, Some(0), "{}", worked.stderr);
        worked
    }
}

/// What explains a program, which for an audit takes a kernel that refuses.
fn both() -> Vec<&'static str> {
    if has_landlock() {
        return vec!["audit --observer seccomp", "run --explain"];
    }
    common::skip_variant("audit", "Landlock unavailable");
    vec!["run --explain"]
}

fn has_landlock() -> bool {
    bailey::backend::probe::landlock_abi().is_some()
}

#[test]
fn a_directory_that_was_missing_is_granted_whole() {
    let Some(user) = User::new() else { return };
    for bailey in both() {
        let worked = user.is_told(
            bailey,
            "/bin/cat data/a data/b data/c",
            "--allow-read ./data",
        );
        assert_eq!(worked.stdout, "abc", "{bailey}");
    }
}

#[test]
fn a_file_that_is_to_be_created_is_granted_by_its_directory() {
    let Some(user) = User::new() else { return };
    let target = "/bin/sh -c 'echo x > out/log'";
    for bailey in both() {
        user.is_told(bailey, target, "--allow-write ./out");
        assert_eq!(
            fs::read_to_string(user.path("project/out/log")).unwrap(),
            "x\n"
        );
        fs::remove_file(user.path("project/out/log")).unwrap();
    }
}

#[test]
fn a_program_that_the_run_makes_is_granted_by_its_directory() {
    let Some(user) = User::new() else { return };
    if !has_landlock() {
        common::skip("Landlock unavailable");
        return;
    }
    if user.path("project").metadata().unwrap().created().is_err() {
        common::skip("this filesystem does not say when a file was created");
        return;
    }
    let target = "/bin/sh -c 'mkdir -p new; echo \"#!/bin/sh\" > new/tool; chmod +x new/tool; \
                  ./new/tool'";
    let policy = "--allow-read . --allow-write . --allow-exec ./new/tool";
    for bailey in both() {
        let bailey = format!("{bailey} {policy}");
        user.is_told(&bailey, target, &format!("{policy} --allow-exec ."));
        fs::remove_dir_all(user.path("project/new")).unwrap();
    }
}

#[test]
fn a_command_that_cannot_be_repeated_still_has_its_grants_listed() {
    let Some(user) = User::new() else { return };
    let name = r#""$(printf 'z\377')""#;
    for bailey in both() {
        let said = user.shell(&format!("bailey {bailey} /bin/cat data/a {name}"));
        let said = said.stdout + &said.stderr;
        assert!(said.contains("not UTF-8"), "{said}");
        assert!(said.contains("  read     ./data/a\n"), "{said}");
    }
}

#[test]
fn the_reason_against_a_new_file_names_the_secret() {
    let Some(user) = User::new() else { return };
    user.write("project/out/.env", "x");
    let said = user.shell("cd out; bailey audit /bin/sh -c 'ls; echo x > new; exit 1'");
    let reason = "which holds `.env`";
    assert!(said.stdout.contains(reason), "{}", said.stdout);
}

#[test]
fn what_a_careful_user_would_judge_is_not_in_the_command() {
    let Some(user) = User::new() else { return };
    user.write("home/.ssh/id_ed25519", "key");
    user.write("project/.env", "token");
    for name in ["x", "y", "z"] {
        user.write(&format!("project/{name}"), name);
    }
    let key = user.path("home/.ssh/id_ed25519");
    for bailey in both() {
        let refused = user.shell(&format!(
            "bailey {bailey} /bin/cat x y z .env absent {}; echo k > /bin/k",
            key.display()
        ));
        let command = refused.command();
        let flags = "--allow-read ./x --allow-read ./y --allow-read ./z /bin/cat";
        assert!(command.contains(flags), "{command}");
        let said = format!("{}{}", refused.stdout, refused.stderr);
        for left_out in [
            "~/.ssh/id_ed25519  (credential or secret path)",
            "./.env  (credential or secret path)",
        ] {
            assert!(said.contains(left_out), "no `{left_out}` in: {said}");
        }
    }
}

#[test]
fn a_directory_that_holds_what_was_left_out_is_not_granted() {
    let Some(user) = User::new() else { return };
    user.write("project/data/server/config/.env", "token");
    for bailey in both() {
        let refused = user.shell(&format!(
            "bailey {bailey} /bin/cat data/a data/b data/c data/server/config/.env"
        ));
        let flags = "--allow-read ./data/a --allow-read ./data/b --allow-read ./data/c /bin/cat";
        assert!(refused.command().contains(flags), "{}", refused.command());
        let refused = user.shell(&format!("bailey {bailey} /bin/cat data/a data/b data/c"));
        assert!(refused.command().contains(flags), "{}", refused.command());
    }
}

#[test]
fn a_link_is_judged_by_where_it_leads() {
    let Some(user) = User::new() else { return };
    user.write("home/.ssh/key", "key");
    user.write("other", "other");
    for (link, to) in [("secret", "home/.ssh/key"), ("outside", "other")] {
        std::os::unix::fs::symlink(user.path(to), user.path("project").join(link)).unwrap();
    }
    std::os::unix::fs::symlink("data/a", user.path("project/within")).unwrap();
    for bailey in both() {
        let refused = user.shell(&format!("bailey {bailey} /bin/cat secret outside within"));
        let command = refused.command().trim();
        assert_eq!(
            command,
            "bailey run --allow-read ./within /bin/cat secret outside within"
        );
        let said = format!("{}{}", refused.stdout, refused.stderr);
        for (link, reason) in [
            ("secret", "credential or secret path"),
            (
                "outside",
                "outside the program's directory and the current one",
            ),
        ] {
            let line = said
                .lines()
                .find(|line| line.contains(&format!("./{link}  (leads to")));
            assert!(line.is_some_and(|line| line.contains(reason)), "{said}");
        }
    }
}

#[test]
fn a_program_in_the_home_does_not_make_the_home_routine() {
    let Some(user) = User::new() else { return };
    user.write("home/diary", "private");
    user.write("home/tool", "#!/bin/sh\nexec cat ~/diary\n");
    let refused = user.shell("chmod +x ~/tool; bailey run --explain ~/tool");
    assert!(
        !refused.stderr.contains("This command grants it"),
        "{}",
        refused.stderr
    );
    assert!(
        refused.stderr.contains("~/diary  (outside"),
        "{}",
        refused.stderr
    );
}

#[test]
fn a_directory_the_program_never_saw_is_named() {
    let Some(user) = User::new() else { return };
    let run = "run --explain";
    let refused = user.is_told(run, "/bin/sh -c 'test -e data/a'", "--allow-read .");
    assert_eq!(refused.stdout, "");
    let worked = user.is_told(
        run,
        "/bin/sh -c 'cat \"$PWD/data/a\"'",
        "--allow-read ./data/a",
    );
    assert_eq!(worked.stdout, "a");
    user.write("project/data/.env", "token");
    let refused = user.shell("bailey run --explain /bin/sh -c 'test -e data/a'");
    assert!(
        refused.stderr.contains("It began in its home"),
        "{}",
        refused.stderr
    );
    assert!(
        refused.stderr.contains("read     .  (holds `data/.env`)"),
        "{}",
        refused.stderr
    );
}

/// The explaining process is then in the namespaces that carry the network.
#[test]
fn a_run_with_a_network_is_explained_the_same() {
    let Some(user) = User::new() else { return };
    let refused = user.shell("bailey run --allow-net 80 --explain /bin/cat data/a");
    assert_eq!(
        refused.command().trim(),
        "bailey run --allow-net 80 --allow-read ./data/a /bin/cat data/a"
    );
}

#[test]
fn a_refused_lookup_of_a_name_is_named() {
    let Some(user) = User::new() else { return };
    if !std::path::Path::new("/bin/bash").exists() {
        return common::skip("bash is not installed");
    }
    let refused = user.shell(
        "bailey run --allow-read . --explain /bin/bash -c 'exec 3<>/dev/udp/127.0.0.1/53; exit 4'",
    );
    assert!(
        refused.stderr.contains("the lookup of a name"),
        "{}",
        refused.stderr
    );
}

/// What only an isolated run provides is not dropped from what is said of
/// something else.
#[test]
fn what_an_audit_does_not_provide_is_said() {
    let Some(user) = User::new() else { return };
    if !has_landlock() {
        return common::skip("Landlock unavailable");
    }
    let file = format!("/tmp/bailey-explained-{}", std::process::id());
    let target = format!("/bin/sh -c 'echo x > {file}'");
    let refused = user.shell(&format!("bailey audit --observer seccomp {target}"));
    let said = refused.stdout;
    assert!(said.contains("tried what only a run provides"), "{said}");
    assert!(said.contains(&format!("write    {file}")), "{said}");
    assert!(
        said.contains(&format!("bailey run --explain {target}")),
        "{said}"
    );
    let refused = user.shell(&format!("bailey run --no-isolate --explain {target}"));
    assert!(
        refused
            .stderr
            .contains(&format!("write    {file}  (outside")),
        "{}",
        refused.stderr
    );
}

#[test]
fn an_explained_run_has_the_same_status() {
    let Some(user) = User::new() else { return };
    user.write("project/orphan", "#!/no/such/interpreter\n");
    user.write("project/plain", "echo words\n");
    user.shell("chmod +x orphan plain");
    for (target, status) in [("./orphan", 126), ("./plain", 126)] {
        for flag in ["", "--explain", "--no-isolate", "--no-isolate --explain"] {
            let ended = user.shell(&format!("bailey run {flag} {target}"));
            assert_eq!(
                ended.code,
                Some(status),
                "{flag} {target}: {}",
                ended.stderr
            );
        }
    }
}

#[test]
fn a_path_that_does_not_exist_needs_no_grant() {
    let Some(user) = User::new() else { return };
    let refused = user.shell("bailey audit --observer seccomp /bin/cat absent");
    let said = refused.stdout;
    assert!(said.contains("every access that was recorded"), "{said}");
    assert!(
        said.contains("looked for 1 path that does not exist"),
        "{said}"
    );
}

#[test]
fn many_grants_become_a_profile() {
    let Some(user) = User::new() else { return };
    let files: Vec<String> = (0..9).map(|number| format!("d{number}/f")).collect();
    for file in &files {
        user.write(&format!("project/{file}"), "x");
    }
    let target = format!("/bin/cat {}", files.join(" "));
    let refused = user.shell(&format!("bailey run --explain {target}"));
    let (_, commands) = refused
        .stderr
        .split_once("These commands make a profile of it:\n")
        .unwrap_or_else(|| panic!("{}", refused.stderr));
    let mut commands = commands.lines();
    let audit = commands.next().unwrap().trim();
    assert!(audit.ends_with(&target), "{audit}");
    user.shell(&audit.replace("bailey audit", "bailey audit --observer seccomp"));
    let profile = commands.next().unwrap();
    let generated = user.shell(&format!("{profile} > ../grants.toml"));
    assert_eq!(generated.code, Some(0), "{}", generated.stderr);
    let worked = user.shell(&format!("bailey run -c ../grants.toml {target}"));
    assert_eq!(worked.stdout, "x".repeat(9), "{}", worked.stderr);
}

#[test]
fn a_run_that_works_is_not_explained() {
    let Some(user) = User::new() else { return };
    let worked = user.shell("bailey run --quiet --explain --allow-read . /bin/cat data/a nope");
    assert_eq!(worked.code, Some(1));
    assert!(
        worked.stderr.contains("every access that was recorded"),
        "{}",
        worked.stderr
    );
    assert!(
        worked.stderr.contains("needs --allow-write"),
        "{}",
        worked.stderr
    );
    let worked = user.shell("bailey run --quiet --explain --allow-read . /bin/cat data/a");
    assert_eq!(worked.code, Some(0));
    assert!(!worked.stderr.contains("granted"), "{}", worked.stderr);
}

/// What a program does in its private home and temporary directories is not
/// something a policy refused.
#[test]
fn what_a_run_provides_needs_no_grant() {
    let Some(user) = User::new() else { return };
    let script = "mkdir ~/.cache ~/.cache/x; echo 1 > ~/.cache/x/y; cat ~/.cache/x/y; echo 2 > /tmp/z; \
                  cat /tmp/z; echo 3 > note; exit 4";
    let failed = user.shell(&format!("bailey run --explain /bin/sh -c '{script}'"));
    assert_eq!((failed.code, failed.stdout.as_str()), (Some(4), "1\n2\n"));
    assert!(
        failed.stderr.contains("exited 4. It began in its home"),
        "{}",
        failed.stderr
    );
}

#[test]
fn an_explanation_needs_an_observer() {
    let Some(user) = User::new() else { return };
    let hook = user.path("project/ran");
    let config = format!("[hooks]\npre_launch = [\"touch {}\"]\n", hook.display());
    user.write("hook.toml", &config);
    let bailey = env!("CARGO_BIN_EXE_bailey");
    let nested = format!(
        "bailey audit --observer seccomp --allow-read /proc --allow-read {} --allow-exec {bailey} \
         {bailey} run --explain --no-isolate -c {} /bin/true",
        user.path("").display(),
        user.path("hook.toml").display()
    );
    let refused = user.shell(&nested);
    assert!(
        refused.stderr.contains("--explain has to observe the run"),
        "{}",
        refused.stderr
    );
    assert_eq!(refused.code, Some(125));
    assert!(!hook.exists());
}

#[test]
fn the_flags_of_a_run_are_repeated() {
    let Some(user) = User::new() else { return };
    let refused =
        user.shell("bailey run --explain --no-isolate --allow-write out /bin/cat data/a 'it is'");
    assert_eq!(
        refused.command().trim(),
        "bailey run --allow-write out --no-isolate --allow-read ./data/a /bin/cat data/a 'it is'"
    );
}
