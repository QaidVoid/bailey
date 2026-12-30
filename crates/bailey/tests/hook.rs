//! Integration tests for the shell integration.
//!
//! The snippets are handed to the shells they are for, rather than only being
//! string-matched: a shell integration that does not parse is the failure mode
//! worth catching, and it cannot be caught from Rust.
mod common;
#[path = "common/terminal.rs"]
mod terminal;

use std::fs;
use std::path::Path;
use std::path::PathBuf;
use std::process::{Command, Output, Stdio};

use terminal::Terminal;

fn bailey() -> &'static str {
    env!("CARGO_BIN_EXE_bailey")
}

fn hook(store: &Path, cwd: &Path, args: &[&str], env: &[(&str, &str)]) -> Output {
    let mut command = Command::new(bailey());
    command
        .arg("hook")
        .args(args)
        .current_dir(cwd)
        .env("XDG_DATA_HOME", store)
        .env("XDG_STATE_HOME", store.join("state"));
    for (name, value) in env {
        command.env(name, value);
    }
    command.output().unwrap()
}

fn stdout(output: &Output) -> String {
    String::from_utf8_lossy(&output.stdout).into_owned()
}

/// A directory holding a config, and a store to record trust in.
fn project() -> (tempfile::TempDir, tempfile::TempDir, std::path::PathBuf) {
    let store = tempfile::tempdir().unwrap();
    let dir = tempfile::tempdir().unwrap();
    let config = dir.path().join("bailey.toml");
    fs::write(&config, "[filesystem]\nread = [\".\"]\n").unwrap();
    (store, dir, config)
}

#[test]
fn an_untrusted_config_is_announced_with_the_command_that_accepts_it() {
    let (store, dir, _config) = project();

    let shown = stdout(&hook(
        store.path(),
        dir.path(),
        &["status", "--porcelain"],
        &[],
    ));

    assert!(
        shown.starts_with("info\t"),
        "not an offer to act on: {shown}"
    );
    assert!(shown.contains("have not accepted"), "{shown}");
    assert!(
        shown.contains("bailey trust ./bailey.toml"),
        "and it names the command, as typed from here: {shown}"
    );
    assert!(
        !shown.contains("bailey shell"),
        "a shell would not apply this config, so it must not be suggested: {shown}"
    );
}

#[test]
fn a_trusted_config_is_offered() {
    let (store, dir, config) = project();
    Command::new(bailey())
        .arg("trust")
        .arg(&config)
        .env("XDG_DATA_HOME", store.path())
        .env("XDG_STATE_HOME", store.path().join("state"))
        .output()
        .unwrap();

    let shown = stdout(&hook(
        store.path(),
        dir.path(),
        &["status", "--porcelain"],
        &[],
    ));

    assert!(shown.starts_with("ready\t"), "{shown}");
    assert!(shown.contains("bailey shell"), "{shown}");
}

#[test]
fn an_edited_config_says_it_changed() {
    let (store, dir, config) = project();
    Command::new(bailey())
        .arg("trust")
        .arg(&config)
        .env("XDG_DATA_HOME", store.path())
        .env("XDG_STATE_HOME", store.path().join("state"))
        .output()
        .unwrap();
    fs::write(&config, "[filesystem]\nread = [\"/\"]\n").unwrap();

    let shown = stdout(&hook(
        store.path(),
        dir.path(),
        &["status", "--porcelain"],
        &[],
    ));

    assert!(shown.starts_with("info\t"), "{shown}");
    assert!(shown.contains("changed since you accepted it"), "{shown}");
}

#[test]
fn a_directory_with_no_config_says_nothing() {
    let store = tempfile::tempdir().unwrap();
    let dir = tempfile::tempdir().unwrap();

    let shown = stdout(&hook(
        store.path(),
        dir.path(),
        &["status", "--porcelain"],
        &[],
    ));

    assert!(shown.trim().is_empty(), "expected silence, got: {shown}");
}

#[test]
fn inside_a_sandbox_only_leaving_the_policy_directory_is_reported() {
    let (store, dir, _config) = project();

    let inside = stdout(&hook(
        store.path(),
        dir.path(),
        &["status", "--porcelain"],
        &[
            ("BAILEY_SANDBOX", "1"),
            ("BAILEY_SANDBOX_DIR", &dir.path().display().to_string()),
        ],
    ));
    assert!(
        inside.trim().is_empty(),
        "a confined shell in its own directory has nothing to report: {inside}"
    );

    let elsewhere = stdout(&hook(
        store.path(),
        dir.path(),
        &["status", "--porcelain"],
        &[
            ("BAILEY_SANDBOX", "1"),
            ("BAILEY_SANDBOX_DIR", "/somewhere/else"),
        ],
    ));
    assert!(
        elsewhere.contains("does not cover the directory you are now in"),
        "the policy does not follow a cd, and the failures that causes look like \
         a broken tool: {elsewhere}"
    );
}

#[test]
fn the_snippets_parse_in_the_shells_they_are_for() {
    let store = tempfile::tempdir().unwrap();
    let dir = tempfile::tempdir().unwrap();

    for shell in shells() {
        for flags in [vec![], vec!["--ask"], vec!["--enter"], vec!["--wrap"]] {
            let mut args = vec![shell];
            args.extend(flags.iter().copied());
            let snippet = stdout(&hook(store.path(), dir.path(), &args, &[]));
            assert!(!snippet.is_empty(), "{shell} {flags:?} emitted nothing");

            let path = dir.path().join(format!("hook-{shell}"));
            fs::write(&path, &snippet).unwrap();
            let parsed = Command::new(shell).arg("-n").arg(&path).output().unwrap();
            assert!(
                parsed.status.success(),
                "{shell} cannot parse its own hook with {flags:?}: {}",
                String::from_utf8_lossy(&parsed.stderr)
            );
        }
    }
}

#[test]
fn asking_is_opt_in() {
    let store = tempfile::tempdir().unwrap();
    let dir = tempfile::tempdir().unwrap();

    let plain = stdout(&hook(store.path(), dir.path(), &["fish"], &[]));
    let asking = stdout(&hook(store.path(), dir.path(), &["fish", "--ask"], &[]));

    assert!(
        !plain.contains("__bailey_hook_mode ask"),
        "a cd is not a decision point: {plain}"
    );
    assert!(asking.contains("set -g __bailey_hook_mode ask"));
}

#[test]
fn wrappers_come_from_a_user_profiles_claims() {
    let store = tempfile::tempdir().unwrap();
    let config_home = tempfile::tempdir().unwrap();
    let profiles = config_home.path().join("bailey/profiles");
    fs::create_dir_all(&profiles).unwrap();
    fs::write(
        profiles.join("agent.toml"),
        "applies_to = [\"my-agent\", \"/opt/thing/bin/thing\"]\n",
    )
    .unwrap();
    let env = [(
        "XDG_CONFIG_HOME",
        &*config_home.path().display().to_string(),
    )];

    let listed = stdout(&hook(
        store.path(),
        config_home.path(),
        &["list-wrapped"],
        &env,
    ));
    assert!(listed.contains("my-agent"), "{listed}");
    assert!(
        !listed.contains("thing"),
        "a claim written as a path names one executable; a function of that name \
         would catch every program called `thing`: {listed}"
    );

    let wrapped = stdout(&hook(
        store.path(),
        config_home.path(),
        &["fish", "--wrap"],
        &env,
    ));
    assert!(wrapped.contains("function my-agent"), "{wrapped}");
    assert!(wrapped.contains("command bailey run my-agent"), "{wrapped}");

    let plain = stdout(&hook(store.path(), config_home.path(), &["fish"], &env));
    assert!(
        !plain.contains("function my-agent"),
        "shadowing a command is opt-in: {plain}"
    );
}

#[test]
fn an_unsupported_shell_names_the_supported_ones() {
    let output = Command::new(bailey())
        .args(["hook", "tcsh"])
        .output()
        .unwrap();
    assert!(!output.status.success());
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        ["fish", "bash", "zsh"]
            .iter()
            .all(|shell| stderr.contains(shell)),
        "{stderr}"
    );
}

/// The shells with a hook that are installed.
fn shells() -> Vec<&'static str> {
    let (here, missing): (Vec<_>, Vec<_>) = ["bash", "zsh", "fish"]
        .into_iter()
        .partition(|shell| Command::new(shell).arg("--version").output().is_ok());
    if !missing.is_empty() {
        common::skip(&format!("no {} on this host", missing.join(" and no ")));
    }
    here
}

/// A home with a project in it, and shells that have the hook.
struct User {
    dir: tempfile::TempDir,
}

impl User {
    fn new() -> Self {
        let user = Self {
            dir: tempfile::tempdir().unwrap(),
        };
        fs::create_dir_all(user.path("proj/deep/er")).unwrap();
        fs::create_dir(user.path("bin")).unwrap();
        std::os::unix::fs::symlink(bailey(), user.path("bin/bailey")).unwrap();
        user
    }

    /// One whose project has a config, which is trusted.
    fn trusting() -> Self {
        let user = Self::new();
        user.trust(&user.path("proj"));
        user
    }

    /// Give `project` a config that is trusted.
    fn trust(&self, project: &Path) {
        let config = project.join("bailey.toml");
        fs::write(&config, "[filesystem]\nread = [\".\"]\n").unwrap();
        let trusted = self.command(bailey()).arg("trust").arg(&config).output();
        assert!(trusted.unwrap().status.success());
    }

    fn path(&self, name: &str) -> PathBuf {
        self.dir.path().canonicalize().unwrap().join(name)
    }

    fn command(&self, program: &str) -> Command {
        let mut command = Command::new(program);
        let path = std::env::var("PATH").unwrap();
        command
            .current_dir(self.path(""))
            .env("HOME", self.path(""))
            .env("ZDOTDIR", self.path(""))
            .env("XDG_CONFIG_HOME", self.path("config"))
            .env("XDG_DATA_HOME", self.path("data"))
            .env("XDG_STATE_HOME", self.path("state"))
            .env("PATH", format!("{}:{path}", self.path("bin").display()))
            .env("SHELL", "/bin/sh")
            .env("TERM", "dumb")
            .env_remove("BAILEY_HOOK");
        command
    }

    /// `shell` as a user has it who installed the hook with `flags`.
    fn shell(&self, shell: &str, flags: &str) -> Command {
        let install = format!("eval \"$(bailey hook {shell} {flags})\"\n");
        let mut command = self.command(shell);
        match shell {
            "bash" => {
                fs::write(self.path("rc"), install).unwrap();
                command.args(["--noprofile", "--rcfile"]);
                command.arg(self.path("rc"));
            }
            "zsh" => {
                fs::write(self.path(".zshrc"), install).unwrap();
                command.arg("-d");
            }
            _ => {
                let install = format!("bailey hook fish {flags} | source");
                command.args(["--no-config", "-C", &install]);
            }
        }
        command.arg("-i");
        command
    }
}

/// Type `line`, and wait until it printed `text` on a line of its own.
fn says(terminal: &mut Terminal, line: &str, text: &str) {
    terminal.seen.clear();
    terminal.send(&format!("{line}\n")).expect(text);
}

/// Leave the sandboxed shell. `line` says `[]` outside of it.
fn leaves(terminal: &mut Terminal, line: &str) {
    terminal.seen.clear();
    terminal.send("exit\n").insist(&format!("{line}\n"), "[]");
}

/// Prints whether a sandbox is around the shell that runs it, in a way that the
/// echo of the typed line does not.
const WHERE: &str = "echo \"[$BAILEY_SANDBOX]\"";

#[test]
fn a_shell_enters_on_arrival_and_once() {
    for shell in shells() {
        let user = User::trusting();
        let command = user.shell(shell, "--enter");
        let mut terminal = Terminal::start(command);
        says(&mut terminal, WHERE, "[]");
        says(&mut terminal, "cd proj/deep", "`exit` leads back");
        assert!(terminal.seen.contains("has a policy"), "{}", terminal.seen);
        says(&mut terminal, WHERE, "[1]");
        terminal.insist("true typed\n", "true typed");
        leaves(&mut terminal, WHERE);
        says(&mut terminal, "cd er", "");
        says(&mut terminal, WHERE, "[]");
        says(&mut terminal, "cd ../..", "");
        says(&mut terminal, WHERE, "[]");
        assert!(!terminal.seen.contains("policy"), "{}", terminal.seen);
        says(&mut terminal, "cd ..", "");
        says(&mut terminal, WHERE, "[]");
        says(&mut terminal, "cd proj", "`exit` leads back");
        says(&mut terminal, WHERE, "[1]");
        leaves(&mut terminal, WHERE);
        terminal.send("exit\n");
        terminal.finish();
    }
}

#[test]
fn a_shell_asks_once_for_a_project() {
    for shell in shells() {
        let user = User::trusting();
        let command = user.shell(shell, "--ask");
        let mut terminal = Terminal::start(command);
        says(&mut terminal, WHERE, "[]");
        says(&mut terminal, "cd proj", "[y/N]");
        terminal.send(if shell == "fish" { "n\n" } else { "n" });
        says(&mut terminal, WHERE, "[]");
        says(&mut terminal, "cd ..", "");
        says(&mut terminal, "cd proj/deep", "has a policy");
        says(&mut terminal, WHERE, "[]");
        terminal.send("exit\n");
        terminal.finish();
    }
}

#[test]
fn a_shell_that_only_tells_stays_outside() {
    for shell in shells() {
        let user = User::trusting();
        let command = user.shell(shell, "");
        let mut terminal = Terminal::start(command);
        says(&mut terminal, "cd proj/deep", "has a policy");
        says(&mut terminal, WHERE, "[]");
        terminal.send("exit\n");
        terminal.finish();
    }
}

#[test]
fn the_hook_keeps_the_status_of_the_last_command() {
    for shell in shells() {
        let user = User::trusting();
        let command = user.shell(shell, "");
        let mut terminal = Terminal::start(command);
        let fails = "cd proj; sh -c 'exit 41'";
        says(&mut terminal, fails, "has a policy");
        let status = if shell == "fish" { "$status" } else { "$?" };
        says(&mut terminal, &format!("echo \"[{status}]\""), "[41]");
        terminal.send("exit\n");
        terminal.finish();
    }
}

#[test]
fn a_shell_that_runs_a_command_enters_nothing() {
    for shell in shells() {
        let user = User::trusting();
        let mut command = user.shell(shell, "--enter");
        command
            .current_dir(user.path("proj"))
            .args(["-c", "cd deep; env"])
            .stdin(Stdio::null());
        let (code, seen) = Terminal::start(command).finish();
        assert_eq!(code, Some(0), "{shell}: {seen}");
        assert!(seen.contains("proj/deep"), "{shell}: {seen}");
        assert!(!seen.contains("BAILEY_SANDBOX="), "{shell}: {seen}");
        assert!(!seen.contains("has a policy"), "{shell}: {seen}");
    }
}

#[test]
fn a_hook_that_is_off_does_nothing() {
    for shell in shells() {
        let user = User::trusting();
        let mut command = user.shell(shell, "--enter");
        command.env("BAILEY_HOOK", "off");
        let mut terminal = Terminal::start(command);
        says(&mut terminal, "cd proj", "");
        says(&mut terminal, WHERE, "[]");
        terminal.send("exit\n");
        let (_, seen) = terminal.finish();
        assert!(!seen.contains("policy"), "{shell}: {seen}");
    }
    let user = User::trusting();
    let mut status = user.command(bailey());
    status.args(["hook", "status"]).env("BAILEY_HOOK", "off");
    let status = status.current_dir(user.path("proj")).output().unwrap();
    assert!(status.stdout.is_empty());
}

#[test]
fn an_environment_comes_before_a_config() {
    let user = User::trusting();
    let bailey = |dir: &str, args: &[&str]| {
        let mut command = user.command(bailey());
        let output = command.current_dir(user.path(dir)).args(args).output();
        stdout(&output.unwrap())
    };
    let status = |dir: &str| bailey(dir, &["hook", "status", "--porcelain"]);
    let project = user.path("proj").display().to_string();
    assert!(status("proj/deep/er").starts_with(&format!("ready\t{project}\tshell\t")));
    if !common::environments() {
        return;
    }

    bailey("proj", &["env", "create", "one"]);
    let ready =
        format!("ready\t{project}\tenv enter --quiet one\tbailey: {project} has the environment");
    assert!(
        status("proj/deep").starts_with(&ready),
        "{}",
        status("proj/deep")
    );

    for kind in [
        &["env", "update", "one"][..],
        &["env", "update", "one", "--live"],
    ] {
        bailey("proj", kind);
        for shell in shells() {
            let command = user.shell(shell, "--enter");
            let mut terminal = Terminal::start(command);
            says(&mut terminal, "cd proj/deep", "`exit` leads back");
            says(&mut terminal, WHERE, "[1]");
            says(&mut terminal, "pwd", &format!("{project}/deep"));
            says(&mut terminal, "echo made > made", "");
            leaves(&mut terminal, WHERE);
            terminal.send("exit\n");
            terminal.finish();
        }
        assert_eq!(
            user.path("proj/deep/made").exists(),
            kind.contains(&"--live")
        );
        bailey("proj", &["env", "stop", "one"]);
        bailey("proj", &["env", "reset", "one"]);
    }

    bailey("proj", &["env", "create", "two"]);
    let several = status("proj/deep");
    assert!(
        several.starts_with(&format!("info\t{project}\t-\t")),
        "{several}"
    );
    assert!(several.trim_end().ends_with("one, two"), "{several}");
}

#[test]
fn a_config_of_a_parent_is_named_as_it_is_typed() {
    let user = User::new();
    fs::write(user.path("proj/bailey.toml"), "").unwrap();
    fs::write(user.path("bailey.toml"), "").unwrap();
    let status = |dir: &str| {
        let mut command = user.command(bailey());
        let output = command.current_dir(user.path(dir)).args(["hook", "status"]);
        stdout(&output.output().unwrap())
    };
    assert!(status("proj/deep/er").ends_with("bailey trust ../../bailey.toml\n"));
    for dir in ["", "bin"] {
        assert_eq!(status(dir), "", "a config of the home is not a project's");
    }
}

#[test]
fn a_shell_stays_outside_after_a_project_within_the_one_it_left() {
    for shell in shells() {
        let user = User::new();
        fs::rename(user.path("proj"), user.path("it's a \\ proj")).unwrap();
        let project = user.path("it's a \\ proj");
        user.trust(&project);
        fs::create_dir(project.join("own")).unwrap();
        user.trust(&project.join("own"));
        fs::write(project.join("deep/bailey.toml"), "").unwrap();
        std::os::unix::fs::symlink(&project, user.path("link")).unwrap();
        let mut terminal = Terminal::start(user.shell(shell, "--enter"));
        says(&mut terminal, "cd link", "`exit` leads back");
        says(&mut terminal, WHERE, "[1]");
        leaves(&mut terminal, WHERE);
        says(&mut terminal, "cd deep", "not accepted");
        says(&mut terminal, "cd ..", "");
        says(&mut terminal, WHERE, "[]");
        if shell == "bash" {
            says(&mut terminal, "source ~/rc", "");
        }
        says(&mut terminal, "cd own", "`exit` leads back");
        says(&mut terminal, WHERE, "[1]");
        leaves(&mut terminal, WHERE);
        says(&mut terminal, "cd ..", "");
        says(&mut terminal, WHERE, "[]");
        says(&mut terminal, "cd ..", "");
        says(&mut terminal, "cd link", "`exit` leads back");
        says(&mut terminal, WHERE, "[1]");
        leaves(&mut terminal, WHERE);
        terminal.send("exit\n");
        terminal.finish();
    }
}

#[test]
fn the_hook_gets_along_with_the_options_of_a_shell() {
    let inside = "echo \"[${BAILEY_SANDBOX-}]\"";
    let installed = shells();
    for (shell, options) in [
        ("bash", "set -eu; IFS=$'\\n'"),
        ("zsh", "setopt ksh_arrays no_unset; IFS=$'\\n'"),
    ] {
        if !installed.contains(&shell) {
            continue;
        }
        let user = User::trusting();
        let config = user.path("config/bailey/profiles");
        fs::create_dir_all(&config).unwrap();
        fs::write(config.join("own.toml"), "applies_to = [\"my-tool\"]\n").unwrap();
        let command = user.shell(shell, "--enter --wrap");
        let rc = user.path(if shell == "zsh" { ".zshrc" } else { "rc" });
        let hook = fs::read_to_string(&rc).unwrap();
        let before = "alias my-tool='my-tool --fast'\n\
                      p1() { echo one; }\np2() { echo two; }\n\
                      precmd_functions=(p1 p2)\n";
        fs::write(&rc, format!("{before}{options}\n{hook}")).unwrap();
        let mut terminal = Terminal::start(command);
        says(&mut terminal, "cd bin", "");
        says(&mut terminal, "false && true", "");
        says(&mut terminal, inside, "[]");
        if shell == "zsh" {
            says(&mut terminal, "true", "two");
        }
        says(&mut terminal, "cd ../proj", "`exit` leads back");
        says(&mut terminal, inside, "[1]");
        leaves(&mut terminal, inside);
        terminal.send("exit\n");
        terminal.finish();
    }
}
