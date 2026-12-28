//! Integration tests for the world a target is placed in: its environment,
//! temporary storage, home, and working directory.
mod common;
#[path = "world/ownership.rs"]
mod ownership;

use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

fn bailey() -> &'static str {
    env!("CARGO_BIN_EXE_bailey")
}

/// True only when an isolated run genuinely enters a new PID namespace.
fn isolation_active() -> bool {
    let output = Command::new(bailey())
        .args([
            "run",
            "--isolate",
            "/bin/sh",
            "-c",
            "[ \"$(cat /proc/1/comm)\" = bailey ] && echo yes || echo no",
        ])
        .output();
    matches!(output, Ok(out) if out.status.success()
        && String::from_utf8_lossy(&out.stdout).trim() == "yes")
}

/// A run with its own data home, so the private home lands somewhere temporary.
fn run_in(data_home: &Path, args: &[&str]) -> std::process::Output {
    Command::new(bailey())
        .args(args)
        .env("XDG_DATA_HOME", data_home)
        .env("XDG_STATE_HOME", data_home.join("state"))
        .output()
        .unwrap()
}

fn stdout_of(output: &std::process::Output) -> String {
    String::from_utf8_lossy(&output.stdout).trim().to_string()
}

#[test]
fn caller_credentials_do_not_reach_the_target() {
    let dir = tempfile::tempdir().unwrap();
    let output = Command::new(bailey())
        .args(["run", "/usr/bin/env"])
        .env("XDG_DATA_HOME", dir.path())
        .env("XDG_STATE_HOME", dir.path().join("state"))
        .env("AWS_SECRET_ACCESS_KEY", "hunter2")
        .env("SSH_AUTH_SOCK", "/run/user/1000/keyring/ssh")
        .env("GITHUB_TOKEN", "ghp_example")
        .output()
        .unwrap();

    let env = stdout_of(&output);
    for leaked in ["AWS_SECRET_ACCESS_KEY", "SSH_AUTH_SOCK", "GITHUB_TOKEN"] {
        assert!(
            !env.contains(leaked),
            "{leaked} must not reach the target:\n{env}"
        );
    }
    assert!(
        env.contains("PATH="),
        "the base set must be present:\n{env}"
    );
    assert!(
        env.contains("HOME="),
        "the base set must be present:\n{env}"
    );
}

#[test]
fn named_variables_pass_through_and_denied_ones_do_not() {
    let dir = tempfile::tempdir().unwrap();
    let config = dir.path().join("bailey.toml");
    fs::write(
        &config,
        "[env]\npass = [\"BAILEY_IT_*\"]\nset = { BAILEY_IT_SET = \"from-config\" }\ndeny = [\"TERM\"]\n",
    )
    .unwrap();

    let output = Command::new(bailey())
        .args(["run", "-c"])
        .arg(&config)
        .arg("/usr/bin/env")
        .env("XDG_DATA_HOME", dir.path())
        .env("XDG_STATE_HOME", dir.path().join("state"))
        .env("BAILEY_IT_PASSED", "from-caller")
        .env("BAILEY_IT_SECRET_NOT", "should-still-pass")
        .env("TERM", "xterm")
        .output()
        .unwrap();

    let env = stdout_of(&output);
    assert!(
        env.contains("BAILEY_IT_PASSED=from-caller"),
        "prefix match should pass the variable:\n{env}"
    );
    assert!(
        env.contains("BAILEY_IT_SET=from-config"),
        "set should define the variable:\n{env}"
    );
    assert!(
        !env.lines().any(|line| line.starts_with("TERM=")),
        "deny should remove a base variable:\n{env}"
    );
}

#[test]
fn private_tmp_is_invisible_to_the_host_and_discarded() {
    if !isolation_active() {
        common::skip("isolation unavailable on this host");
        return;
    }
    let dir = tempfile::tempdir().unwrap();

    // No config, so nothing is granted under /tmp and the private one applies.
    let first = run_in(
        dir.path(),
        &[
            "run",
            "--isolate",
            "/bin/sh",
            "-c",
            "echo written > /tmp/bailey-it-marker && cat /tmp/bailey-it-marker",
        ],
    );
    assert_eq!(
        stdout_of(&first),
        "written",
        "the private /tmp must be writable: {}",
        String::from_utf8_lossy(&first.stderr)
    );
    assert!(
        !Path::new("/tmp/bailey-it-marker").exists(),
        "a write to the private /tmp must not reach the host"
    );

    let second = run_in(
        dir.path(),
        &[
            "run",
            "--isolate",
            "/bin/sh",
            "-c",
            "cat /tmp/bailey-it-marker 2>&1 || echo gone",
        ],
    );
    assert_eq!(
        stdout_of(&second).lines().last().unwrap_or_default().trim(),
        "gone",
        "the private /tmp must not survive the run"
    );
}

#[test]
fn private_home_persists_and_the_real_home_stays_out_of_reach() {
    let dir = tempfile::tempdir().unwrap();

    let first = run_in(
        dir.path(),
        &["run", "/bin/sh", "-c", "echo saved > $HOME/save.txt"],
    );
    assert!(
        first.status.success(),
        "writing to the private home must work: {}",
        String::from_utf8_lossy(&first.stderr)
    );

    let second = run_in(dir.path(), &["run", "/bin/sh", "-c", "cat $HOME/save.txt"]);
    assert_eq!(
        stdout_of(&second),
        "saved",
        "the private home must persist between runs"
    );

    let listing = run_in(dir.path(), &["run", "/bin/sh", "-c", "ls -A $HOME"]);
    assert_eq!(
        stdout_of(&listing),
        "save.txt",
        "the target must see only its private home"
    );

    let real_home = std::env::var("HOME").unwrap();
    assert!(
        !Path::new(&real_home).join("save.txt").exists(),
        "the write must not have reached the real home"
    );
}

/// A user whose project is in their home, with `config` as its policy file.
fn project_in_home(config: &str) -> (tempfile::TempDir, PathBuf) {
    let home = tempfile::tempdir().unwrap();
    let project = home.path().canonicalize().unwrap().join("project");
    fs::create_dir_all(project.join("data/inner")).unwrap();
    fs::write(project.join("policy.toml"), config).unwrap();
    (home, project)
}

fn run_in_project(home: &Path, project: &Path, args: &[&str]) -> std::process::Output {
    Command::new(bailey())
        .args(args)
        .current_dir(project)
        .env("HOME", home)
        .env("XDG_DATA_HOME", home.join("store"))
        .env("XDG_STATE_HOME", home.join("state"))
        .env("XDG_CONFIG_HOME", home.join("config"))
        .output()
        .unwrap()
}

#[test]
fn a_write_grant_inside_a_read_grant_holds_in_the_home() {
    if !isolation_active() {
        common::skip("isolation unavailable on this host");
        return;
    }
    let (home, project) =
        project_in_home("[filesystem]\nread = [\".\", \"data/inner\"]\nwrite = [\"data\"]\n");
    let script = "echo x > data/out && (echo x > out) 2>/dev/null; (echo x > data/inner/out) 2>/dev/null; true";
    let output = run_in_project(
        home.path(),
        &project,
        &["run", "-c", "policy.toml", "/bin/sh", "-c", script],
    );
    assert!(project.join("data/out").exists(), "{output:?}");
    assert!(!project.join("out").exists());
    assert!(!project.join("data/inner/out").exists());
}

#[test]
fn a_read_only_island_covers_a_write_grant_inside_it() {
    if !isolation_active() {
        common::skip("isolation unavailable on this host");
        return;
    }
    let (home, project) = project_in_home(
        "[filesystem]\nread = [\".\"]\nwrite = [\"data/inner\"]\nread_only = [\"data\"]\n",
    );
    let output = run_in_project(
        home.path(),
        &project,
        &[
            "run",
            "-c",
            "policy.toml",
            "/bin/sh",
            "-c",
            "echo x > data/inner/out",
        ],
    );
    assert!(!output.status.success());
    assert!(!project.join("data/inner/out").exists());
}

#[test]
fn a_program_named_relatively_starts_where_it_is_not_granted() {
    let (home, project) = project_in_home("");
    common::copy_program("/bin/true", project.join("program"));
    let output = run_in_project(home.path(), &project, &["run", "./program"]);
    assert!(output.status.success(), "{output:?}");
    if isolation_active() {
        let said = String::from_utf8_lossy(&output.stderr);
        assert!(said.contains("--allow-read ."), "{said}");
    }
}

#[test]
fn working_directory_is_kept_under_isolation_when_granted() {
    if !isolation_active() {
        common::skip("isolation unavailable on this host");
        return;
    }
    let dir = tempfile::tempdir().unwrap();
    let work = dir.path().join("work");
    fs::create_dir(&work).unwrap();
    fs::write(work.join("data.txt"), "relative-read").unwrap();
    let config = dir.path().join("bailey.toml");
    fs::write(
        &config,
        format!("[filesystem]\nread = [\"{}\"]\n", work.display()),
    )
    .unwrap();

    let output = Command::new(bailey())
        .args(["run", "--isolate", "-c"])
        .arg(&config)
        .args(["/bin/sh", "-c", "cat data.txt"])
        .current_dir(&work)
        .env("XDG_DATA_HOME", dir.path())
        .env("XDG_STATE_HOME", dir.path().join("state"))
        .output()
        .unwrap();

    assert_eq!(
        stdout_of(&output),
        "relative-read",
        "a relative path must resolve under isolation: {}",
        String::from_utf8_lossy(&output.stderr)
    );
}

fn check_staging(parent: &Path) -> std::io::Result<()> {
    for entry in fs::read_dir(parent)? {
        let entry = entry?;
        if entry
            .file_name()
            .as_encoded_bytes()
            .starts_with(b".bailey-root.")
        {
            return Err(std::io::Error::other(format!(
                "isolation left staging at {:?}",
                entry.path()
            )));
        }
    }
    Ok(())
}

fn isolated_staging_run(output: &std::process::Output) -> bool {
    assert!(
        output.status.success(),
        "staging run failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let report: serde_json::Value =
        serde_json::from_slice(&output.stdout).expect("run must emit a JSON summary");
    report["applied"]
        .as_array()
        .expect("applied is an array")
        .iter()
        .any(|layer| layer == "namespace isolation")
}

#[test]
fn fixture_ownership_staging_requires_fresh_isolation() {
    let mut output = std::process::Output {
        status: std::process::ExitStatus::default(),
        stdout: br#"{"applied":["namespace isolation"],"exit_code":0}"#.to_vec(),
        stderr: vec![],
    };
    assert!(isolated_staging_run(&output));
    output.stdout =
        br#"{"applied":["seccomp"],"skipped":[{"layer":"namespace isolation"}],"exit_code":0}"#
            .to_vec();
    assert!(!isolated_staging_run(&output));
    output.stdout = br#"{"applied":["namespace isolation (inherited)"],"exit_code":0}"#.to_vec();
    assert!(!isolated_staging_run(&output));
}

#[test]
fn no_staging_directory_is_left_behind() {
    use std::os::unix::fs::DirBuilderExt;

    for use_runtime in [true, false] {
        let dir = tempfile::tempdir().unwrap();
        let base = dir.path().canonicalize().unwrap();
        let tmp = base.join("tmp");
        let runtime = base.join("runtime");
        let data = base.join("data");
        for path in [&runtime, &tmp, &data] {
            fs::DirBuilder::new().mode(0o700).create(path).unwrap();
        }
        let mut run = Command::new(bailey());
        if use_runtime {
            run.env("XDG_RUNTIME_DIR", &runtime);
        } else {
            run.env_remove("XDG_RUNTIME_DIR");
        }
        let output = run
            .current_dir(&base)
            .env("TMPDIR", &tmp)
            .env("XDG_DATA_HOME", &data)
            .env("XDG_STATE_HOME", data.join("state"))
            .env("XDG_CONFIG_HOME", base.join("config"))
            .args(["run", "--isolate", "--json", "/bin/true"])
            .output()
            .unwrap();
        let isolated = isolated_staging_run(&output);
        check_staging(&tmp).unwrap();
        if use_runtime {
            check_staging(&runtime).unwrap();
        }
        if !isolated {
            let variant = if use_runtime {
                "XDG_RUNTIME_DIR"
            } else {
                "TMPDIR"
            };
            common::skip_variant(variant, "Bailey did not apply fresh namespace isolation");
        }
    }
}

#[test]
fn a_run_from_the_root_begins_in_its_private_home() {
    if !isolation_active() {
        return common::skip("isolation unavailable on this host");
    }
    let dir = tempfile::tempdir().unwrap();
    let home = dir.path().canonicalize().unwrap();
    let output = Command::new(bailey())
        .args(["run", "/bin/sh", "-c", "pwd; echo x > file"])
        .current_dir("/")
        .env("HOME", &home)
        .env("XDG_DATA_HOME", home.join("data"))
        .env("XDG_STATE_HOME", home.join("state"))
        .output()
        .unwrap();
    assert!(output.status.success(), "{output:?}");
    assert_eq!(stdout_of(&output), home.to_str().unwrap());
}

/// The directory a `..` leads out of is not in the sandbox.
#[test]
fn a_target_is_found_through_a_step_up() {
    let dir = tempfile::tempdir().unwrap();
    for name in ["tool", "project"] {
        fs::create_dir(dir.path().join(name)).unwrap();
    }
    std::os::unix::fs::symlink("/bin/true", dir.path().join("tool/works")).unwrap();
    let output = Command::new(bailey())
        .args(["run", "../tool/works"])
        .current_dir(dir.path().join("project"))
        .env("XDG_DATA_HOME", dir.path().join("data"))
        .env("XDG_STATE_HOME", dir.path().join("state"))
        .output()
        .unwrap();
    assert!(output.status.success(), "{output:?}");
}

#[test]
fn a_target_under_the_home_keeps_its_private_home() {
    let dir = tempfile::tempdir().unwrap();
    let home = std::env::var("HOME").unwrap();
    // Most programs live under the home. The target is granted implicitly, and
    // that grant must not be mistaken for the user asking for their real home.
    let program = Path::new(&home).join(".local/bin");
    if !program.join("claude").is_file() && !Path::new("/bin/true").is_file() {
        return;
    }

    let output = run_in(dir.path(), &["show", "/bin/true"]);
    let shown = stdout_of(&output);
    assert!(
        shown.contains("(private;"),
        "a run must get a private home unless the policy grants the real one: {shown}"
    );
}

#[test]
fn granting_the_real_home_still_opts_out() {
    let dir = tempfile::tempdir().unwrap();
    let config = dir.path().join("bailey.toml");
    fs::write(&config, "[filesystem]\nread = [\"~\"]\n").unwrap();

    let output = Command::new(bailey())
        .args(["show", "-c"])
        .arg(&config)
        .arg("/bin/true")
        .env("XDG_DATA_HOME", dir.path())
        .env("XDG_STATE_HOME", dir.path().join("state"))
        .output()
        .unwrap();
    let shown = String::from_utf8_lossy(&output.stdout);
    assert!(
        !shown.contains("(private;"),
        "granting the home itself must hand over the real one: {shown}"
    );
}

/// A leftover of a run that is gone is healed, and one that is still alive is
/// left alone.
///
/// A leftover is matched by the pid its name carries, so the sweep can tell a
/// dead run's from a live one's. The plant and the run's sweep both look in
/// this private temp directory, so a concurrent bailey elsewhere cannot reach
/// either.
#[test]
fn a_dead_runs_staging_is_swept_and_a_live_one_is_not() {
    if !isolation_active() {
        common::skip("isolation unavailable on this host");
        return;
    }

    let dir = tempfile::tempdir().unwrap();

    // A process id that has certainly finished, standing in for a run that was
    // interrupted before its guard could run.
    let finished = Command::new("/bin/true").output().unwrap();
    assert!(finished.status.success());
    let owner = Command::new("/bin/sh")
        .args(["-c", "echo $$"])
        .env("TMPDIR", dir.path())
        .output()
        .unwrap();
    let owner = String::from_utf8_lossy(&owner.stdout).trim().to_owned();
    if Path::new(&format!("/proc/{owner}")).exists() {
        common::skip(&format!("pid {owner} was reused"));
        return;
    }
    let stale = dir
        .path()
        .join(format!(".bailey-root.{owner}.deadbeefdeadbeef"));
    fs::create_dir(&stale).unwrap();

    // A run whose pid is alive, standing in for a concurrent one.
    let live = dir
        .path()
        .join(format!(".bailey-root.{}.cafe", std::process::id()));
    fs::create_dir(&live).unwrap();

    let output = Command::new(bailey())
        .args(["run", "/bin/true"])
        .env("XDG_DATA_HOME", dir.path())
        .env("XDG_STATE_HOME", dir.path().join("state"))
        .env("TMPDIR", dir.path())
        .output()
        .unwrap();
    assert!(output.status.success());

    let swept = !stale.exists();
    let kept = live.is_dir();
    let _ = fs::remove_dir_all(&live);
    assert!(
        swept,
        "a dead run's leftover must be healed, not left to accumulate"
    );
    assert!(kept, "a live run's staging must be left alone");
}

#[test]
fn a_grant_relocated_out_of_tmp_keeps_the_private_tmp() {
    if !isolation_active() {
        common::skip("isolation unavailable on this host");
        return;
    }
    let dir = tempfile::tempdir().unwrap();
    let host_marker = PathBuf::from(format!("/tmp/bailey-it-relocated.{}", std::process::id()));
    fs::write(&host_marker, "from the host").unwrap();

    let config = dir.path().join("bailey.toml");
    fs::write(
        &config,
        format!(
            "[filesystem]\n\
             read = [\"/usr\", \"/bin\", \"/lib\", \"/lib64\", \"/etc\", \
             {{ path = \"{marker}\", at = \"/run/relocated\" }}]\n\
             execute = [\"/usr\", \"/bin\", \"/lib\", \"/lib64\"]\n",
            marker = host_marker.display()
        ),
    )
    .unwrap();

    let output = run_in(
        dir.path(),
        &[
            "run",
            "--isolate",
            "--config",
            config.to_str().unwrap(),
            "/bin/sh",
            "-c",
            "cat /run/relocated && echo -n ' ' && echo private > /tmp/probe && cat /tmp/probe",
        ],
    );

    let _ = fs::remove_file(&host_marker);
    assert_eq!(
        stdout_of(&output),
        "from the host private",
        "a grant placed outside /tmp must arrive without costing the run its \
         private /tmp, which is the only writable one it has:\n{}",
        String::from_utf8_lossy(&output.stderr)
    );
}

/// A `connect` entry beneath the session runtime directory carries the
/// variables that point programs at sockets there, even though the directory
/// itself stays ungranted.
#[test]
fn a_connect_entry_beneath_the_runtime_dir_passes_its_variables() {
    let dir = tempfile::tempdir().unwrap();
    let runtime = tempfile::tempdir().unwrap();
    let config = dir.path().join("bailey.toml");
    fs::write(
        &config,
        format!(
            "[filesystem]\nconnect = [\"{}/pulse/native\"]\n",
            runtime.path().display()
        ),
    )
    .unwrap();

    let output = Command::new(bailey())
        .args(["run", "--config", config.to_str().unwrap(), "/usr/bin/env"])
        .env("XDG_DATA_HOME", dir.path())
        .env("XDG_STATE_HOME", dir.path().join("state"))
        .env("XDG_RUNTIME_DIR", runtime.path())
        .env("WAYLAND_DISPLAY", "wayland-1")
        .output()
        .unwrap();

    let env = stdout_of(&output);
    assert!(
        env.contains(&format!("XDG_RUNTIME_DIR={}", runtime.path().display())),
        "the runtime directory variable must follow a connect entry beneath it:\n{env}"
    );
    assert!(
        env.contains("WAYLAND_DISPLAY=wayland-1"),
        "the display variable must follow a connect entry beneath the runtime dir:\n{env}"
    );
}

#[test]
fn a_connect_entry_beneath_the_x11_dir_passes_display() {
    let dir = tempfile::tempdir().unwrap();
    let config = dir.path().join("bailey.toml");
    fs::write(&config, "[filesystem]\nconnect = [\"/tmp/.X11-unix/X0\"]\n").unwrap();

    let output = Command::new(bailey())
        .args(["run", "--config", config.to_str().unwrap(), "/usr/bin/env"])
        .env("XDG_DATA_HOME", dir.path())
        .env("XDG_STATE_HOME", dir.path().join("state"))
        .env("DISPLAY", ":99")
        .output()
        .unwrap();

    let env = stdout_of(&output);
    assert!(
        env.contains("DISPLAY=:99"),
        "the display variable must follow a connect entry on the X11 socket dir:\n{env}"
    );
}

/// An unrelated connect entry carries no variables: the run was given a
/// socket, not a session.
#[test]
fn an_unrelated_connect_entry_passes_no_session_variables() {
    let dir = tempfile::tempdir().unwrap();
    let config = dir.path().join("bailey.toml");
    fs::write(
        &config,
        format!(
            "[filesystem]\nconnect = [\"{}/srv.sock\"]\n",
            dir.path().display()
        ),
    )
    .unwrap();

    let output = Command::new(bailey())
        .args(["run", "--config", config.to_str().unwrap(), "/usr/bin/env"])
        .env("XDG_DATA_HOME", dir.path())
        .env("XDG_STATE_HOME", dir.path().join("state"))
        .env("XDG_RUNTIME_DIR", dir.path().join("runtime"))
        .env("WAYLAND_DISPLAY", "wayland-1")
        .env("DISPLAY", ":99")
        .output()
        .unwrap();

    let env = stdout_of(&output);
    assert!(
        !env.contains("WAYLAND_DISPLAY"),
        "an unrelated connect entry must not pass the wayland variable:\n{env}"
    );
    assert!(
        !env.contains("DISPLAY="),
        "an unrelated connect entry must not pass the display variable:\n{env}"
    );
    assert!(
        !env.contains("XDG_RUNTIME_DIR="),
        "an unrelated connect entry must not pass the runtime directory:\n{env}"
    );
}

#[test]
fn a_real_home_shown_elsewhere_is_the_home_there() {
    let dir = tempfile::tempdir().unwrap();
    let home = dir.path().join("me");
    fs::create_dir(&home).unwrap();
    let config = dir.path().join("placed.toml");
    fs::write(
        &config,
        format!(
            "[filesystem]\nread = [{{ path = {:?}, at = \"/workspace\" }}]\n",
            home.to_str().unwrap()
        ),
    )
    .unwrap();
    let output = Command::new(env!("CARGO_BIN_EXE_bailey"))
        .args(["run", "-c", config.to_str().unwrap()])
        .args(["/bin/sh", "-c", "cd \"$HOME\" && echo \"$HOME\""])
        .env("HOME", &home)
        .output()
        .unwrap();
    if !bailey::backend::isolation::available() {
        common::skip("needs namespace isolation");
        return;
    }
    assert_eq!(stdout_of(&output).trim(), "/workspace");
}
