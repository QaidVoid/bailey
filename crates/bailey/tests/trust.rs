//! Integration tests for the trust gate on discovered configuration.

mod common;

use std::fs;
use std::path::Path;
use std::process::{Command, Output};

fn bailey() -> &'static str {
    env!("CARGO_BIN_EXE_bailey")
}

/// Run bailey with a trust store of its own, so a test never reads or writes
/// the store belonging to whoever is running the suite.
fn run(store: &Path, cwd: &Path, args: &[&str]) -> Output {
    Command::new(bailey())
        .args(args)
        .current_dir(cwd)
        .env("XDG_DATA_HOME", store)
        .env("XDG_STATE_HOME", store.join("state"))
        .output()
        .unwrap()
}

fn stdout(output: &Output) -> String {
    String::from_utf8_lossy(&output.stdout).into_owned()
}

/// A project directory whose config grants read on a marker path.
fn project(dir: &Path) -> (std::path::PathBuf, std::path::PathBuf) {
    let marker = dir.join("marker-dir");
    fs::create_dir(&marker).unwrap();
    let config = dir.join("bailey.toml");
    fs::write(
        &config,
        format!("[filesystem]\nread = [\"{}\"]\n", marker.display()),
    )
    .unwrap();
    (config, marker)
}

#[test]
fn a_discovered_config_applies_only_once_trusted() {
    let dir = tempfile::tempdir().unwrap();
    let store = tempfile::tempdir().unwrap();
    let (config, marker) = project(dir.path());

    let before = run(store.path(), dir.path(), &["show", "/usr/bin/true"]);
    let shown = stdout(&before);
    assert!(
        shown.contains("not applied"),
        "an untrusted config must be reported: {shown}"
    );
    assert!(
        !shown.contains(&marker.display().to_string()),
        "and must grant nothing: {shown}"
    );

    let accepted = run(
        store.path(),
        dir.path(),
        &["trust", &config.display().to_string()],
    );
    assert!(
        accepted.status.success(),
        "trusting must succeed: {}",
        String::from_utf8_lossy(&accepted.stderr)
    );

    let after = run(store.path(), dir.path(), &["show", "/usr/bin/true"]);
    let shown = stdout(&after);
    assert!(
        shown.contains(&marker.display().to_string()),
        "a trusted config must contribute its grants: {shown}"
    );
    assert!(
        !shown.contains("not applied"),
        "and must not be reported as skipped: {shown}"
    );
}

#[test]
fn editing_a_trusted_config_revokes_it() {
    let dir = tempfile::tempdir().unwrap();
    let store = tempfile::tempdir().unwrap();
    let (config, marker) = project(dir.path());

    run(
        store.path(),
        dir.path(),
        &["trust", &config.display().to_string()],
    );
    fs::write(&config, "[filesystem]\nread = [\"/\"]\n").unwrap();

    let shown = stdout(&run(store.path(), dir.path(), &["show", "/usr/bin/true"]));
    assert!(
        shown.contains("changed since you trusted it"),
        "an edited config must say why it stopped applying: {shown}"
    );
    assert!(
        !shown.contains(&marker.display().to_string()),
        "and must contribute nothing: {shown}"
    );

    let listed = stdout(&run(store.path(), dir.path(), &["trust", "--list"]));
    assert!(
        listed.contains("changed") && listed.contains(&config.display().to_string()),
        "the listing must show that the recorded file no longer verifies: {listed}"
    );
}

#[test]
fn trust_can_be_withdrawn() {
    let dir = tempfile::tempdir().unwrap();
    let store = tempfile::tempdir().unwrap();
    let (config, marker) = project(dir.path());
    let path = config.display().to_string();

    run(store.path(), dir.path(), &["trust", &path]);
    let listed = stdout(&run(store.path(), dir.path(), &["trust", "--list"]));
    assert!(listed.contains("ok"), "{listed}");

    let withdrawn = run(store.path(), dir.path(), &["untrust", &path]);
    assert!(withdrawn.status.success(), "untrust must succeed");

    let shown = stdout(&run(store.path(), dir.path(), &["show", "/usr/bin/true"]));
    assert!(
        !shown.contains(&marker.display().to_string()),
        "a withdrawn config must stop contributing: {shown}"
    );

    let again = run(store.path(), dir.path(), &["untrust", &path]);
    assert!(
        !again.status.success(),
        "withdrawing what was never trusted must say so rather than pass silently"
    );
}

#[test]
fn an_explicitly_named_config_needs_no_trust() {
    let dir = tempfile::tempdir().unwrap();
    let store = tempfile::tempdir().unwrap();
    let (config, marker) = project(dir.path());

    // Run from elsewhere, so the file can only arrive through `--config`.
    let elsewhere = tempfile::tempdir().unwrap();
    let shown = stdout(&run(
        store.path(),
        elsewhere.path(),
        &[
            "show",
            "--config",
            &config.display().to_string(),
            "/usr/bin/true",
        ],
    ));

    assert!(
        shown.contains(&marker.display().to_string()),
        "a config the user named on the command line applies as given: {shown}"
    );
}

#[test]
fn an_empty_store_lists_nothing() {
    let store = tempfile::tempdir().unwrap();
    let dir = tempfile::tempdir().unwrap();
    let listed = stdout(&run(store.path(), dir.path(), &["trust", "--list"]));
    assert!(listed.contains("no config files"), "{listed}");
}

#[test]
fn a_run_reports_a_skipped_config_without_waiting() {
    let dir = tempfile::tempdir().unwrap();
    let store = tempfile::tempdir().unwrap();
    project(dir.path());

    let output = run(
        store.path(),
        dir.path(),
        &["run", "--no-isolate", "/bin/true"],
    );
    let stderr = String::from_utf8_lossy(&output.stderr);

    assert!(
        output.status.success(),
        "an untrusted config narrows the policy rather than failing the run: {stderr}"
    );
    assert!(
        stderr.contains("not applying") && stderr.contains("bailey trust"),
        "the run must name the file and the command that would accept it: {stderr}"
    );
}

/// A file that could not apply is refused when it is accepted, not on the next
/// run.
#[test]
fn a_config_that_could_not_apply_is_not_trusted() {
    let dir = tempfile::tempdir().unwrap();
    let store = tempfile::tempdir().unwrap();
    let config = dir.path().join("bailey.toml");
    for (text, reason) in [
        ("[network]\negress_allow = [443]\n", "TOML parse error"),
        ("[resources]\nmemory = \"lots\"\n", "invalid config"),
    ] {
        fs::write(&config, text).unwrap();
        let output = run(store.path(), dir.path(), &["trust", "bailey.toml"]);
        let said = String::from_utf8_lossy(&output.stderr);
        assert!(!output.status.success());
        assert!(said.contains(reason), "{said}");
    }
    let listed = run(store.path(), dir.path(), &["trust", "--list"]);
    assert!(stdout(&listed).contains("no config files have been trusted"));
}

#[test]
fn a_store_that_cannot_be_read_is_not_replaced() {
    let dir = tempfile::tempdir().unwrap();
    let store = tempfile::tempdir().unwrap();
    let (config, _) = project(dir.path());
    let records = store.path().join("state/bailey/trusted.toml");
    fs::create_dir_all(records.parent().unwrap()).unwrap();
    fs::write(&records, "not a [store").unwrap();

    let output = run(
        store.path(),
        dir.path(),
        &["trust", config.to_str().unwrap()],
    );
    assert!(!output.status.success());
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(stderr.contains("could not be read"), "{stderr}");
    assert_eq!(fs::read_to_string(&records).unwrap(), "not a [store");
}

#[test]
fn a_config_found_and_named_applies_once() {
    let dir = tempfile::tempdir().unwrap();
    let store = tempfile::tempdir().unwrap();
    fs::write(
        dir.path().join("bailey.toml"),
        "[hooks]\npre_launch = [\"echo prepared\"]\n\
         [[fuse]]\nmount = \"mount-it\"\nat = \"/mnt/it\"\n",
    )
    .unwrap();

    let trusted = stdout(&run(store.path(), dir.path(), &["trust", "bailey.toml"]));
    assert!(trusted.contains("fuse: mount-it"), "{trusted}");
    let shown = stdout(&run(
        store.path(),
        dir.path(),
        &["show", "-c", "./bailey.toml", "/usr/bin/true"],
    ));
    assert_eq!(shown.matches("echo prepared").count(), 1, "{shown}");
    assert!(shown.contains("mount-it at /mnt/it"), "{shown}");
}

/// A home and a project whose trusted config grants both for writing.
struct Generous(tempfile::TempDir);

impl Generous {
    fn new() -> Option<Self> {
        if !bailey::backend::isolation::available() {
            common::skip("isolation unavailable on this host");
            return None;
        }
        let user = Self(tempfile::tempdir().unwrap());
        for name in ["home/.config", "home/.local", "proj", "elsewhere"] {
            fs::create_dir_all(user.path(name)).unwrap();
        }
        let grants = "[\".\", \"~/.config\", \"~/.local\"]";
        let config = format!("[filesystem]\nread = {grants}\nwrite = {grants}\n");
        fs::write(user.path("proj/bailey.toml"), config).unwrap();
        assert!(user.bailey(&["trust", "bailey.toml"]).status.success());
        Some(user)
    }

    fn path(&self, name: &str) -> std::path::PathBuf {
        self.0.path().join(name)
    }

    fn command(&self, args: &[&str]) -> Command {
        let mut command = Command::new(bailey());
        command
            .args(args)
            .current_dir(self.path("proj"))
            .env("HOME", self.path("home"))
            .env_remove("XDG_CONFIG_HOME")
            .env_remove("XDG_DATA_HOME")
            .env_remove("XDG_STATE_HOME");
        command
    }

    fn bailey(&self, args: &[&str]) -> Output {
        self.command(args).output().unwrap()
    }

    /// What `script` prints in a run, and what bailey says of it.
    fn run(&self, flags: &[&str], script: &str) -> (String, String) {
        let output = self.bailey(&[&["run"], flags, &["/bin/sh", "-c", script]].concat());
        let said = String::from_utf8_lossy(&output.stderr).into_owned();
        (stdout(&output), said)
    }
}

#[test]
fn a_target_cannot_change_what_a_later_run_goes_by() {
    let Some(user) = Generous::new() else {
        return;
    };
    let store = user.path("home/.local/state/bailey/trusted.toml");
    let trusted = fs::read_to_string(&store).unwrap();
    let script = "for it in bailey.toml ~/.config/bailey/config.toml ~/.config/bailey/profiles/x.toml; do \
                  mkdir -p \"${it%/*}\" 2>/dev/null; echo '# x' >> $it && echo wrote $it; \
                  echo '# x' > new; mv new $it && echo replaced $it; rm $it && echo removed $it; done; \
                  cat ~/.local/state/bailey/trusted.toml; \
                  for it in ~/.config/bailey ~/.local/state/bailey ~/.local/state; do \
                  mv $it ~/.config/moved && echo moved $it; done; \
                  echo x > ~/.config/other && echo x > ~/.local/state/other && echo done";
    let (printed, said) = user.run(&["--quiet"], script);
    assert_eq!(printed, "done\n", "{said}");
    assert_eq!(fs::read_to_string(&store).unwrap(), trusted);
    let config = user.path("home/.config/bailey");
    assert_eq!(fs::read_dir(config).unwrap().count(), 0);
    let (printed, said) = user.run(&["--quiet"], "cat other || echo x > other && echo again");
    assert_eq!(printed, "again\n", "the config still applies: {said}");
}

/// A mount on a file is gone once the file is replaced from outside.
#[test]
fn what_is_trusted_stays_out_of_reach_when_it_changes_during_a_run() {
    let Some(user) = Generous::new() else {
        return;
    };
    let script = "touch ready; until [ -e go ]; do sleep 0.05; done; \
                  echo '# x' >> ~/.local/state/bailey/trusted.toml || echo refused";
    let mut command = user.command(&["run", "--quiet", "/bin/sh", "-c", script]);
    let run = command
        .stdout(std::process::Stdio::piped())
        .spawn()
        .unwrap();
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(20);
    while !user.path("proj/ready").exists() {
        assert!(
            std::time::Instant::now() < deadline,
            "the run has not started"
        );
        std::thread::sleep(std::time::Duration::from_millis(20));
    }
    assert!(user.bailey(&["trust", "bailey.toml"]).status.success());
    fs::write(user.path("proj/go"), "").unwrap();
    assert_eq!(stdout(&run.wait_with_output().unwrap()), "refused\n");
}

#[test]
fn a_named_config_cannot_be_changed_either() {
    let Some(user) = Generous::new() else {
        return;
    };
    let named = user.path("proj/named.toml");
    fs::copy(user.path("proj/bailey.toml"), &named).unwrap();
    let script = "echo x > other && echo written; echo '# x' >> named.toml && echo changed";
    let (printed, said) = user.run(&["-c", "named.toml"], script);
    assert_eq!(printed, "written\n", "{said}");
    assert!(!said.contains("can replace"), "{said}");

    let link = user.path("proj/link.toml");
    std::os::unix::fs::symlink("named.toml", &link).unwrap();
    let (_, said) = user.run(&["-c", "link.toml"], "true");
    let expected = format!("can replace the link `{}`", link.display());
    assert!(said.contains(&expected), "{said}");
}

/// The change is one the user is asked about, so nothing has to refuse it.
#[test]
fn a_config_in_an_overlay_can_be_changed() {
    if !common::overlays() {
        return;
    }
    let Some(user) = Generous::new() else {
        return;
    };
    let script = "echo '# x' >> bailey.toml && cat bailey.toml";
    let (printed, said) = user.run(&["--dry-run", "--quiet"], script);
    assert!(printed.contains("# x"), "{said}");
    let config = fs::read_to_string(user.path("proj/bailey.toml")).unwrap();
    assert!(!config.contains("# x"));
}

#[test]
fn a_config_directory_that_is_a_link_is_warned_of() {
    let Some(user) = Generous::new() else {
        return;
    };
    let link = user.path("home/.config/bailey");
    std::os::unix::fs::symlink(user.path("elsewhere"), &link).unwrap();
    let expected = format!(
        "`{}` is a link in a directory the target can write",
        link.display()
    );
    let (printed, said) = user.run(&[], "echo started");
    assert_eq!(printed, "started\n");
    assert!(said.contains(&expected), "{said}");

    fs::remove_dir(user.path("elsewhere")).unwrap();
    let (printed, said) = user.run(&[], "echo started");
    assert_eq!(printed, "started\n", "a link that leads nowhere: {said}");
    assert!(said.contains(&expected), "{said}");
}

#[test]
fn a_dangling_directory_above_the_config_refuses_no_run() {
    let Some(user) = Generous::new() else {
        return;
    };
    fs::remove_dir(user.path("home/.config")).unwrap();
    std::os::unix::fs::symlink("gone", user.path("home/.config")).unwrap();
    let home = user.path("home").display().to_string();
    let (printed, said) = user.run(&["--allow-write", &home], "echo started");
    assert_eq!(printed, "started\n", "{said}");
}

/// Dotfiles are often kept elsewhere and linked one by one.
#[test]
fn a_profile_that_is_a_link_cannot_be_changed() {
    let Some(user) = Generous::new() else {
        return;
    };
    let profiles = user.path("home/.config/bailey/profiles");
    fs::create_dir_all(&profiles).unwrap();
    fs::write(user.path("proj/mine.toml"), "").unwrap();
    std::os::unix::fs::symlink(user.path("proj/mine.toml"), profiles.join("mine.toml")).unwrap();
    let script =
        "echo '# x' >> mine.toml && echo changed; mv mine.toml other && echo moved; echo done";
    let (printed, said) = user.run(&[], script);
    assert_eq!(printed, "done\n", "{said}");
    assert!(!said.contains("is a link in a directory"), "{said}");
}

#[test]
fn a_private_home_that_is_the_real_one_keeps_them_too() {
    let Some(user) = Generous::new() else {
        return;
    };
    std::os::unix::fs::symlink("home", user.path("alias")).unwrap();
    let script = "echo '# x' >> ~/.config/bailey/config.toml && echo changed; \
                  cat ~/.local/state/bailey/trusted.toml; \
                  for it in ~/.config ~/.local ~/.local/state; do mv $it ~/moved && echo moved $it; done; \
                  echo '# x' >> ~/named.toml && echo changed; \
                  echo x > ~/.config/other && echo done";
    for (home, configured) in [("home", "home"), ("home", "alias"), ("alias", "home")] {
        let named = user.path("home/named.toml");
        fs::write(
            &named,
            format!("home = \"{}\"\n", user.path(configured).display()),
        )
        .unwrap();
        let mut command = user.command(&["run", "-c", named.to_str().unwrap()]);
        command.args(["/bin/sh", "-c", script]);
        let output = command.env("HOME", user.path(home)).output().unwrap();
        let said = String::from_utf8_lossy(&output.stderr);
        assert_eq!(stdout(&output), "done\n", "{home} {configured}: {said}");
    }
    let home = user.path("home").display().to_string();
    let named = user.path("read.toml");
    fs::write(
        &named,
        format!("home = \"{home}\"\n[filesystem]\nread = [\"{home}\"]\n"),
    )
    .unwrap();
    let script = "cat .config/other; echo x > ~/new && echo written";
    let mut command = user.command(&["run", "-c", named.to_str().unwrap()]);
    command.args(["/bin/sh", "-c", script]).current_dir(&home);
    assert_eq!(
        stdout(&command.output().unwrap()),
        "x\n",
        "a grant takes its place"
    );
}
