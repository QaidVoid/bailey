//! Profiles that are combined, on the command line and in config files.
mod common;

use std::fs;
use std::os::unix::fs::PermissionsExt;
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
        self.command(args).output().unwrap()
    }

    fn command(&self, args: &[&str]) -> Command {
        let mut command = Command::new(env!("CARGO_BIN_EXE_bailey"));
        command
            .current_dir(self.path("work"))
            .env("HOME", self.path(""))
            .env("XDG_CONFIG_HOME", self.path("config"))
            .env("XDG_DATA_HOME", self.path("data"))
            .env("XDG_STATE_HOME", self.path("state"))
            .env_remove("RUSTUP_HOME")
            .env_remove("CARGO_HOME")
            .env_remove("PNPM_HOME")
            .env_remove("BUN_INSTALL")
            .env_remove("GOPATH")
            .env_remove("MISE_DATA_DIR")
            .stdin(Stdio::null())
            .args(args);
        command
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

/// Write a program called `name` that prints `says`.
fn program(path: PathBuf, says: &str) {
    fs::create_dir_all(path.parent().unwrap()).unwrap();
    fs::write(&path, format!("#!/bin/sh\necho {says}\n")).unwrap();
    fs::set_permissions(&path, fs::Permissions::from_mode(0o755)).unwrap();
}

#[test]
fn a_directory_is_searched_when_the_target_can_run_its_programs() {
    let user = User::new(
        "[filesystem]\nread = [\"~/tools\"]\nexecute = [\"~/tools\"]\n\
         [env]\npath = [\"~/tools\", \"~/other\", \"~/gone\"]\n",
        &[],
    );
    program(user.path("tools/true"), "mine");
    program(user.path("other/true"), "other");
    let output = user.bailey(&[
        "run",
        "--no-isolate",
        "--quiet",
        "/bin/sh",
        "-c",
        "echo $PATH",
    ]);
    let tools = user.path("tools").display().to_string();
    let usual = "/usr/local/bin:/usr/bin:/bin";
    assert_eq!(
        String::from_utf8(output.stdout).unwrap(),
        format!("{tools}:{usual}\n")
    );

    let shown = user.shown(&[]);
    let other = user.path("other").display().to_string();
    let gone = user.path("gone").display().to_string();
    assert!(shown.contains(&format!("  PATH={tools}:{usual}  (base)\n")));
    for said in [
        format!("  {other} is not on PATH: it is not granted for execution\n"),
        format!("  {gone} is not on PATH: there is no such directory\n"),
    ] {
        assert!(shown.contains(&said), "{shown}");
    }
    assert!(
        user.shown(&["--deny", &tools])
            .contains(&format!("  {tools} is not on PATH: it is denied\n"))
    );
}

#[test]
fn an_added_directory_comes_before_the_usual_ones() {
    let grant = |dir: &str| {
        format!(
            "[filesystem]\nread = [\"~/{dir}\"]\nexecute = [\"~/{dir}\"]\n\
             [env]\npath = [\"~/{dir}\"]\n"
        )
    };
    let (one, two) = (grant("one"), grant("two"));
    let user = User::new("", &[("one", &one), ("two", &two)]);
    program(user.path("one/uname"), "one");
    program(user.path("two/uname"), "two");
    let uname = |profiles: &[&str]| {
        let run = ["run", "--no-isolate", "--quiet"];
        let args = [&run[..], profiles, &["/usr/bin/env", "uname"]].concat();
        String::from_utf8(user.bailey(&args).stdout).unwrap()
    };
    assert_eq!(uname(&[]), "Linux\n");
    assert_eq!(uname(&["-p", "one"]), "one\n");
    assert_eq!(uname(&["-p", "one", "-p", "two"]), "two\n");
    fs::write(
        user.path("config/bailey/config.toml"),
        "[env]\nset = { PATH = \"/usr/bin:/bin\" }\n",
    )
    .unwrap();
    assert_eq!(uname(&["-p", "one"]), "Linux\n");
}

#[test]
fn a_directory_that_is_placed_elsewhere_is_searched_there() {
    if !bailey::backend::isolation::available() {
        common::skip("namespace isolation unavailable on this host");
        return;
    }
    let user = User::new("", &[]);
    program(user.path("tools/bin/hello"), "hello");
    let tools = user.path("tools").display().to_string();
    let config = format!(
        "[filesystem]\nread = [{{ path = \"{tools}\", at = \"/opt/tools\" }}]\n\
         execute = [{{ path = \"{tools}\", at = \"/opt/tools\" }}]\n\
         [env]\npath = [\"{tools}/bin\"]\n"
    );
    fs::write(user.path("config/bailey/config.toml"), config).unwrap();
    let args = ["run", "--quiet", "/bin/sh", "-c", "hello; command -v hello"];
    let output = user.bailey(&args);
    assert_eq!(output.stdout, b"hello\n/opt/tools/bin/hello\n");
}

#[test]
fn a_star_finds_the_highest_version_first() {
    let user = User::new(
        "[filesystem]\nread = [\"~/node\"]\nexecute = [\"~/node\"]\n\
         [env]\npath = [\"~/node/*/bin\"]\n",
        &[],
    );
    for version in ["v9.11.0", "v22.4.1", "v22.10.0"] {
        fs::create_dir_all(user.path("node").join(version).join("bin")).unwrap();
    }
    let node = user.path("node").display().to_string();
    let order = format!("PATH={node}/v22.10.0/bin:{node}/v22.4.1/bin:{node}/v9.11.0/bin:");
    let shown = user.shown(&[]);
    assert!(shown.contains(&order), "{shown}");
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

/// Where each toolchain is found, by the profile that grants it.
const LAYOUTS: &[(&str, &str, &str)] = &[
    ("rust", ".cargo/bin", "cargo"),
    ("node", ".nvm/versions/node/v22.4.1/bin", "node"),
    (
        "node",
        ".local/share/fnm/node-versions/v22.4.1/installation/bin",
        "node",
    ),
    (
        "node",
        ".fnm/node-versions/v20.0.0/installation/bin",
        "node",
    ),
    ("node", ".volta/bin", "node"),
    ("node", "n/bin", "node"),
    ("node", ".local/share/pnpm", "pnpm"),
    ("node", ".yarn/bin", "yarn"),
    ("node", ".bun/bin", "bun"),
    ("python", ".pyenv/shims", "python3.99"),
    ("python", ".local/bin", "uv"),
    ("python", ".local/bin", "poetry"),
    ("go", "sdk/go1.99.0/bin", "gofmt1.99"),
    ("go", ".goenv/shims", "gofmt1.99"),
    ("go", "go/bin", "gopls"),
    ("mise", ".local/share/mise/shims", "node"),
    ("mise", ".local/bin", "mise"),
];

#[test]
fn a_toolchain_of_the_home_runs_and_cannot_be_written() {
    let mut run = vec!["run", "--quiet"];
    if !bailey::backend::isolation::available() {
        common::skip("namespace isolation unavailable on this host");
        run.push("--no-isolate");
    }
    for (profile, dir, name) in LAYOUTS {
        let user = User::new("", &[]);
        let path = user.path(dir).join(name);
        program(path.clone(), "found");
        let script = format!("{name}; echo broken 2>/dev/null >{}", path.display());
        let args = [&run[..], &["-p", profile, "/bin/sh", "-c", &script]].concat();
        let output = user.bailey(&args);
        let said = String::from_utf8_lossy(&output.stderr);
        assert_eq!(output.stdout, b"found\n", "{profile} {dir}: {said}");
        assert!(!output.status.success(), "{profile} {dir}");
        let kept = fs::read_to_string(&path).unwrap();
        assert!(kept.contains("found"), "{profile} {dir}");
    }
}

#[test]
fn the_project_profile_reaches_the_project_alone() {
    let mut run = vec!["run", "--quiet", "-p", "project"];
    if !bailey::backend::isolation::available() {
        common::skip("namespace isolation unavailable on this host");
        run.push("--no-isolate");
    }
    let user = User::new("", &[]);
    fs::write(user.path("private"), "words").unwrap();
    program(user.path("work/tool"), "runs");
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let script = format!(
        "./tool; echo made > made; cat {} 2>/dev/null; \
         (exec 3<>/dev/tcp/127.0.0.1/{port}) 2>/dev/null && echo connected; true",
        user.path("private").display()
    );
    let output = user.bailey(&[&run[..], &["/bin/bash", "-c", &script]].concat());
    assert_eq!(
        String::from_utf8_lossy(&output.stdout),
        "runs\n",
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert_eq!(
        fs::read_to_string(user.path("work/made")).unwrap(),
        "made\n"
    );
}

#[test]
fn the_project_profile_warns_in_a_home() {
    let user = User::new("", &[]);
    let args = ["run", "--no-isolate", "-p", "project", "/bin/true"];
    let warns = |dir: &str| {
        let mut command = user.command(&args);
        let output = command.current_dir(user.path(dir)).output().unwrap();
        String::from_utf8_lossy(&output.stderr).contains("covers your whole home")
    };
    assert!(warns(""));
    assert!(!warns("work"));
}

#[test]
fn a_shim_of_a_program_that_is_gone_is_named() {
    let user = User::new("", &[]);
    let shims = user.path(".local/share/mise/shims");
    fs::create_dir_all(&shims).unwrap();
    let gone = user.path(".local/bin/mise");
    for name in ["node", "npm"] {
        std::os::unix::fs::symlink(&gone, shims.join(name)).unwrap();
    }
    let shown = user.shown(&["-p", "mise"]);
    let said = format!(
        "  {} has programs that are links to {}, which does not exist\n",
        shims.display(),
        gone.display()
    );
    assert_eq!(shown.matches(&said).count(), 1, "{shown}");
}

/// A login that a package manager keeps for one installed version.
#[test]
fn a_toolchain_comes_without_the_logins_kept_beside_a_version() {
    if !bailey::backend::isolation::available() {
        common::skip("needs user namespaces");
        return;
    }
    let user = User::new("", &[]);
    for (profile, version, login) in [
        ("node", ".nvm/versions/node/v24.1.0", "etc/npmrc"),
        (
            "node",
            ".local/share/fnm/node-versions/v24.1.0/installation",
            "etc/npmrc",
        ),
        ("node", ".volta/tools/image/node/24.1.0", "etc/npmrc"),
        ("node", "n", "etc/npmrc"),
        ("node", ".local/share/pnpm/nodejs/24.1.0", "etc/npmrc"),
        ("python", ".pyenv/versions/3.14.1/envs/web", "pip.conf"),
        (
            "mise",
            ".local/share/mise/installs/node/24.1.0",
            "etc/npmrc",
        ),
        (
            "mise",
            ".local/share/mise/installs/python/3.14.1",
            "pip.conf",
        ),
        ("mise", "mise-data/installs/node/24.1.0", "etc/npmrc"),
        ("python", ".pyenv/versions/3.14.1", "pip.conf"),
        (
            "python",
            ".local/share/uv/python/cpython-3.14.1:x",
            "pip.conf",
        ),
    ] {
        let version = user.path(version);
        let login = version.join(login);
        fs::create_dir_all(login.parent().unwrap()).unwrap();
        fs::write(version.join("tool"), "the tool\n").unwrap();
        fs::write(&login, "a token\n").unwrap();
        let latest = version.with_file_name("latest");
        let _ = fs::remove_file(&latest);
        std::os::unix::fs::symlink(version.file_name().unwrap(), &latest).unwrap();
        let script = format!(
            "cat {}; cat {} {}",
            version.join("tool").display(),
            login.display(),
            latest.join(login.strip_prefix(&version).unwrap()).display()
        );
        let output = user
            .command(&["run", "-p", profile, "--", "/bin/sh", "-c", &script])
            .env("MISE_DATA_DIR", user.path("mise-data"))
            .output()
            .unwrap();
        let shown = String::from_utf8_lossy(&output.stdout);
        assert_eq!(shown, "the tool\n", "{profile} {}", login.display());
    }
}

#[test]
fn a_go_path_of_several_directories_is_left_out() {
    let user = User::new("", &[]);
    let output = user
        .command(&["run", "-p", "go", "--", "/bin/true"])
        .env("GOPATH", "/one:/two")
        .output()
        .unwrap();
    let said = String::from_utf8_lossy(&output.stderr);
    assert!(output.status.success(), "{said}");
}

#[test]
fn a_profile_says_nothing_about_a_manager_that_is_not_there() {
    let user = User::new("", &[]);
    for profile in ["rust", "node", "python", "go", "mise", "browser"] {
        let output = user.bailey(&["run", "-p", profile, "--", "/bin/true"]);
        let said = String::from_utf8_lossy(&output.stderr);
        assert!(output.status.success(), "{profile}: {said}");
        assert!(!said.contains("not set"), "{profile}: {said}");
    }
}

#[test]
fn a_denial_holds_through_a_link_and_for_every_name() {
    if !bailey::backend::isolation::available() {
        common::skip("needs user namespaces");
        return;
    }
    let user = User::new("", &[]);
    fs::create_dir_all(user.path("work/real/secret")).unwrap();
    fs::write(user.path("work/real/secret/key"), "a key\n").unwrap();
    fs::write(user.path("work/real/open"), "open\n").unwrap();
    fs::create_dir_all(user.path("elsewhere/secret")).unwrap();
    for (to, link) in [
        ("real", "work/link"),
        ("real/secret", "work/alias"),
        ("../elsewhere", "work/out"),
    ] {
        std::os::unix::fs::symlink(to, user.path(link)).unwrap();
    }
    let script = "cat real/open real/secret/key link/secret/key";
    let run = |denial: &str| {
        let policy = format!("[filesystem]\nread = [\".\"]\ndeny = [\"{denial}\"]\n");
        fs::write(user.path("work/policy.toml"), policy).unwrap();
        user.bailey(&["run", "-c", "policy.toml", "--", "/bin/sh", "-c", script])
    };
    for denial in ["link/secret", "*/secret", "real/secret/*", "alias"] {
        let output = run(denial);
        let said = String::from_utf8_lossy(&output.stderr);
        assert_eq!(output.stdout, b"open\n", "{denial}: {said}");
    }
    let output = run("out/secret");
    let said = String::from_utf8_lossy(&output.stderr);
    assert_eq!(output.stdout, b"open\na key\na key\n", "{said}");
    let output = run("real/*.pem");
    let said = String::from_utf8_lossy(&output.stderr);
    assert_eq!(output.status.code(), Some(125), "{said}");
    assert!(said.contains("a whole name"), "{said}");
    let said = String::from_utf8(run("real/none/*").stderr).unwrap();
    assert!(said.contains("matches nothing"), "{said}");
}

#[test]
fn the_project_is_the_one_a_link_leads_to() {
    let user = User::new("", &[]);
    std::os::unix::fs::symlink("work", user.path("link")).unwrap();
    let output = user
        .command(&[
            "run",
            "-p",
            "project",
            "--",
            "/bin/sh",
            "-c",
            "echo x > made",
        ])
        .current_dir(user.path("link"))
        .env("PWD", user.path("link"))
        .output()
        .unwrap();
    let said = String::from_utf8_lossy(&output.stderr);
    assert!(output.status.success(), "{said}");
    assert!(user.path("work/made").exists(), "{said}");
}

#[test]
fn a_denied_link_leaves_what_is_granted_elsewhere_alone() {
    if !bailey::backend::isolation::available() {
        common::skip("needs user namespaces");
        return;
    }
    let user = User::new("", &[]);
    fs::create_dir(user.path("work/real")).unwrap();
    fs::write(user.path("work/real/file"), "text\n").unwrap();
    let made = Command::new("mkfifo")
        .arg(user.path("work/real/pipe"))
        .status();
    assert!(made.unwrap().success());
    for (to, link) in [
        ("/dev/null", "work/history"),
        ("/usr/bin", "work/programs"),
        ("loop", "work/loop"),
        ("real/file", "work/file"),
        ("real", "work/same"),
        ("real/pipe", "work/pipe"),
    ] {
        std::os::unix::fs::symlink(to, user.path(link)).unwrap();
    }
    for (grant, denial, script, expected) in [
        (".", "history", "echo x > /dev/null && echo fine", "fine\n"),
        (".", "programs", "ls -d /usr/bin", "/usr/bin\n"),
        (".", "loop", "cat real/file", "text\n"),
        ("real/file", "file", "cat \"$1\"; echo fine", "text\nfine\n"),
        (
            ".",
            "pipe",
            "test -p \"${1%file}pipe\" || echo gone",
            "gone\n",
        ),
        ("file", "real/file", "cat \"$1\"; echo fine", "fine\n"),
        ("real", "/root/.ssh", "cat \"$1\"", "text\n"),
        ("real/file", "same/file", "cat \"$1\"; echo fine", "fine\n"),
    ] {
        let flags = ["run", "--allow-read", grant, "--deny", denial];
        let file = user.path("work/real/file");
        let mut command = user.command(&flags);
        command.args(["/bin/sh", "-c", script, "sh"]).arg(file);
        let output = command.output().unwrap();
        let said = String::from_utf8_lossy(&output.stderr);
        let shown = String::from_utf8_lossy(&output.stdout);
        assert_eq!(shown, expected, "{denial}: {said}");
    }
}

#[test]
fn a_grant_of_the_home_is_told_where_the_home_is_a_link() {
    let user = User::new("", &[]);
    std::os::unix::fs::symlink(".", user.path("home")).unwrap();
    let mut command = user.command(&["run", "-p", "project", "/bin/true"]);
    let command = command
        .current_dir(user.path(""))
        .env("HOME", user.path("home"));
    let said = String::from_utf8(command.output().unwrap().stderr).unwrap();
    assert!(said.contains("your whole home directory"), "{said}");
}

#[test]
fn a_denial_through_a_link_is_told_where_it_is_not_enforced() {
    let user = User::new("", &[]);
    fs::create_dir(user.path("work/real")).unwrap();
    fs::write(user.path("work/real/secret"), "a key\n").unwrap();
    std::os::unix::fs::symlink("real", user.path("work/link")).unwrap();
    for (grant, denial) in [
        ("real", "real/secret"),
        ("real", "link/secret"),
        ("link/secret", "real"),
    ] {
        let flags = [
            "run",
            "--no-isolate",
            "--allow-read",
            grant,
            "--deny",
            denial,
        ];
        let output = user.bailey(&[&flags[..], &["/bin/true"]].concat());
        let said = String::from_utf8_lossy(&output.stderr);
        assert!(said.contains("is not enforced"), "{grant} {denial}: {said}");
    }
}

#[test]
fn show_takes_the_command_of_a_run() {
    let user = User::new("", &[]);
    let command = [
        "show",
        "--deny",
        "/opt/here",
        "sh",
        "-c",
        "no-such.toml",
        "--quiet",
    ];
    let output = user.bailey(&command);
    let said = String::from_utf8_lossy(&output.stderr);
    assert!(output.status.success(), "{said}");
    assert!(
        String::from_utf8_lossy(&output.stdout).contains("/opt/here"),
        "{said}"
    );
}

#[test]
fn a_read_only_path_through_a_denied_link_stays_read_only() {
    if !bailey::backend::isolation::available() {
        common::skip("needs user namespaces");
        return;
    }
    let user = User::new("", &[]);
    for place in ["elsewhere/kept", "work/real/kept"] {
        fs::create_dir_all(user.path(place)).unwrap();
    }
    std::os::unix::fs::symlink("../elsewhere", user.path("work/out")).unwrap();
    std::os::unix::fs::symlink("real", user.path("work/in")).unwrap();
    for (kept, denied, place) in [
        ("out/kept", "out", "elsewhere/kept"),
        ("in/kept", "in", "work/real/kept"),
        ("real/kept", "real", "work/real/kept"),
        ("real", "real", "work/real/kept"),
    ] {
        let file = user.path(place).join("file");
        let mut command = user.command(&["run", "--allow-write", ".", "--allow-write"]);
        command.arg(user.path("elsewhere"));
        command.args(["--read-only", kept, "--deny", denied, "/bin/sh", "-c"]);
        command.args(["echo x > \"$1\"; echo ran", "sh"]).arg(&file);
        let output = command.output().unwrap();
        let said = String::from_utf8_lossy(&output.stderr);
        assert_eq!(output.stdout, b"ran\n", "{kept} {denied}: {said}");
        assert!(!file.exists(), "{kept} {denied}: {said}");
    }
}

#[test]
fn a_read_only_path_is_so_under_every_name_that_shows_it() {
    if !bailey::backend::isolation::available() {
        common::skip("needs user namespaces");
        return;
    }
    let all = "write = [\"~/ext\", { path = \"~/ext/sub\", at = \"/z\" }]";
    let hidden = "write = [\"~/ext\", { path = \"~/work\", at = \"~/ext/sub\" }, \
                  { path = \"~/ext/sub\", at = \"/z\" }]";
    let linked = "write = [{ path = \"~/work\", at = \"/x\" }, \"~/ext\"]";
    let through = "write = [\"~/work\", \"~/link/sub\"]";
    for (config, names) in [
        (
            format!("{all}\nread_only = [\"~/ext/sub/kept\"]"),
            &["ext/sub/kept", "/z/kept"][..],
        ),
        (
            format!("{all}\nread_only = [\"~/ext\"]"),
            &["ext", "ext/sub/kept", "/z", "/z/kept"],
        ),
        (format!("{hidden}\nread_only = [\"/z/kept\"]"), &["/z/kept"]),
        (
            format!("{linked}\nread_only = [\"/x/out/sub/kept\"]\ndeny = [\"/x/out\"]"),
            &["ext/sub/kept"],
        ),
        (
            format!("{through}\nread_only = [\"~/work/out/sub/kept\"]\ndeny = [\"~/work/out\"]"),
            &["link/sub/kept"],
        ),
    ] {
        let user = User::new("", &[]);
        fs::create_dir_all(user.path("ext/sub/kept")).unwrap();
        std::os::unix::fs::symlink("../ext", user.path("work/out")).unwrap();
        std::os::unix::fs::symlink("ext", user.path("link")).unwrap();
        fs::write(
            user.path("policy.toml"),
            format!("[filesystem]\n{config}\n"),
        )
        .unwrap();
        let mut command = user.command(&["run", "-c"]);
        command.arg(user.path("policy.toml"));
        let script = "for dir; do echo x > $dir/file; done; echo ran";
        command.args(["/bin/sh", "-c", script, "sh"]);
        command.args(names.iter().map(|name| user.path(name)));
        let output = command.output().unwrap();
        let said = String::from_utf8_lossy(&output.stderr);
        assert_eq!(output.stdout, b"ran\n", "{config}: {said}");
        assert_eq!(
            said.matches("Read-only file system").count(),
            names.len(),
            "{config}: {said}"
        );
        for place in ["ext/file", "ext/sub/file", "ext/sub/kept/file"] {
            assert!(!user.path(place).exists(), "{config}: {place}: {said}");
        }
    }
}
