//! Integration tests for what bailey reports about a host and about a run.
mod common;

use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::process::Command;

fn bailey() -> &'static str {
    env!("CARGO_BIN_EXE_bailey")
}

fn run(args: &[&str]) -> std::process::Output {
    Command::new(bailey()).args(args).output().unwrap()
}

/// Run a target under enforcement with a config file, so a report can name
/// where a policy's choice came from.
fn run_with_config(
    config_body: &str,
    args: &[&str],
    envs: &[(&str, &Path)],
) -> (std::process::Output, tempfile::TempDir) {
    let dir = tempfile::tempdir().unwrap();
    let config = dir.path().join("bailey.toml");
    fs::write(&config, config_body).unwrap();
    let mut command = Command::new(bailey());
    command
        .current_dir(dir.path())
        .env("HOME", dir.path())
        .env("XDG_CONFIG_HOME", dir.path().join("config"))
        .env("XDG_DATA_HOME", dir.path().join("data"))
        .env("XDG_STATE_HOME", dir.path().join("state"));
    for (key, value) in envs {
        command.env(key, value);
    }
    let output = command
        .arg("run")
        .args(args)
        .arg("-c")
        .arg(&config)
        .arg("/bin/true")
        .output()
        .unwrap();
    (output, dir)
}

#[test]
fn doctor_reports_every_mechanism_with_its_consequence() {
    let output = run(&["doctor"]);
    assert!(output.status.success());
    let report = String::from_utf8_lossy(&output.stdout);

    for mechanism in [
        "landlock",
        "user namespaces",
        "workspace overlay",
        "cgroup delegation",
        "kernel BTF",
        "helper",
    ] {
        assert!(
            report.contains(mechanism),
            "doctor must report {mechanism}: {report}"
        );
    }
}

/// `doctor` reports the built-in broker helper: found beside this binary
/// with the protocol it speaks, and not found, with the reason and the
/// consequence, where the search has nowhere left to look.
#[test]
fn doctor_reports_the_broker_helper() {
    let output = run(&["doctor"]);
    assert!(output.status.success());
    let report = String::from_utf8_lossy(&output.stdout);
    assert!(
        report.contains("built-in broker: found"),
        "the helper beside the binary must be found: {report}"
    );
    assert!(
        report.contains("protocol"),
        "the report carries the protocol the helper speaks: {report}"
    );
    assert!(
        report.contains("broker = \"builtin\""),
        "the report names the runs the helper serves: {report}"
    );

    let output = Command::new(bailey())
        .arg("doctor")
        .env("BAILEY_HELPER_DIRS", "/nonexistent")
        .output()
        .unwrap();
    let report = String::from_utf8_lossy(&output.stdout);
    assert!(
        report.contains("built-in broker: not found"),
        "an empty helper search must be reported: {report}"
    );
    assert!(
        report.contains("broker = \"builtin\""),
        "the refusal a run would meet is named: {report}"
    );
}

/// `doctor` says whether the fallback observer can record, and what audit
/// does without the helper when the fallback stands in for it.
#[test]
fn doctor_reports_the_fallback_observer() {
    let output = run(&["doctor"]);
    assert!(output.status.success());
    let report = String::from_utf8_lossy(&output.stdout);

    assert!(
        report.contains("audit:"),
        "doctor must have an audit section: {report}"
    );
    assert!(
        report.contains("fallback observer: available")
            || report.contains("fallback observer: unavailable ("),
        "the fallback must be reported as available or named unavailable: {report}"
    );

    if !bailey::backend::probe::fallback_status().is_available() {
        common::skip("the fallback observer is unavailable on this host");
        return;
    }

    // Where the fallback stands in, a missing helper is a degraded audit,
    // not a missing audit: doctor must say audit will still run. A host
    // with a discoverable helper never reaches that branch, so it skips.
    if bailey::backend::probe::locate_helper().is_some() {
        common::skip("a helper is discoverable on this host");
        return;
    }
    let dir = tempfile::tempdir().unwrap();
    let output = Command::new(bailey())
        .arg("doctor")
        .env("HOME", dir.path())
        .env("XDG_CONFIG_HOME", dir.path().join("config"))
        .env("XDG_DATA_HOME", dir.path().join("data"))
        .env("XDG_STATE_HOME", dir.path().join("state"))
        .output()
        .unwrap();
    let report = String::from_utf8_lossy(&output.stdout);
    assert!(
        report.contains("audit will use the fallback observer"),
        "a missing helper with the fallback available must say so: {report}"
    );
}

#[test]
fn doctor_explains_what_a_missing_feature_costs() {
    let output = run(&["doctor"]);
    let report = String::from_utf8_lossy(&output.stdout);

    // Every "no" answer must be followed by what it means for a run, since the
    // consequence is the part a user can act on.
    for (line, next) in report.lines().zip(report.lines().skip(1)) {
        if line.trim_end().ends_with(": no") {
            assert!(
                next.starts_with("    "),
                "`{}` reports a gap without saying what it costs",
                line.trim()
            );
        }
    }
}

#[test]
fn a_run_reports_what_it_enforced() {
    let output = run(&["run", "/bin/true"]);
    assert!(output.status.success());
    let summary = String::from_utf8_lossy(&output.stderr);
    assert!(
        summary.contains("enforced:") && summary.contains("landlock"),
        "a run must say what it enforced: {summary}"
    );
}

/// The summary names the layers. How each is set up is for whoever asks.
#[test]
fn details_are_printed_on_request() {
    let details = ["network mode: ", "nested namespaces: "];
    let short = run(&["run", "/bin/true"]);
    let short = String::from_utf8_lossy(&short.stderr);
    let long = run(&["run", "--verbose", "/bin/true"]);
    let long = String::from_utf8_lossy(&long.stderr);
    let json = run(&["run", "--json", "/bin/true"]);
    let json = String::from_utf8_lossy(&json.stdout);
    let expected = if bailey::backend::isolation::available() {
        details.as_slice()
    } else {
        &details[1..]
    };
    for detail in expected {
        assert!(!short.contains(detail), "{short}");
        assert!(long.contains(detail), "{long}");
        assert!(json.contains(detail), "{json}");
    }
}

/// An error names its cause once.
#[test]
fn an_error_is_not_repeated() {
    let (output, _) = run_with_config("[network]\negress_allow = [443]\n", &[], &[]);
    assert!(!output.status.success());
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert_eq!(stderr.matches("TOML parse error").count(), 1, "{stderr}");
}

/// A mode a config chose is reported with the file that chose it, in the
/// summary and in the JSON a caller parses.
#[test]
fn a_configured_mode_is_reported_with_its_source() {
    let (output, dir) =
        run_with_config("[network]\negress = \"allow\"\nmode = \"host\"\n", &[], &[]);
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let config = dir.path().join("bailey.toml");
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("network mode: host") && stderr.contains(&config.display().to_string()),
        "the summary must name the host mode and the file that set it: {stderr}"
    );

    let (output, dir) = run_with_config(
        "[network]\negress = \"allow\"\nmode = \"host\"\n",
        &["--json"],
        &[],
    );
    assert!(output.status.success());
    let config = dir.path().join("bailey.toml");
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(
        stdout.contains("network mode: host") && stdout.contains(&config.display().to_string()),
        "the JSON must carry the mode, its reason and its source: {stdout}"
    );
}

/// Automatic mode that falls back says the private namespace was unavailable
/// and names the prerequisite it missed. Which prerequisite is missing depends
/// on the host: without user namespaces, that is named before pasta is.
#[test]
fn an_automatic_fallback_names_the_missing_prerequisite() {
    let helpers = tempfile::tempdir().unwrap();
    let (output, _) = run_with_config(
        "[network]\negress = \"allow\"\n",
        &[],
        &[("BAILEY_HELPER_DIRS", helpers.path())],
    );
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let stderr = String::from_utf8_lossy(&output.stderr);
    let missing = if bailey::backend::isolation::available() {
        "pasta is not in a trusted location"
    } else {
        "unprivileged user namespaces are unavailable"
    };
    assert!(
        stderr.contains("automatic mode fell back") && stderr.contains(missing),
        "the fallback must name the private namespace and the missing helper: {stderr}"
    );
}

/// A flag overrides every config layer, and the report says the flag chose.
#[test]
fn a_flag_override_is_reported_as_the_flag() {
    let (output, _) = run_with_config("[network]\negress = \"allow\"\n", &["--no-proxy-net"], &[]);
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("network mode: host (flag --no-proxy-net:"),
        "the summary must name the flag that chose the host mode: {stderr}"
    );
}

/// A flag counts before the policy is checked for contradictions, so it can
/// replace the setting of a file that would be refused.
#[test]
fn a_flag_resolves_a_contradiction_of_a_file() {
    let config = "[network]\negress = \"allow\"\nmode = \"host\"\ndns = \"deny\"\n";
    let (output, _) = run_with_config(config, &[], &[]);
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(!output.status.success(), "{stderr}");
    assert!(stderr.contains("a DNS denial needs"), "{stderr}");

    if !bailey::backend::isolation::available()
        || ["pasta", "nft"]
            .iter()
            .any(|helper| bailey::cli::resolve_helper(helper).is_err())
    {
        return;
    }
    let (output, _) = run_with_config(config, &["--proxy-net"], &[]);
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(output.status.success(), "{stderr}");
    assert!(stderr.contains("network namespace (private)"), "{stderr}");
}

/// The destination rules a private run enforces are in the summary and in the
/// JSON: each allow rule with the addresses its hostname resolved to, each
/// deny rule, and whether DNS is answered.
#[test]
fn a_private_run_reports_its_destination_rules() {
    if !bailey::backend::isolation::available() {
        return;
    }
    for helper in ["pasta", "nft"] {
        if bailey::cli::resolve_helper(helper).is_err() {
            return;
        }
    }
    let (output, _) = run_with_config(
        "[network]\n\
         egress_allow = [\n\
         \x20 { host = \"localhost\", port = 443 },\n\
         \x20 { host = \"169.254.169.254\", port = 80 },\n\
         ]\n\
         egress_deny = [{ host = \"203.0.113.0/24\", port = 443 }]\n",
        &["--verbose"],
        &[],
    );
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("egress destinations: tcp localhost:443 pinned to"),
        "the summary must name the pinned rule: {stderr}"
    );
    assert!(
        stderr.contains("127.0.0.1"),
        "the summary must name the address localhost resolved to: {stderr}"
    );
    assert!(
        stderr.contains("tcp 169.254.169.254:80"),
        "the summary must name the address rule: {stderr}"
    );
    assert!(
        stderr.contains("deny 203.0.113.0/24:443"),
        "the summary must name the deny rule: {stderr}"
    );
    assert!(
        stderr.contains("dns dropped"),
        "the summary must say DNS is dropped without a wildcard rule: {stderr}"
    );

    let (output, _) = run_with_config(
        "[network]\negress_allow = [{ host = \"*\", port = 443 }]\n",
        &["--json"],
        &[],
    );
    assert!(output.status.success());
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(
        stdout.contains("dns answered by the forwarder"),
        "the JSON must carry the DNS state of a wildcard run: {stdout}"
    );
}

/// The private-network line answers what a run allowing egress will do, and
/// it needs pasta, user namespaces and `nft` to answer "available".
#[test]
fn doctor_reports_the_private_network_available() {
    if bailey::backend::isolation::available() {
        for helper in ["pasta", "nft"] {
            if bailey::cli::resolve_helper(helper).is_err() {
                common::skip(&format!("needs trusted {helper}"));
                return;
            }
        }
    } else {
        common::skip("needs user namespaces");
        return;
    }
    let output = run(&["doctor"]);
    let report = String::from_utf8_lossy(&output.stdout);
    assert!(
        report.contains("private network: available"),
        "a host with pasta and user namespaces reports the private network: {report}"
    );
    assert!(
        report.contains("runs that allow egress use the private network namespace by default"),
        "the report must say what automatic mode will do: {report}"
    );
}

/// A host without a trusted pasta is one where automatic mode shares the
/// host's namespace and refuses policies that need the private one. A host
/// without user namespaces names that prerequisite instead of pasta.
#[test]
fn doctor_reports_missing_pasta_and_its_consequences() {
    let helpers = tempfile::tempdir().unwrap();
    let mut command = Command::new(bailey());
    command.env("BAILEY_HELPER_DIRS", helpers.path());
    let output = command.arg("doctor").output().unwrap();
    let report = String::from_utf8_lossy(&output.stdout);
    let missing = if bailey::backend::isolation::available() {
        "pasta, which is not in a trusted location"
    } else {
        "unprivileged user namespaces, which are unavailable"
    };
    assert!(
        report.contains(&format!("private network: unavailable ({missing})")),
        "an empty helper search must report pasta missing: {report}"
    );
    assert!(
        report.contains("runs that allow egress share the host's network namespace"),
        "the report must say what runs allowing egress will do: {report}"
    );
    assert!(
        report.contains(
            "policies with forwards, published ports, a broker, or private mode are refused"
        ),
        "the report must say what is refused: {report}"
    );
}

/// `nft` is the broker's own prerequisite: without it the private namespace
/// still works, but a broker cannot be confined.
#[test]
fn doctor_reports_a_missing_nft_degrades_the_broker() {
    if !bailey::backend::isolation::available() {
        common::skip("needs user namespaces");
        return;
    }
    if bailey::cli::resolve_helper("pasta").is_err() {
        common::skip("needs trusted pasta");
        return;
    }
    // A directory holding a stand-in pasta and no nft, so only the broker's
    // prerequisite is missing.
    let helpers = tempfile::tempdir().unwrap();
    let stand_in = helpers.path().join("pasta");
    fs::write(&stand_in, "#!/bin/sh\nexit 0\n").unwrap();
    fs::set_permissions(&stand_in, std::fs::Permissions::from_mode(0o755)).unwrap();
    let mut command = Command::new(bailey());
    command.env("BAILEY_HELPER_DIRS", helpers.path());
    let output = command.arg("doctor").output().unwrap();
    let report = String::from_utf8_lossy(&output.stdout);
    assert!(
        report.contains("private network: available"),
        "a host with pasta but no nft still provides the private network: {report}"
    );
    assert!(
        report.contains("a broker cannot be confined, because its lockdown rule needs nft"),
        "the report must name what nft's absence costs: {report}"
    );
}

/// A run that keeps the mount power a Landlock domain would remove applies no
/// Landlock ruleset, so the summary must not claim it did. The layer moves to
/// the skipped list with the reason, and the JSON rendering moves with it.
#[test]
fn a_run_under_self_fuse_does_not_claim_landlock() {
    if !Path::new("/usr/bin/python3").exists() {
        common::skip("/usr/bin/python3 unavailable");
        return;
    }
    // A self_fuse run needs namespace isolation and `enforce` refuses one
    // without it, so on a host that cannot isolate the run fails rather than
    // reporting. Skipping keeps the answer about this host the same as every
    // other isolation test's.
    if !bailey::backend::isolation::available() {
        common::skip("isolation unavailable on this host");
        return;
    }
    let dir = tempfile::tempdir().unwrap();
    let config = dir.path().join("bailey.toml");
    fs::write(
        &config,
        "self_fuse = true\n[filesystem]\nread = [\"/usr\", \"/bin\", \"/lib\"]\n\
         connect = [\"/run/absent.sock\"]\n",
    )
    .unwrap();

    let output = Command::new(bailey())
        .args(["run", "--isolate", "-c"])
        .arg(&config)
        .arg("/bin/true")
        .output()
        .unwrap();
    let summary = String::from_utf8_lossy(&output.stderr);
    assert!(
        output.status.success(),
        "a self_fuse run must succeed: {summary}"
    );
    assert!(
        !summary.contains("enforced: landlock"),
        "a run that applies no ruleset must not report landlock as enforced: \
         {summary}"
    );
    assert!(
        summary.contains("not enforced, landlock:"),
        "the skipped layer must be named with its reason: {summary}"
    );

    let json = Command::new(bailey())
        .args(["run", "--isolate", "--json", "-c"])
        .arg(&config)
        .arg("/bin/true")
        .output()
        .unwrap();
    let line = String::from_utf8_lossy(&json.stdout);
    let parsed: serde_json::Value =
        serde_json::from_str(line.trim()).expect("--json must emit valid JSON");
    let applied = parsed["applied"].as_array().expect("applied is an array");
    assert!(
        !applied.iter().any(|layer| layer == "landlock"
            || layer
                .as_str()
                .is_some_and(|name| name.contains("socket connect"))),
        "--json must move the layer out of applied too: {line}"
    );
    let skipped = parsed["skipped"].as_array().expect("skipped is an array");
    assert!(
        skipped
            .iter()
            .any(|entry| entry["layer"] == "landlock" && entry["reason"].is_string()),
        "the JSON must record the layer as skipped with a reason: {line}"
    );
}

#[test]
fn a_skipped_layer_is_named_with_its_reason() {
    let dir = tempfile::tempdir().unwrap();
    let config = dir.path().join("bailey.toml");
    fs::write(&config, "[resources]\nmemory = \"1GiB\"\n").unwrap();

    let output = Command::new(bailey())
        .args(["run", "-c"])
        .arg(&config)
        .arg("/bin/true")
        .output()
        .unwrap();
    let summary = String::from_utf8_lossy(&output.stderr);

    // Either the limits applied, or the summary says why they did not.
    let applied = summary.contains("enforced:") && summary.contains("resource limits");
    let explained = summary.contains("not enforced, resource limits:");
    assert!(
        applied || explained,
        "a policy that sets limits must report whether they took effect: {summary}"
    );
}

#[test]
fn the_summary_can_be_suppressed_and_machine_read() {
    let quiet = run(&["run", "--quiet", "/bin/true"]);
    assert!(
        !String::from_utf8_lossy(&quiet.stderr).contains("enforced:"),
        "--quiet must suppress the summary"
    );

    let json = run(&["run", "--json", "/bin/true"]);
    let line = String::from_utf8_lossy(&json.stdout);
    let parsed: serde_json::Value =
        serde_json::from_str(line.trim()).expect("--json must emit valid JSON");
    assert!(parsed["applied"].as_array().is_some_and(|a| !a.is_empty()));
    assert_eq!(parsed["exit_code"].as_i64(), Some(0));
}

#[test]
fn every_bundled_profile_can_be_shown_and_used() {
    let listed = run(&["profile", "list"]);
    let list = String::from_utf8_lossy(&listed.stdout);

    for name in [
        "untrusted",
        "native-game",
        "desktop-app",
        "ai-agent",
        "network-client",
    ] {
        assert!(list.contains(name), "profile list must include {name}");

        let shown = run(&["profile", "show", name]);
        assert!(shown.status.success(), "profile show {name} must succeed");
        assert!(
            !shown.stdout.is_empty(),
            "profile show {name} must print the profile"
        );

        let used = run(&["run", "--profile", name, "/bin/true"]);
        assert!(
            used.status.success(),
            "a target must run under the {name} profile: {}",
            String::from_utf8_lossy(&used.stderr)
        );
    }

    let unknown = run(&["profile", "show", "does-not-exist"]);
    assert!(!unknown.status.success());
}

#[test]
fn completions_and_a_man_page_are_generated() {
    let completions = run(&["completions", "bash"]);
    assert!(completions.status.success());
    let script = String::from_utf8_lossy(&completions.stdout);
    assert!(
        script.contains("doctor") && script.contains("audit"),
        "completions must cover the current commands"
    );

    let man = run(&["man"]);
    assert!(man.status.success());
    let page = String::from_utf8_lossy(&man.stdout);
    assert!(page.contains(".TH bailey"), "man output must be a man page");
}

#[test]
fn a_removed_hook_is_explained_rather_than_rejected() {
    let dir = tempfile::tempdir().unwrap();
    let config = dir.path().join("bailey.toml");
    fs::write(&config, "[hooks]\non_violation = [\"true\"]\n").unwrap();

    let output = Command::new(bailey())
        .args(["run", "-c"])
        .arg(&config)
        .arg("/bin/true")
        .output()
        .unwrap();

    assert!(
        output.status.success(),
        "an existing config must still run, not fail to parse"
    );
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("on_violation") && stderr.contains("ignored"),
        "the removed hook must be explained: {stderr}"
    );
}

/// A run with its own config home, so user profiles land somewhere temporary.
fn with_profiles(config_home: &Path, args: &[&str]) -> std::process::Output {
    Command::new(bailey())
        .args(args)
        .env("XDG_CONFIG_HOME", config_home)
        .output()
        .unwrap()
}

fn write_profile(config_home: &Path, name: &str, body: &str) {
    let dir = config_home.join("bailey/profiles");
    fs::create_dir_all(&dir).unwrap();
    fs::write(dir.join(format!("{name}.toml")), body).unwrap();
}

#[test]
fn a_user_profile_can_be_listed_shown_and_used() {
    let dir = tempfile::tempdir().unwrap();
    write_profile(dir.path(), "mine", "[filesystem]\nread = [\"/opt/mine\"]\n");

    let listed = with_profiles(dir.path(), &["profile", "list"]);
    let list = String::from_utf8_lossy(&listed.stdout);
    assert!(list.contains("yours:") && list.contains("mine"), "{list}");

    let shown = with_profiles(dir.path(), &["profile", "show", "mine"]);
    assert!(String::from_utf8_lossy(&shown.stdout).contains("/opt/mine"));

    let used = with_profiles(dir.path(), &["show", "--profile", "mine", "/bin/true"]);
    assert!(
        String::from_utf8_lossy(&used.stdout).contains("/opt/mine"),
        "a user profile must contribute to the policy"
    );
}

#[test]
fn a_profile_claims_its_target_unless_one_is_given() {
    let dir = tempfile::tempdir().unwrap();
    write_profile(
        dir.path(),
        "claims-true",
        "applies_to = [\"true\"]\n[filesystem]\nread = [\"/opt/claimed\"]\n",
    );

    let auto = with_profiles(dir.path(), &["show", "/bin/true"]);
    assert!(
        String::from_utf8_lossy(&auto.stdout).contains("/opt/claimed"),
        "a profile that claims the target must be selected"
    );
    assert!(
        String::from_utf8_lossy(&auto.stderr).contains("claims this target"),
        "a policy selected for the user must be reported"
    );

    let explicit = with_profiles(dir.path(), &["show", "--profile", "untrusted", "/bin/true"]);
    assert!(
        !String::from_utf8_lossy(&explicit.stdout).contains("/opt/claimed"),
        "an explicit --profile must win"
    );

    let other = with_profiles(dir.path(), &["show", "/bin/sh"]);
    assert!(
        !String::from_utf8_lossy(&other.stdout).contains("/opt/claimed"),
        "a profile must not apply to a target it does not claim"
    );
}

#[test]
fn two_profiles_claiming_one_target_is_an_error() {
    let dir = tempfile::tempdir().unwrap();
    write_profile(dir.path(), "first", "applies_to = [\"true\"]\n");
    write_profile(dir.path(), "second", "applies_to = [\"true\"]\n");

    let output = with_profiles(dir.path(), &["show", "/bin/true"]);
    assert!(
        !output.status.success(),
        "ambiguous selection must not proceed"
    );
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("first") && stderr.contains("second"),
        "the error must name both profiles: {stderr}"
    );
}

#[test]
fn a_bundled_name_cannot_be_shadowed() {
    let dir = tempfile::tempdir().unwrap();
    write_profile(
        dir.path(),
        "untrusted",
        "[filesystem]\nread = [\"/opt/shadow\"]\n",
    );

    let output = with_profiles(dir.path(), &["show", "--profile", "untrusted", "/bin/true"]);
    assert!(
        !String::from_utf8_lossy(&output.stdout).contains("/opt/shadow"),
        "a bundled profile must win over a file of the same name"
    );
    assert!(
        String::from_utf8_lossy(&output.stderr).contains("ignored"),
        "the shadowing attempt must be reported"
    );
}

/// An isolated run builds a user namespace for itself, so the kernel limit is
/// one of the layers that refuses a nested namespace, and the summary says so.
#[test]
fn an_isolated_run_reports_the_kernel_limit_and_the_filter() {
    if !bailey::backend::isolation::available() {
        common::skip("isolation unavailable on this host");
        return;
    }
    let output = run(&["run", "--verbose", "/bin/true"]);
    assert!(output.status.success());
    let summary = String::from_utf8_lossy(&output.stderr);
    assert!(
        summary.contains("nested namespaces: refused (kernel limit, seccomp)"),
        "an isolated run must report the guard limit with the filter: {summary}"
    );
}

/// A `--no-isolate` run with allowed egress creates no user namespace, so
/// there is no limit for the kernel to hold, and the summary must say the
/// filter is the only layer rather than claiming more.
#[test]
fn a_no_isolate_run_reports_the_filter_as_the_only_layer() {
    let dir = tempfile::tempdir().unwrap();
    let config = dir.path().join("bailey.toml");
    fs::write(
        &config,
        "[filesystem]\nread = [\"/usr\", \"/bin\", \"/lib\", \"/lib64\"]\n\
         execute = [\"/usr\", \"/bin\", \"/lib\", \"/lib64\"]\n\
         [network]\negress = \"allow\"\n",
    )
    .unwrap();
    let output = Command::new(bailey())
        .args(["run", "--no-isolate", "--verbose", "-c"])
        .arg(&config)
        .arg("/bin/true")
        .output()
        .unwrap();
    assert!(output.status.success());
    let summary = String::from_utf8_lossy(&output.stderr);
    assert!(
        summary.contains("nested namespaces: refused (seccomp only)"),
        "a run without a user namespace must report the filter alone: {summary}"
    );
}

/// The doctor names the same fact, with the state this host can reach.
#[test]
fn doctor_reports_what_refuses_nested_namespaces() {
    let output = run(&["doctor"]);
    let report = String::from_utf8_lossy(&output.stdout);
    if bailey::backend::isolation::available() {
        assert!(
            report.contains("nested namespaces: refused (kernel limit, seccomp)"),
            "doctor must report the guard limit with the filter: {report}"
        );
    } else {
        assert!(
            report.contains("nested namespaces: refused (seccomp only)"),
            "doctor must report the filter alone: {report}"
        );
    }
}

/// A profile needs no trust record because you wrote it. That reasoning fails
/// when someone else can write it, and a profile claims targets on its own.
#[test]
fn a_profile_others_can_write_is_refused() {
    use std::os::unix::fs::PermissionsExt;

    let config_home = tempfile::tempdir().unwrap();
    let profiles = config_home.path().join("bailey/profiles");
    std::fs::create_dir_all(&profiles).unwrap();
    let profile = profiles.join("exposed.toml");
    std::fs::write(
        &profile,
        "applies_to = [\"true\"]\n\n[filesystem]\nread = [\"/etc\"]\n",
    )
    .unwrap();
    std::fs::set_permissions(&profile, std::fs::Permissions::from_mode(0o666)).unwrap();

    let claimed = Command::new(bailey())
        .args(["show", "/bin/true"])
        .env("XDG_CONFIG_HOME", config_home.path())
        .output()
        .unwrap();
    let stderr = String::from_utf8_lossy(&claimed.stderr);
    let stdout = String::from_utf8_lossy(&claimed.stdout);
    assert!(
        stderr.contains("writable by any user"),
        "an exposed profile must say why it was ignored: {stderr}"
    );
    assert!(
        stdout.contains("profile base: untrusted"),
        "and must not be the base it claimed to be: {stdout}"
    );

    // Asked for by name, it fails rather than quietly leaving a weaker policy.
    let named = Command::new(bailey())
        .args(["show", "--profile", "exposed", "/bin/true"])
        .env("XDG_CONFIG_HOME", config_home.path())
        .output()
        .unwrap();
    assert!(!named.status.success());
    assert!(
        String::from_utf8_lossy(&named.stderr).contains("chmod go-w"),
        "and names the fix"
    );

    std::fs::set_permissions(&profile, std::fs::Permissions::from_mode(0o644)).unwrap();
    let fixed = Command::new(bailey())
        .args(["show", "--profile", "exposed", "/bin/true"])
        .env("XDG_CONFIG_HOME", config_home.path())
        .output()
        .unwrap();
    assert!(fixed.status.success(), "and works once it is only yours");
}

/// A skip lands in the log CI reads, under the key the expectation files
/// name.
///
/// Runs a sibling test binary that skips on a host without the audit
/// helper, and asserts the lines it appends. The audit tests skip per
/// observer, so the eBPF variant's key carries its variant. Which lines
/// appear depends on whether this host can also run the fallback: with it,
/// only the eBPF variant skips; without it, both do. Cargo is invoked for
/// the child so the sibling is found whatever layout the target directory
/// uses; the build lock is not held while tests execute, so the nested
/// invocation only re-checks fingerprints and runs.
#[test]
fn a_skip_is_logged_where_ci_reads_it() {
    if bailey::backend::probe::locate_helper().is_some() {
        common::skip("a fixed-path helper is trusted");
        return;
    }
    let cargo = std::env::var_os("CARGO").unwrap_or_else(|| "cargo".into());

    let dir = tempfile::tempdir().unwrap();
    let log = dir.path().join("skips.log");
    let output = Command::new(&cargo)
        .args([
            "test",
            "--offline",
            "--test",
            "audit",
            "startup_access_is_recorded",
            "--",
            "--nocapture",
        ])
        .env("BAILEY_TEST_SKIP_LOG", &log)
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "the sibling run itself must succeed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let line = std::fs::read_to_string(&log).unwrap();
    let mut expected =
        "audit::startup_access_is_recorded[ebpf]\tno audit helper configured\n".to_owned();
    if !bailey::backend::probe::fallback_status().is_available() {
        expected.push_str(
            "audit::startup_access_is_recorded[seccomp]\tthe fallback observer is unavailable on this host\n",
        );
    }
    assert_eq!(
        line, expected,
        "the skip must be logged under the crate, test and variant the expectation files name"
    );
}

/// A policy that lists sockets says so, with how many: the count is what tells
/// a config where the display entry went missing from an enforcing one.
#[test]
fn a_run_with_connect_entries_reports_the_count() {
    let dir = tempfile::tempdir().unwrap();
    let socket = dir.path().join("srv.sock");
    let (output, _) = run_with_config(
        &format!("[filesystem]\nconnect = [\"{}\"]\n", socket.display()),
        &[],
        &[],
    );
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let summary = String::from_utf8_lossy(&output.stderr);
    if bailey::backend::probe::landlock_abi().is_some_and(|abi| abi >= 9) {
        assert!(
            summary.contains("unix socket connect (1 listed)"),
            "the summary must name the connect control with its count: {summary}"
        );
    } else {
        assert!(
            summary.contains("socket connect control"),
            "below ABI 9 the control is reported as skipped: {summary}"
        );
    }
}

/// A run that keeps the old shape (runtime directory granted, nothing listed)
/// is told what changed, on a kernel where the change bites.
#[test]
fn a_granted_runtime_dir_with_no_connect_entry_prints_the_note() {
    if !bailey::backend::probe::landlock_abi().is_some_and(|abi| abi >= 9) {
        common::skip("the note is about kernels where socket connect is controlled");
        return;
    }
    let _dir = tempfile::tempdir().unwrap();
    let runtime = tempfile::tempdir().unwrap();
    let (output, _) = run_with_config(
        &format!("[filesystem]\nread = [\"{}\"]\n", runtime.path().display()),
        &[],
        &[("XDG_RUNTIME_DIR", runtime.path())],
    );
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let summary = String::from_utf8_lossy(&output.stderr);
    assert!(
        summary.contains("service sockets need a `connect` entry"),
        "a policy shaped like the old way must be told the rule changed: {summary}"
    );

    // The same policy with an entry beneath the directory says nothing.
    let socket = runtime.path().join("pulse/native");
    let (output, _) = run_with_config(
        &format!(
            "[filesystem]\nread = [\"{rt}\"]\nconnect = [\"{sock}\"]\n",
            rt = runtime.path().display(),
            sock = socket.display()
        ),
        &[],
        &[("XDG_RUNTIME_DIR", runtime.path())],
    );
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let summary = String::from_utf8_lossy(&output.stderr);
    assert!(
        !summary.contains("service sockets need a `connect` entry"),
        "a policy that lists a socket beneath the grant must not be nagged: {summary}"
    );
}

/// Run a target under a timeout, with a config whose hooks write to files in
/// the returned directory.
fn run_under_timeout(args: &[&str], target: &[&str]) -> (std::process::Output, tempfile::TempDir) {
    let dir = tempfile::tempdir().unwrap();
    let config = dir.path().join("bailey.toml");
    let at = |name: &str| dir.path().join(name).display().to_string();
    fs::write(
        &config,
        format!(
            "[hooks]\npre_launch = [\"touch {}\"]\npost_exit = [\"echo $BAILEY_EXIT_CODE > {}\"]\n",
            at("launched"),
            at("code")
        ),
    )
    .unwrap();
    let output = Command::new(bailey())
        .current_dir(dir.path())
        .env("HOME", dir.path())
        .env("XDG_CONFIG_HOME", dir.path().join("config"))
        .env("XDG_DATA_HOME", dir.path().join("data"))
        .env("XDG_STATE_HOME", dir.path().join("state"))
        .args(args)
        .arg("-c")
        .arg(&config)
        .args(target)
        .output()
        .unwrap();
    (output, dir)
}

#[test]
fn a_timed_out_run_says_so_and_exits_with_124() {
    let target = ["/bin/sleep", "60"];
    let (output, dir) = run_under_timeout(&["run", "--timeout", "1s"], &target);
    let summary = String::from_utf8_lossy(&output.stderr);
    assert_eq!(output.status.code(), Some(124), "{summary}");
    assert!(
        summary.contains("bailey: the run timed out after 1s"),
        "{summary}"
    );
    assert!(!summary.contains("target exited"), "{summary}");
    let code = fs::read_to_string(dir.path().join("code")).unwrap();
    assert_eq!(code.trim(), "124");

    let (output, _dir) = run_under_timeout(&["run", "--json", "--timeout", "1"], &target);
    let line = String::from_utf8_lossy(&output.stdout);
    let parsed: serde_json::Value = serde_json::from_str(line.trim()).unwrap();
    assert_eq!(parsed["timed_out"], true);
    assert_eq!(parsed["exit_code"], 124);
    assert_eq!(parsed["signal"], serde_json::Value::Null);
}

#[test]
fn a_run_that_ends_in_time_reports_no_timeout() {
    let (output, _dir) = run_under_timeout(
        &["run", "--json", "--timeout", "1m"],
        &["/bin/sh", "-c", "exit 124"],
    );
    let line = String::from_utf8_lossy(&output.stdout);
    let parsed: serde_json::Value = serde_json::from_str(line.trim()).unwrap();
    assert_eq!(parsed["timed_out"], false);
    assert_eq!(output.status.code(), Some(124));
}

#[test]
fn a_timeout_that_reached_the_target_only_is_listed_as_skipped() {
    if bailey::backend::cgroup::usable_root(&[]).is_some() {
        common::skip("a delegated cgroup ends the run whole here");
        return;
    }
    let (output, _dir) = run_under_timeout(
        &["run", "--no-isolate", "--timeout", "1s"],
        &["/bin/sleep", "60"],
    );
    let summary = String::from_utf8_lossy(&output.stderr);
    assert_eq!(output.status.code(), Some(124), "{summary}");
    assert!(
        summary.contains("not enforced, timeout: it reached the target process only"),
        "{summary}"
    );
}

#[test]
fn an_unusable_timeout_is_refused_before_anything_runs() {
    for args in [
        &["run", "--timeout", "0"][..],
        &["run", "--timeout", "soon"],
        &["audit", "--timeout", "0s"],
        &["audit", "--unconfined", "--timeout", "5s"],
    ] {
        let (output, dir) = run_under_timeout(args, &["/bin/true"]);
        assert!(!output.status.success(), "{args:?} was accepted");
        assert!(
            String::from_utf8_lossy(&output.stderr).contains("--timeout"),
            "{args:?}"
        );
        assert!(!dir.path().join("launched").exists(), "{args:?} ran a hook");
    }
    let shell = run(&["shell", "--timeout", "5s"]);
    assert!(!shell.status.success());
    assert!(String::from_utf8_lossy(&shell.stderr).contains("unexpected argument '--timeout'"));
}

#[test]
fn a_user_profiles_paths_start_at_its_own_directory() {
    let config = tempfile::tempdir().unwrap();
    write_profile(
        config.path(),
        "assets",
        "[filesystem]\nread = [\"./assets\"]\n",
    );
    let output = with_profiles(config.path(), &["show", "-p", "assets", "/usr/bin/true"]);
    let shown = String::from_utf8_lossy(&output.stdout);
    let expected = config.path().join("bailey/profiles/assets");
    assert!(
        shown.contains(&format!("r--- {}", expected.display())),
        "{shown}"
    );
}

/// A hook belongs to the host: it runs as the caller and outside the network
/// the run is given, and the last ones run even where the target cannot start.
#[test]
fn hooks_run_outside_the_run() {
    let dir = tempfile::tempdir().unwrap();
    let log = dir.path().join("log");
    let note = |when: &str| {
        format!(
            "echo {when} $(id -u) $(readlink /proc/self/ns/net) >> '{}'",
            log.display()
        )
    };
    let config = dir.path().join("hooks.toml");
    std::fs::write(
        &config,
        format!(
            "[hooks]\npre_launch = [{:?}]\npost_exit = [{:?}]\n",
            note("before"),
            note("after")
        ),
    )
    .unwrap();
    let here = std::fs::read_link("/proc/self/ns/net").unwrap();
    let said = |when: &str| format!("{when} {} {}\n", unsafe { libc::getuid() }, here.display());
    let both = said("before") + &said("after");
    let config = config.to_str().unwrap();
    let broken = dir.path().join("broken");
    std::fs::write(&broken, "#!/no/such/interpreter\n").unwrap();
    std::fs::set_permissions(&broken, std::os::unix::fs::PermissionsExt::from_mode(0o755)).unwrap();
    let broken = broken.to_str().unwrap();

    for args in [
        ["run", "-c", config, "--allow-net", "443", "/bin/true"],
        ["run", "-c", config, "--allow-net", "443", broken],
    ] {
        let _ = std::fs::remove_file(&log);
        let output = run(&args);
        let written = std::fs::read_to_string(&log).unwrap_or_default();
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert_eq!(written, both, "{args:?}: {stderr}");
    }
}

#[test]
fn a_closed_pipe_ends_a_command_that_only_prints() {
    use std::os::unix::process::ExitStatusExt;
    let (reader, writer) = std::io::pipe().unwrap();
    drop(reader);
    let output = std::process::Command::new(bailey())
        .args(["completions", "bash"])
        .stdout(writer)
        .output()
        .unwrap();
    assert_eq!(output.status.signal(), Some(libc::SIGPIPE));
    assert!(output.stderr.is_empty());
}

#[test]
fn a_signal_is_told_from_the_exit_code_it_is_given() {
    for isolation in ["--isolate", "--no-isolate"] {
        for (script, signal) in [("kill -TERM $$", "15"), ("exit 143", "null")] {
            let output = run(&["run", isolation, "--json", "--", "/bin/sh", "-c", script]);
            let stdout = String::from_utf8_lossy(&output.stdout);
            assert_eq!(output.status.code(), Some(143), "{stdout}");
            assert!(
                stdout.contains(&format!("\"signal\":{signal}")),
                "{isolation} {script}: {stdout}"
            );
        }
    }
}

#[test]
fn a_stricter_limit_of_the_callers_stands() {
    let dir = tempfile::tempdir().unwrap();
    let config = dir.path().join("limits.toml");
    std::fs::write(&config, "[resources]\nfile_max = \"1MiB\"\n").unwrap();
    let output = std::process::Command::new("/bin/sh")
        .args(["-c", "ulimit -f 64 && exec \"$@\"", "sh"])
        .args([bailey(), "run", "--quiet", "-c", config.to_str().unwrap()])
        .args(["/bin/sh", "-c", "ulimit -H -f"])
        .output()
        .unwrap();
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert_eq!(String::from_utf8_lossy(&output.stdout), "64\n", "{stderr}");
}

/// The descriptors a run is set up with are not the target's to pay for.
#[test]
fn the_smallest_documented_descriptor_limit_starts_a_target() {
    let dir = tempfile::tempdir().unwrap();
    let config = dir.path().join("limits.toml");
    std::fs::write(&config, "[resources]\nopen_files = 4\n").unwrap();
    for isolation in ["--isolate", "--no-isolate"] {
        let mut limited = std::process::Command::new(env!("CARGO_BIN_EXE_bailey"));
        limited
            .args(["run", isolation, "-c"])
            .arg(&config)
            .arg("/bin/true");
        let close_inherited = || match unsafe { libc::syscall(libc::SYS_close_range, 3, !0u32, 4) }
        {
            0 => Ok(()),
            _ => Err(std::io::Error::last_os_error()),
        };
        unsafe {
            std::os::unix::process::CommandExt::pre_exec(&mut limited, close_inherited);
        }
        let output = limited.output().unwrap();
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(output.status.success(), "{isolation}: {stderr}");
    }
}

#[test]
fn a_placement_that_needs_isolation_is_reported_without_it() {
    let dir = tempfile::tempdir().unwrap();
    let config = dir.path().join("placed.toml");
    std::fs::write(
        &config,
        "[filesystem]\nread = [{ path = \"/usr/share\", at = \"/workspace\" }]\n",
    )
    .unwrap();
    let args = ["run", "--no-isolate", "--json", "-c"];
    let output = run(&[&args[..], &[config.to_str().unwrap(), "/bin/true"]].concat());
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(
        stdout.contains("placing /usr/share at /workspace"),
        "{stdout}"
    );
}

#[test]
fn a_grant_flag_for_a_missing_path_is_reported() {
    let output = run(&["run", "--allow-write", "/no/such/file", "/bin/true"]);
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("`/no/such/file` does not exist, so --allow-write"),
        "{stderr}"
    );
}

/// `show` names where a grant is placed, and only the limits that are set.
#[test]
fn show_prints_placements_and_the_limits_that_are_set() {
    let dir = tempfile::tempdir().unwrap();
    let profile = "[filesystem]\nread = [{ path = \"/opt\", at = \"/elsewhere\" }]\n\
                   [resources]\nmemory = \"2GiB\"\npids_max = 9\n";
    write_profile(dir.path(), "placed", profile);
    let shown = with_profiles(dir.path(), &["show", "-p", "placed", "/bin/true"]);
    let shown = String::from_utf8_lossy(&shown.stdout).into_owned();
    assert!(shown.contains("/opt -> /elsewhere\n"), "{shown}");
    let limits = "resources:\n  memory: 2 GiB\n  pids_max: 9\n";
    assert!(shown.contains(limits), "{shown}");
    assert!(!shown.contains("cpu_percent"), "{shown}");
    let bare = with_profiles(dir.path(), &["show", "/bin/true"]);
    assert!(String::from_utf8_lossy(&bare.stdout).contains("resources:\n  (no limits)\n"));
}

/// A suggestion holds the grants of the run it follows, so the audit sees the
/// policy that run had.
#[test]
fn an_audit_takes_the_grants_of_a_run() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join("notes"), "granted\n").unwrap();
    let audit = |grants: &[&str]| {
        let output = std::process::Command::new(env!("CARGO_BIN_EXE_bailey"))
            .current_dir(dir.path())
            .env("HOME", dir.path())
            .env("XDG_CONFIG_HOME", dir.path())
            .env("XDG_DATA_HOME", dir.path())
            .env("XDG_STATE_HOME", dir.path().join("state"))
            .args(["audit", "--observer", "seccomp"])
            .args(grants)
            .args(["/bin/cat", "notes"])
            .output()
            .unwrap();
        (
            output.status.success(),
            String::from_utf8_lossy(&output.stdout).into_owned(),
            String::from_utf8_lossy(&output.stderr).into_owned(),
        )
    };
    let (read, said, warned) = audit(&["--allow-read", "."]);
    if warned.contains("cannot run") || warned.contains("unavailable") {
        common::skip("no fallback observer here");
        return;
    }
    assert!(read, "{said}{warned}");
    assert!(!said.contains("notes ("), "{said}");
    let (_, said, _) = audit(&[]);
    assert!(said.contains("notes"), "{said}");
}

/// A file that is named and also found applies once, whatever it is called.
#[test]
fn a_config_named_another_way_applies_once() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::create_dir(dir.path().join("sub")).unwrap();
    let hook = "[hooks]\npre_launch = [\"echo prepared\"]\n";
    std::fs::write(dir.path().join("bailey.toml"), hook).unwrap();
    let bailey = |args: &[&str]| {
        std::process::Command::new(env!("CARGO_BIN_EXE_bailey"))
            .current_dir(dir.path())
            .env("HOME", dir.path())
            .env("XDG_CONFIG_HOME", dir.path())
            .env("XDG_DATA_HOME", dir.path())
            .env("XDG_STATE_HOME", dir.path().join("state"))
            .args(args)
            .output()
            .unwrap()
    };
    assert!(bailey(&["trust", "bailey.toml"]).status.success());
    let ran = bailey(&["run", "-c", "sub/../bailey.toml", "/bin/true"]);
    assert_eq!(String::from_utf8_lossy(&ran.stdout), "prepared\n");
}
