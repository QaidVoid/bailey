//! Integration tests for the HTTP broker's credential bindings.
//!
//! The refusals run the whole `bailey` binary: a source that cannot be read
//! refuses the run before anything forks, and the test proves the target
//! never started. The live tests run bailey inside one fresh user, network
//! and mount namespace, where two intercepted hosts sit on stub upstreams
//! that record every header they were sent, and each credential goes only
//! to its assigned host.

use std::fs;
use std::os::unix::process::CommandExt as _;
use std::path::Path;
use std::process::{Command, Stdio};

mod common;

fn bailey() -> &'static str {
    env!("CARGO_BIN_EXE_bailey")
}

fn python() -> Option<&'static str> {
    ["/usr/bin/python3", "/bin/python3"]
        .into_iter()
        .find(|path| std::path::Path::new(path).exists())
}

#[test]
fn fixture_ownership_credential_probe() {
    let status = Command::new("python3")
        .args(["-I", "-B", "tests/fixtures/check_credential_probe.py"])
        .status()
        .unwrap();
    assert!(status.success());
}

#[test]
fn fixture_ownership_credentials_follow_the_receiving_listener() {
    let status = Command::new("python3")
        .args(["-I", "-B", "-c"])
        .arg(
            r#"
from email.message import Message
import runpy

record = runpy.run_path("tests/fixtures/credential_probe.py")["record_request"]
records = {}
first = Message()
first["Host"] = "cred.test"
first["Authorization"] = "Bearer env-a713"
second = Message()
second["Host"] = "cred2.test"
second["x-api-key"] = "fd-b829"
assert record(records, "10.0.0.7", "/ok", first)
assert not record(records, "10.0.0.7", "/ok", second)
assert set(records) == {"cred.test"}
assert records["cred.test"][1]["x-api-key"] == "fd-b829"
assert record(records, "10.0.0.8", "/ok", second)
"#,
        )
        .status()
        .unwrap();
    assert!(status.success());
}

fn unshare() -> Option<&'static str> {
    ["/usr/bin/unshare", "/bin/unshare"]
        .into_iter()
        .find(|path| std::path::Path::new(path).exists())
}

fn isolation_ready() -> bool {
    if !bailey::backend::isolation::available() {
        return false;
    }
    let Some(unshare) = unshare() else {
        return false;
    };
    Command::new(unshare)
        .args(["-Urnmpf", "--mount-proc", "true"])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .is_ok_and(|status| status.success())
}

const ENV_SECRET: &str = "bailey-env-credential-v1";
const FD_SECRET: &str = "bailey-fd-credential-v2";

/// The throwaway CA and leaf the stub upstreams serve, valid for
/// `cred.test` and `cred2.test`. The broker trusts the CA from the
/// sandbox's own `/etc/ssl/certs`; the target trusts the run's CA for the
/// termination leg.
const UPSTREAM_CA: &str = "-----BEGIN CERTIFICATE-----
MIIBhTCCASugAwIBAgIUVv6aNpnsAc/I9UYwvdTA7MYOHuEwCgYIKoZIzj0EAwIw
FzEVMBMGA1UEAwwMY3JlZC10ZXN0LWNhMCAXDTI2MTEyMTEyMjg1M1oYDzIxMjYx
MDI4MTIyODUzWjAXMRUwEwYDVQQDDAxjcmVkLXRlc3QtY2EwWTATBgcqhkjOPQIB
BggqhkjOPQMBBwNCAAR7DsfpswmXNmF3/kosiakNiGlTNMJLXcyWZedp2to1ic4k
n2aK33orEcFniPX2Tu+Oniuiwhh1345FviUlQTFwo1MwUTAdBgNVHQ4EFgQUaM+3
bL43Egnxv2mzsUj8bUkl77owHwYDVR0jBBgwFoAUaM+3bL43Egnxv2mzsUj8bUkl
77owDwYDVR0TAQH/BAUwAwEB/zAKBggqhkjOPQQDAgNIADBFAiEA5ipL4HD61rL8
ZnnoXl1r+w1OdC8EQXfFhly1xTLFe+kCICZO/leJf+kvfCmNJpWbtcJHf/uaCNgh
GDUhSK3bVdM1
-----END CERTIFICATE-----
";

const UPSTREAM_LEAF: &str = "-----BEGIN CERTIFICATE-----
MIIBwjCCAWigAwIBAgIUVUR1jtu8PziIKPW7YOHsC4MR7FswCgYIKoZIzj0EAwIw
FzEVMBMGA1UEAwwMY3JlZC10ZXN0LWNhMCAXDTI2MTEyMTEyMjg1M1oYDzIxMjYx
MDI4MTIyODUzWjAUMRIwEAYDVQQDDAljcmVkLnRlc3QwWTATBgcqhkjOPQIBBggq
hkjOPQMBBwNCAAQNNPqDgEK6tI+AC/ZzhKdv4ShR7U3JQZRrLV9OFGj57hyT9lN5
HzQPt+kvT04V/0VXuL5N9fbGcq//6hB8IJEBo4GSMIGPMCAGA1UdEQQZMBeCCWNy
ZWQudGVzdIIKY3JlZDIudGVzdDAJBgNVHRMEAjAAMAsGA1UdDwQEAwIFoDATBgNV
HSUEDDAKBggrBgEFBQcDATAdBgNVHQ4EFgQUAaneE5rtyIeHLL4miV8q9ueBcoow
HwYDVR0jBBgwFoAUaM+3bL43Egnxv2mzsUj8bUkl77owCgYIKoZIzj0EAwIDSAAw
RQIhAP7/+jfg0iiLEBOWfXb2nKp5ad2FzBhDy6doTgaFAgmrAiAP2wg6Xjyev+RN
APzt8Na2wp7y0IBpDzD7MR7WOW7PfA==
-----END CERTIFICATE-----
";

const UPSTREAM_KEY: &str = "-----BEGIN EC PARAMETERS-----
BggqhkjOPQMBBw==
-----END EC PARAMETERS-----
-----BEGIN EC PRIVATE KEY-----
MHcCAQEEINEspzLOWC3KoyRXJiXnPRMEdYAMGI7Lyb6ss3hkKXg5oAoGCCqGSM49
AwEHoUQDQgAEDTT6g4BCurSPgAv2c4Snb+EoUe1NyUGUay1fThRo+e4ck/ZTeR80
D7fpL09OFf9FV7i+TfX2xnKv/+oQfCCRAQ==
-----END EC PRIVATE KEY-----
";

/// The policy for a run whose target is python in the sandbox: the usual
/// read and execute grants, the work directory for the probes, one `env`
/// pass that would carry the secret's variable if the credential did not
/// claim it, both hosts intercepted, and the bindings named by `sources`.
fn policy_toml(work: &Path, sources: &[(&str, &str, &str)], deny_private: bool) -> String {
    let work = work.display();
    let mut rules = String::new();
    for (host, _, _) in sources {
        rules.push_str(&format!(
            "\n[[http.allow]]\nhost = \"{host}\"\nport = 443\n"
        ));
    }
    if deny_private {
        rules.push_str("\n[[http.deny]]\nhost = \"cred.test\"\nport = 443\npath = \"/private\"\n");
    }
    let mut bindings = String::new();
    for (host, auth, source) in sources {
        bindings.push_str(&format!(
            "\n[[http.credential]]\nhost = \"{host}\"\nauth = \"{auth}\"\nsource = \"{source}\"\n"
        ));
    }
    format!(
        "[filesystem]\n\
         read = [\"/usr\", \"/bin\", \"/lib\", \"/lib64\", \"/etc\", \"{work}\"]\n\
         write = [\"{work}\"]\n\
         execute = [\"/usr\", \"/bin\", \"/lib\", \"/lib64\"]\n\
         \n\
         [network]\n\
         egress = \"allow\"\n\
         broker = \"builtin\"\n\
         \n\
         [env]\n\
         pass = [\"BAILEY_TEST_*\"]\n\
         \n\
         [http]\n\
         intercept = [\"cred.test\", \"cred2.test\"]\n\
         {rules}\n\
         {bindings}"
    )
}

/// Each upstream must receive only its own credential. Neither marker may
/// reach the hook, target, broker environment or process listing.
#[test]
fn a_credential_rides_the_broker_and_lands_nowhere_else() {
    let Some(python) = python() else {
        common::skip("needs python3");
        return;
    };
    if !isolation_ready() {
        common::skip("needs mountable user namespaces");
        return;
    }

    let dir = tempfile::tempdir().unwrap();
    let work = dir.path().join("work");
    fs::create_dir(&work).unwrap();
    let config = dir.path().join("bailey.toml");
    fs::write(
        &config,
        format!(
            "{}\n[hooks]\npre_launch = [\"/usr/bin/python3 -I -B {}/credential_probe.py hook\"]\n",
            policy_toml(
                &work,
                &[
                    ("cred.test", "bearer", "env:BAILEY_TEST_SECRET"),
                    ("cred2.test", "header:x-api-key", "fd:77"),
                ],
                true
            ),
            work.display()
        ),
    )
    .unwrap();
    let probe = work.join("credential_probe.py");
    fs::write(&probe, include_str!("fixtures/credential_probe.py")).unwrap();
    fs::write(dir.path().join("env.txt"), ENV_SECRET).unwrap();
    fs::write(dir.path().join("fd.txt"), FD_SECRET).unwrap();
    fs::write(dir.path().join("ca.pem"), UPSTREAM_CA).unwrap();
    fs::write(dir.path().join("leaf.pem"), UPSTREAM_LEAF).unwrap();
    fs::write(dir.path().join("leaf.key"), UPSTREAM_KEY).unwrap();

    let output = Command::new(unshare().unwrap())
        .env_clear()
        .env("PATH", "/usr/bin:/bin")
        .env("HOME", dir.path())
        .env("TMPDIR", dir.path())
        .env("XDG_DATA_HOME", dir.path().join("data"))
        .env("XDG_STATE_HOME", dir.path().join("state"))
        .env("XDG_CONFIG_HOME", dir.path().join("config"))
        .args(["-Urnmpf", "--mount-proc"])
        .arg(python)
        .args(["-I", "-B"])
        .arg(probe)
        .arg(bailey())
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "credential probe failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let report: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    let stderr = report["stderr"].as_str().unwrap();
    assert!(
        stderr.contains("env pass would forward BAILEY_TEST_SECRET")
            && stderr.contains("cred.test"),
        "the pass that would have carried the secret must be noted: {stderr}"
    );
    let target = &report["target"];
    for host in ["cred", "cred2"] {
        assert_eq!(target[host]["status"], 200, "{target}");
        assert_eq!(target[host]["payload"], "upstream-ok\n", "{target}");
    }
    for (request, reason) in [
        ("private", "denied by deny rule"),
        ("cleartext", "served over TLS only"),
    ] {
        assert_eq!(target[request]["status"], 403, "{target}");
        assert!(
            target[request]["payload"]
                .as_str()
                .unwrap()
                .contains(reason),
            "{target}"
        );
    }
    let unavailable = report["unavailable"].as_array().unwrap();
    if !unavailable.is_empty() {
        common::skip_variant(
            "broker diagnostics",
            &format!("unavailable: {}", report["unavailable"]),
        );
    }
}

/// Run bailey with a target that would leave a marker, and return the
/// output for the assertions. The working directory is the scratch dir, so
/// no config of the repository's own is discovered.
fn refused_run(config: &Path, work: &Path) -> std::process::Output {
    let marker = work.join("target-ran");
    Command::new(bailey())
        .current_dir(work)
        .args(["run", "-c"])
        .arg(config)
        .args(["/bin/sh", "-c"])
        .arg(format!("touch {}", marker.display()))
        .output()
        .unwrap()
}

fn assert_refused(output: &std::process::Output, work: &Path, expected: &[&str]) {
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        !output.status.success(),
        "the run must be refused: {stderr}"
    );
    for fragment in expected {
        assert!(
            stderr.contains(fragment),
            "the refusal must name `{fragment}`: {stderr}"
        );
    }
    assert!(
        !work.join("target-ran").exists(),
        "the target must never start on a refused credential: {stderr}"
    );
}

/// A source naming an unset variable refuses the run, and the refusal
/// names the binding.
#[test]
fn a_missing_env_source_refuses_the_run_and_names_the_binding() {
    let dir = tempfile::tempdir().unwrap();
    let config = dir.path().join("bailey.toml");
    fs::write(
        &config,
        policy_toml(
            dir.path(),
            &[("cred.test", "bearer", "env:BAILEY_TEST_ABSENT")],
            false,
        ),
    )
    .unwrap();
    assert_refused(
        &refused_run(&config, dir.path()),
        dir.path(),
        &["cred.test", "BAILEY_TEST_ABSENT", "not set"],
    );
}

/// A file holding nothing but a line break reads as empty, and the refusal
/// names the binding.
#[test]
fn an_empty_credential_refuses_the_run_and_names_the_binding() {
    let dir = tempfile::tempdir().unwrap();
    let secret = dir.path().join("empty.txt");
    fs::write(&secret, "\n").unwrap();
    let config = dir.path().join("bailey.toml");
    fs::write(
        &config,
        policy_toml(
            dir.path(),
            &[("cred.test", "bearer", &format!("file:{}", secret.display()))],
            false,
        ),
    )
    .unwrap();
    assert_refused(
        &refused_run(&config, dir.path()),
        dir.path(),
        &["cred.test", "empty value"],
    );
}

/// A value with a line break in it cannot ride a header, and the refusal
/// names the binding.
#[test]
fn a_multiline_credential_refuses_the_run_and_names_the_binding() {
    let dir = tempfile::tempdir().unwrap();
    let secret = dir.path().join("multi.txt");
    fs::write(&secret, "first\r\nsecond").unwrap();
    let config = dir.path().join("bailey.toml");
    fs::write(
        &config,
        policy_toml(
            dir.path(),
            &[("cred.test", "bearer", &format!("file:{}", secret.display()))],
            false,
        ),
    )
    .unwrap();
    assert_refused(
        &refused_run(&config, dir.path()),
        dir.path(),
        &["cred.test", "line break"],
    );
}

/// A descriptor among the target's own streams is refused as a source.
#[test]
fn a_standard_stream_is_refused_as_a_descriptor_source() {
    let dir = tempfile::tempdir().unwrap();
    let config = dir.path().join("bailey.toml");
    fs::write(
        &config,
        policy_toml(dir.path(), &[("cred.test", "bearer", "fd:1")], false),
    )
    .unwrap();
    assert_refused(
        &refused_run(&config, dir.path()),
        dir.path(),
        &["cred.test", "descriptor 1", "own streams"],
    );
}

/// One descriptor cannot carry two bindings: the first resolves, the
/// second refuses the run. The descriptor is placed on 9 inside the forked
/// child, so no descriptor of the test process itself is touched: this
/// binary runs every test as a thread of one process, and a `dup2` in the
/// parent would stomp another test's pipes.
#[test]
fn a_descriptor_named_twice_is_refused() {
    let dir = tempfile::tempdir().unwrap();
    let secret = dir.path().join("secret.txt");
    fs::write(&secret, FD_SECRET).unwrap();
    let config = dir.path().join("bailey.toml");
    fs::write(
        &config,
        policy_toml(
            dir.path(),
            &[
                ("cred.test", "bearer", "fd:9"),
                ("cred2.test", "bearer", "fd:9"),
            ],
            false,
        ),
    )
    .unwrap();
    let path = std::ffi::CString::new(secret.as_os_str().as_encoded_bytes()).unwrap();
    let mut run = Command::new(bailey());
    run.current_dir(dir.path())
        .args(["run", "-c"])
        .arg(&config)
        .args(["/bin/sh", "-c"])
        .arg(format!("touch {}", dir.path().join("target-ran").display()));
    // Safety: runs in the forked child before exec, where the open is
    // async-signal-safe, and no descriptor of the parent is disturbed.
    unsafe {
        run.pre_exec(move || {
            let fd = libc::open(path.as_ptr(), libc::O_RDONLY);
            if fd < 0 {
                return Err(std::io::Error::last_os_error());
            }
            if fd != 9 && libc::dup2(fd, 9) < 0 {
                return Err(std::io::Error::last_os_error());
            }
            if fd != 9 {
                libc::close(fd);
            }
            Ok(())
        });
    }
    let output = run.output().unwrap();
    assert_refused(
        &output,
        dir.path(),
        &["cred2.test", "descriptor 9", "another binding"],
    );
}

/// A descriptor that is not open refuses the run.
#[test]
fn a_closed_descriptor_is_refused() {
    let dir = tempfile::tempdir().unwrap();
    let config = dir.path().join("bailey.toml");
    fs::write(
        &config,
        policy_toml(dir.path(), &[("cred.test", "bearer", "fd:99")], false),
    )
    .unwrap();
    assert_refused(
        &refused_run(&config, dir.path()),
        dir.path(),
        &["cred.test", "descriptor 99", "not open"],
    );
}

/// A credential that names `header:` with a framing or hop-by-hop name is
/// a config error: the broker strips those headers itself, so the
/// attachment would silently vanish.
#[test]
fn a_credential_on_a_stripped_header_is_a_config_error() {
    let dir = tempfile::tempdir().unwrap();
    let config = dir.path().join("bailey.toml");
    fs::write(&config, policy_toml(dir.path(), &[], false)).unwrap();
    let with_header = format!(
        "{}\n[[http.credential]]\nhost = \"cred.test\"\nauth = \"header:Transfer-Encoding\"\nsource = \"env:BAILEY_TEST_ABSENT\"\n",
        fs::read_to_string(&config).unwrap()
    );
    fs::write(&config, with_header).unwrap();
    let output = refused_run(&config, dir.path());
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        !output.status.success(),
        "the config must be refused: {stderr}"
    );
    assert!(
        stderr.contains("the broker writes or strips itself"),
        "the refusal must name the stripped header: {stderr}"
    );
}
