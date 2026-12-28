use std::env;
use std::fs::{self, DirBuilder};
use std::os::unix::fs::DirBuilderExt;
use std::process::Command;

fn verify_teardown(test: &str) {
    let scratch = tempfile::tempdir_in(env::temp_dir()).unwrap();
    let base = scratch.path().canonicalize().unwrap();
    let runtime = base.join("runtime");
    let tmp = base.join("tmp");
    for path in [&runtime, &tmp] {
        DirBuilder::new().mode(0o700).create(path).unwrap();
    }

    let output = Command::new(env::current_exe().unwrap())
        .args(["--exact", test])
        .env("XDG_RUNTIME_DIR", &runtime)
        .env("TMPDIR", &tmp)
        .output()
        .unwrap();
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(
        output.status.success() && stdout.contains("test result: ok. 1 passed; 0 failed;"),
        "{test}: {stdout}\n{}",
        String::from_utf8_lossy(&output.stderr)
    );
    for path in [&runtime, &tmp] {
        for entry in fs::read_dir(path).unwrap() {
            let entry = entry.unwrap();
            assert!(
                !entry
                    .file_name()
                    .as_encoded_bytes()
                    .starts_with(b".bailey-root."),
                "{test} left {:?}",
                entry.path()
            );
        }
    }
}

#[test]
fn fixture_ownership_generated_names_release_staging() {
    verify_teardown(
        "backend::enforce::staging::tests::generated_files_pin_names_and_name_the_forwarder",
    );
}

#[test]
fn fixture_ownership_generated_hosts_release_staging() {
    verify_teardown("backend::enforce::staging::tests::generated_hosts_answer_localhost");
}
