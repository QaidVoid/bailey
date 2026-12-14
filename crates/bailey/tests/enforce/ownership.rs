use std::{env, fs};

fn verify_stub_cleanup(extra: Option<&str>) {
    let parent = tempfile::tempdir_in(env::temp_dir()).unwrap();
    let run = parent.path().join(".bailey-fuse.41");
    let sibling = parent.path().join(".bailey-fuse.42");
    let mountpoint = run.join("0");
    for dir in [&run, &sibling] {
        fs::create_dir_all(dir.join("0")).unwrap();
        fs::write(dir.join("0/inside"), b"from-mount\n").unwrap();
    }
    let extra = extra.map(|name| run.join(name));
    if let Some(path) = &extra {
        fs::write(path, b"keep me").unwrap();
    }

    let result = super::cleanup_stub(&mountpoint);
    assert_eq!(fs::read(sibling.join("0/inside")).unwrap(), b"from-mount\n");
    assert!(!mountpoint.join("inside").try_exists().unwrap());
    if let Some(path) = extra {
        result.unwrap_err();
        assert_eq!(fs::read(path).unwrap(), b"keep me");
    } else {
        result.unwrap();
        assert!(!run.try_exists().unwrap());
    }
}

#[test]
fn fixture_ownership_stub_preserves_matching_sibling() {
    verify_stub_cleanup(None);
}

#[test]
fn fixture_ownership_stub_preserves_extra_mount_file() {
    verify_stub_cleanup(Some("0/unexpected"));
}

#[test]
fn fixture_ownership_stub_preserves_extra_run_file() {
    verify_stub_cleanup(Some("unexpected"));
}
