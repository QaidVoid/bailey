use std::{env, fs};

fn verify_staging(selected: &str) {
    let fixture = tempfile::tempdir_in(env::temp_dir()).unwrap();
    let parent = fixture.path().join(selected);
    let sibling = fixture.path().join("sibling/.bailey-root.42.sample");
    fs::create_dir(&parent).unwrap();
    fs::create_dir_all(&sibling).unwrap();

    super::check_staging(&parent).unwrap();
    fs::create_dir(parent.join(".bailey-root.42.sample")).unwrap();
    super::check_staging(&parent).unwrap_err();
    assert!(sibling.is_dir());
}

#[test]
fn fixture_ownership_runtime_staging() {
    verify_staging("runtime");
}

#[test]
fn fixture_ownership_fallback_staging() {
    verify_staging("tmp");
}

#[test]
fn fixture_ownership_unreadable_staging_is_not_clean() {
    let fixture = tempfile::tempdir_in(env::temp_dir()).unwrap();
    let file = fixture.path().join("file");
    fs::write(&file, b"not a directory").unwrap();
    super::check_staging(&file).unwrap_err();
}
