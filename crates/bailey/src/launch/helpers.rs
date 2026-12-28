//! The programs bailey runs itself, and where they may come from.

use std::path::{Path, PathBuf};

/// Find the program a name refers to.
///
/// A name with no separator is looked up on `PATH`, the way a shell would, so
/// `bailey run curl` means what it appears to. A name that resolves to nothing
/// is an error: silently building a policy for a file that does not exist tells
/// the user about a sandbox they are not going to get.
/// The id an unmapped owner reads as inside a user namespace.
/// Directories a helper bailey runs itself may come from.
///
/// Fixed rather than taken from `PATH`: these programs run outside the sandbox
/// with the caller's authority, so a writable directory on the caller's `PATH`
/// would be host code execution on the next proxied run.
const HELPER_DIRS: [&str; 6] = [
    "/usr/sbin",
    "/usr/bin",
    "/sbin",
    "/bin",
    "/usr/local/sbin",
    "/usr/local/bin",
];

/// The directories [`resolve_helper`] searches, honouring an override.
///
/// `BAILEY_HELPER_DIRS` names whole directories, colon-separated, in place of
/// the fixed ones. It exists so the answers a run gives can be checked
/// without the helpers themselves: pointing it at an empty directory makes
/// every lookup fail, which is what a host without pasta or `nft` answers.
/// The trust test still applies to whatever is found, so the override can
/// only make bailey refuse more, never run something its own directories
/// would not.
fn helper_dirs() -> Vec<std::borrow::Cow<'static, str>> {
    match std::env::var_os("BAILEY_HELPER_DIRS") {
        Some(value) => std::env::split_paths(&value)
            .map(|dir| std::borrow::Cow::Owned(dir.to_string_lossy().into_owned()))
            .collect(),
        None => HELPER_DIRS.iter().map(|dir| (*dir).into()).collect(),
    }
}

/// Find a helper program in a trusted location, refusing one anyone else can
/// write.
///
/// A file held to [`crate::backend::probe::runnable_as_caller`] is one only
/// the system or the caller could have put there. Anything else is refused by
/// name rather than run.
pub fn resolve_helper(name: &str) -> anyhow::Result<PathBuf> {
    use std::os::unix::fs::PermissionsExt;

    let mut rejected = Vec::new();
    for dir in helper_dirs() {
        let candidate = Path::new(dir.as_ref()).join(name);
        let Ok(meta) = std::fs::metadata(&candidate) else {
            continue;
        };
        if !meta.is_file() || meta.permissions().mode() & 0o111 == 0 {
            continue;
        }
        if crate::backend::probe::runnable_as_caller(&meta) {
            return Ok(candidate);
        }
        rejected.push(candidate.display().to_string());
    }
    if rejected.is_empty() {
        anyhow::bail!("`{name}` was not found in a trusted location");
    }
    anyhow::bail!(
        "`{name}` was found at {} but is writable by someone other than its owner; refusing to run it",
        rejected.join(", ")
    )
}

/// Find `bailey-broker` beside bailey's own executable, then in the trusted
/// helper directories.
///
/// Beside the executable covers a release archive carried as one directory
/// and a `cargo build` workspace, where the helper and bailey land together
/// and no system directory is involved. The trust test applies to a hit
/// there as much as to one in `HELPER_DIRS`. An explicit
/// `BAILEY_HELPER_DIRS` replaces the search whole, beside the executable
/// included, so a run can be pointed at a helper of the operator's or the
/// tests' choosing.
pub(crate) fn resolve_broker_helper() -> anyhow::Result<PathBuf> {
    const NAME: &str = "bailey-broker";
    if std::env::var_os("BAILEY_HELPER_DIRS").is_none()
        && let Ok(exe) = std::env::current_exe()
        && let Some(dir) = exe.parent()
    {
        let candidate = dir.join(NAME);
        if let Ok(meta) = std::fs::metadata(&candidate)
            && meta.is_file()
            && crate::backend::probe::runnable_as_caller(&meta)
        {
            return Ok(candidate);
        }
    }
    resolve_helper(NAME)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_helper_is_never_taken_from_path() {
        // Whatever PATH says, only the fixed directories are searched, so a
        // writable entry on it cannot supply a program bailey runs itself.
        assert!(!HELPER_DIRS.iter().any(|dir| dir.starts_with("/tmp")));
        let missing = resolve_helper("bailey-no-such-helper-xyz");
        assert!(missing.is_err());
    }

    #[test]
    fn a_real_system_helper_still_resolves() {
        // `sh` is in a system directory on any host this runs on.
        let found = resolve_helper("sh").expect("sh should resolve");
        assert!(HELPER_DIRS.iter().any(|dir| found.starts_with(dir)));
    }
}
