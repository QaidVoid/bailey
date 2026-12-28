//! The program to start, and the policy it is started under.

use std::ffi::{OsStr, OsString};
use std::io::ErrorKind;
use std::path::{Component, Path, PathBuf};

use crate::backend::Target;
use crate::launch::status::{NOT_EXECUTED, NOT_FOUND, Unusable};
use crate::profiles;

/// The shell to confine: the one the user asked for, the one they chose for
/// themselves, or the one that exists everywhere.
pub(crate) fn resolve_shell(requested: Option<&OsStr>) -> anyhow::Result<PathBuf> {
    if let Some(name) = requested {
        return resolve_target(name);
    }
    match std::env::var_os("SHELL") {
        Some(shell) if !shell.is_empty() => resolve_target(&shell),
        _ => resolve_target(OsStr::new("/bin/sh")),
    }
}

/// The layer granting the directory a command was launched from, without which
/// a shell cannot read the thing it was opened to work on.
pub(super) fn implicit_dir_layer(dir: &Path) -> String {
    let dir = toml_string(dir);
    format!("[filesystem]\nread = [{dir}]\nwrite = [{dir}]\nexecute = [{dir}]\n")
}

/// Decide which profiles a run uses, beside those its config files name.
///
/// An explicit `--profile` wins. Otherwise a user profile that claims this
/// target is used, and the choice is reported, since a policy that was selected
/// for you should not be invisible.
pub(crate) fn select_profiles(requested: &[String], target: &Path) -> anyhow::Result<Vec<String>> {
    if !requested.is_empty() {
        return Ok(requested.to_vec());
    }
    let claims = profiles::for_target(target).map_err(|err| anyhow::anyhow!(err))?;
    if let Some(name) = &claims {
        eprintln!("bailey: using profile `{name}`, which claims this target");
    }
    Ok(claims.into_iter().collect())
}

/// Split a command line into the target and the arguments passed to it.
///
/// Everything after the target is opaque to bailey, so a target's own flags are
/// never mistaken for bailey's.
pub(crate) fn split_command(mut command: Vec<OsString>) -> anyhow::Result<Target> {
    let name = command.remove(0);
    if name.as_encoded_bytes().starts_with(b"-") {
        anyhow::bail!(
            "`{0}` is not an option of this command; to run a program of that name, write `./{0}`",
            name.display()
        );
    }
    let program = resolve_target(&name)?;
    Ok(Target {
        program,
        args: command,
        cwd: None,
    })
}

/// Find the program a command names, on `PATH` unless it is a path.
///
/// A policy is text, so it cannot grant a program whose path is not.
pub(crate) fn resolve_target(name: &OsStr) -> anyhow::Result<PathBuf> {
    let shown = name.display();
    let unusable = |status, reason| Unusable { reason, status };
    let found = if name.as_encoded_bytes().contains(&b'/') {
        without_steps_up(absolute(Path::new(name)))
    } else {
        on_path(name)
            .ok_or_else(|| unusable(NOT_FOUND, format!("`{shown}` was not found on PATH")))?
    };
    let kind = match std::fs::metadata(&found) {
        Ok(meta) if meta.is_file() => None,
        Ok(meta) if meta.is_dir() => Some("is a directory".to_owned()),
        Ok(_) => Some("is not a file".to_owned()),
        Err(error) if matches!(error.kind(), ErrorKind::NotFound | ErrorKind::NotADirectory) => {
            let reason = format!("`{shown}` does not exist");
            return Err(unusable(NOT_FOUND, reason).into());
        }
        Err(error) => Some(format!("cannot be read: {error}")),
    };
    if let Some(kind) = kind {
        return Err(unusable(NOT_EXECUTED, format!("`{shown}` {kind}")).into());
    }
    if found.to_str().is_none() {
        let reason = format!("the path `{}` is not valid UTF-8", found.display());
        return Err(unusable(NOT_EXECUTED, reason).into());
    }
    Ok(found)
}

/// The first program called `name` on `PATH`, or else the first file, which is
/// then refused for what it is.
fn on_path(name: &OsStr) -> Option<PathBuf> {
    let paths = std::env::var_os("PATH").unwrap_or_default();
    let places = || std::env::split_paths(&paths).map(|dir| dir.join(name));
    places()
        .find(|candidate| is_executable(candidate))
        .or_else(|| places().find(|candidate| candidate.is_file()))
}

fn is_executable(path: &Path) -> bool {
    use std::os::unix::fs::PermissionsExt;
    std::fs::metadata(path)
        .map(|meta| meta.is_file() && meta.permissions().mode() & 0o111 != 0)
        .unwrap_or(false)
}

/// The lowest-precedence layer, granting the target executable itself.
///
/// Executing the target is filesystem access like any other, so without this a
/// program outside the system paths cannot start under its own policy. It sits
/// beneath the bundled profile so any user layer can retract it.
pub(super) fn implicit_target_layer(target: &Path) -> String {
    let program = toml_string(&absolute(target));
    format!("[filesystem]\nread = [{program}]\nexecute = [{program}]\n")
}

/// Render a path as a TOML basic string.
fn toml_string(path: &Path) -> String {
    crate::strings::quoted(&path.to_string_lossy())
}

pub(crate) fn absolute(path: &Path) -> PathBuf {
    std::path::absolute(path).unwrap_or_else(|_| path.to_path_buf())
}

/// `path` with the directory it is in resolved where it has a `..`, since a
/// sandbox may not have the directory that the step leads out of.
fn without_steps_up(path: PathBuf) -> PathBuf {
    if !path.components().any(|part| part == Component::ParentDir) {
        return path;
    }
    let dir = path.parent().and_then(|dir| dir.canonicalize().ok());
    let place = dir.zip(path.file_name()).map(|(dir, name)| dir.join(name));
    place.unwrap_or(path)
}

/// The directory the target actually lives in.
///
/// Resolved rather than taken as written: a program on `PATH` is often a symlink
/// into a store elsewhere, and the directory beside the link holds none of its
/// code. Reconciliation calls everything outside this directory unexpected, so
/// getting it wrong marks a program's own files as foreign access.
pub(crate) fn target_dir(target: &Path) -> PathBuf {
    std::fs::canonicalize(target)
        .or_else(|_| std::path::absolute(target))
        .unwrap_or_else(|_| target.to_path_buf())
        .parent()
        .map(Path::to_path_buf)
        .unwrap_or_else(|| PathBuf::from("/"))
}
