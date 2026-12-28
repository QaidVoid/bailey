//! Looking at kept layers.

use std::fs::File;
use std::io;
use std::os::fd::{AsRawFd, OwnedFd};
use std::os::unix::fs::MetadataExt;
use std::os::unix::process::{CommandExt, ExitStatusExt};
use std::path::Path;
use std::process::Command;

pub(crate) use super::commit::open_project;
use super::layer::{ChangeSet, Entry, Kind, shown, size};
use super::store::{self, Layer, State};
use super::tree::{Node, open_within};

/// Print one line for each of `layers`.
pub(crate) fn list(layers: &[Layer]) {
    if layers.is_empty() {
        println!("no changes are kept");
        return;
    }
    let width = layers.iter().map(|layer| layer.id.len()).max().unwrap_or(0);
    println!(
        "{:<width$}  {:<11}  {:>8}  {:<38}  PROJECT",
        "ID", "STATE", "AGE", "CHANGES"
    );
    for layer in layers {
        println!(
            "{:<width$}  {:<11}  {:>8}  {:<38}  {}",
            layer.id,
            match layer.record.state {
                State::Kept if layer.record.interrupted => "interrupted",
                State::Kept => "kept",
                State::Partial { .. } => "partial",
            },
            crate::cli::live::rough_duration(
                store::now().saturating_sub(layer.record.kept).as_secs()
            ),
            layer.record.changes.counts(),
            shown(&layer.record.baseline.project)
        );
    }
}

/// Print everything `layer` changes.
pub(crate) fn show(layer: &Layer) {
    let record = &layer.record;
    println!("project: {}", shown(&record.baseline.project));
    println!("made by: {}", shown(&record.target));
    println!("stored:  {}", shown(&layer.path));
    println!("size:    {} of {}", size(record.size), size(record.cap));
    println!("changes: {}", record.changes.counts());
    print!("{}", record.changes.listing(usize::MAX));
    if record.interrupted {
        println!("bailey was killed during the run, so its last changes may be incomplete");
    }
    let State::Partial { applied, failure } = &record.state else {
        return;
    };
    match failure {
        Some(failure) => {
            println!("a commit of this stopped part way at {failure}");
            println!("written before that: {}", applied.len());
            for path in applied {
                println!("  {}", shown(&path.0));
            }
        }
        None => println!(
            "bailey was killed while it committed this, so any of the paths above may have been \
             written"
        ),
    }
    if layer.files().is_none() {
        println!("the contents were lost with it");
    }
}

/// Print how the files of `layer` differ from the project, with `program` as
/// the `diff` to compare them with.
pub(crate) fn diff(layer: &Layer, program: &Path) -> io::Result<()> {
    let files = layer.files().ok_or_else(|| {
        io::Error::other(format!(
            "the contents of `{}` were lost when its commit was killed; `bailey changes show {}` \
             lists the paths",
            layer.id, layer.id
        ))
    })?;
    let project = open_project(&layer.record.baseline)?;
    differences(&project, &layer.record.changes, &files, program)
}

/// Print how `files`, which hold the contents of `changes`, differ from
/// `project`.
pub(crate) fn differences(
    project: &File,
    changes: &ChangeSet,
    files: &File,
    program: &Path,
) -> io::Result<()> {
    for entry in changes.differing() {
        let real = match Node::find(project, &entry.path) {
            Ok(real) => real,
            Err(error) => {
                println!("{entry}: the project cannot be read: {error}");
                continue;
            }
        };
        if matches!(
            entry.kind,
            Kind::File(_) | Kind::Directory { replaces: false }
        ) && let Some(real) = &real
            && entry.carried(real.meta.mode()) != entry.permissions()
        {
            println!(
                "mode of {} changes from {:03o} to {:03o}",
                shown(&entry.path),
                entry.carried(real.meta.mode()),
                entry.permissions()
            );
        }
        let was_file = real.is_some_and(|real| real.meta.is_file());
        let deleted = entry.kind == Kind::Deletion && was_file;
        let is_file = matches!(entry.kind, Kind::File(_)) && !entry.is_unreadable();
        if !is_file {
            println!("{entry}");
            if !deleted {
                continue;
            }
        }
        let old = was_file
            .then(|| open_file(project, &entry.path))
            .transpose();
        let new = is_file.then(|| open_file(files, &entry.path)).transpose();
        match old.and_then(|old| Ok((old, new?))) {
            Ok((old, new)) => {
                if !compare(program, entry, old, new)? {
                    break;
                }
            }
            Err(error) => println!("{entry}: cannot be read: {error}"),
        }
    }
    Ok(())
}

/// Open the file at `path`, which may have become something else since it was
/// listed.
fn open_file(dir: &File, path: &Path) -> io::Result<OwnedFd> {
    let file = File::from(open_within(dir, path, libc::O_RDONLY)?);
    match file.metadata()?.is_file() {
        true => Ok(file.into()),
        false => Err(io::Error::other("it is no longer a file")),
    }
}

/// Print how `new` differs from `old`, where either may be no file. Returns
/// whether anything still reads what is printed.
fn compare(
    program: &Path,
    entry: &Entry,
    old: Option<OwnedFd>,
    new: Option<OwnedFd>,
) -> io::Result<bool> {
    let name = shown(&entry.path);
    let side = |prefix: &str, file: Option<OwnedFd>| match file {
        Some(file) => Ok((format!("{prefix}/{name}"), file)),
        None => File::open("/dev/null").map(|none| ("/dev/null".to_owned(), none.into())),
    };
    let (before, old) = side("a", old)?;
    let (after, new) = side("b", new)?;
    let passed = [old.as_raw_fd(), new.as_raw_fd()];
    let mut command = Command::new(program);
    command
        .args(["-u", "--label", &before, "--label", &after])
        .args(passed.map(|fd| format!("/dev/fd/{fd}")));
    unsafe {
        command.pre_exec(move || {
            for fd in passed {
                if libc::fcntl(fd, libc::F_SETFD, 0) != 0 {
                    return Err(io::Error::last_os_error());
                }
            }
            Ok(())
        });
    }
    let ended = command.status()?;
    match (ended.code(), ended.signal()) {
        (Some(0 | 1), _) => Ok(true),
        (_, Some(libc::SIGPIPE)) => Ok(false),
        _ => Err(io::Error::other(format!("`diff` failed on {name}"))),
    }
}
