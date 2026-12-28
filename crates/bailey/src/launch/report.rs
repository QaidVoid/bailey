//! Where the machine-readable report of a run goes.

use std::fs::File;
use std::io::{self, Write};
use std::os::fd::{FromRawFd, RawFd};
use std::path::PathBuf;

use crate::launch::start::Ended;
use crate::launch::status;
use crate::strings::quoted;

/// What `--report` names.
#[derive(Debug, Clone)]
pub(crate) enum Destination {
    File(PathBuf),
    Descriptor(RawFd),
}

impl Destination {
    /// Read `fd:N` as a descriptor, and anything else as a path.
    pub(crate) fn parse(text: &str) -> Result<Self, String> {
        let Some(number) = text.strip_prefix("fd:") else {
            return Ok(Self::File(text.into()));
        };
        match number.parse() {
            Ok(0..=2) => Err("descriptors 0 to 2 are the target's own streams".into()),
            Ok(fd) if fd > 2 => Ok(Self::Descriptor(fd)),
            _ => Err(format!("`{number}` is not the number of a descriptor")),
        }
    }

    /// Open it before anything is started, so that a run is not made whose
    /// report has nowhere to go. No other program inherits it.
    fn open(&self) -> anyhow::Result<File> {
        match self {
            Self::File(path) => File::create(path).map_err(|error| {
                anyhow::anyhow!("the report `{}` cannot be written: {error}", path.display())
            }),
            Self::Descriptor(fd) => {
                let flags = unsafe { libc::fcntl(*fd, libc::F_GETFL) };
                if flags < 0 || flags & libc::O_ACCMODE == libc::O_RDONLY {
                    anyhow::bail!(
                        "the report cannot be written: descriptor {fd} is not open for writing"
                    );
                }
                if unsafe { libc::fcntl(*fd, libc::F_SETFD, libc::FD_CLOEXEC) } < 0 {
                    return Err(io::Error::last_os_error().into());
                }
                Ok(unsafe { File::from_raw_fd(*fd) })
            }
        }
    }
}

/// Make a run with `run`, and write to `destination` how it ended or why it was
/// refused.
///
/// The process that made the network of a run leaves the report to the one that
/// went on in it, which has seen the run.
pub(crate) fn reported(
    destination: Option<&Destination>,
    run: impl FnOnce() -> anyhow::Result<Ended>,
) -> anyhow::Result<Ended> {
    let Some(destination) = destination else {
        return run();
    };
    let mut file = destination.open()?;
    let ended = run();
    let text = match &ended {
        Ok(Ended::Elsewhere(_)) => return ended,
        Ok(Ended::Here {
            outcome, report, ..
        }) => report.to_json(outcome.exit),
        Err(error) => refusal(error),
    };
    if let Err(error) = writeln!(file, "{text}") {
        eprintln!("bailey: warning: the report could not be written: {error}");
    }
    ended
}

/// The report of a run that bailey did not start or did not see through.
fn refusal(error: &anyhow::Error) -> String {
    format!(
        "{{\"applied\":[],\"skipped\":[],\"exit_code\":null,\"signal\":null,\
         \"timed_out\":false,\"status\":{},\"status_from\":\"bailey\",\"error\":{}}}",
        status::of(error),
        quoted(&crate::cli::explained(error))
    )
}
