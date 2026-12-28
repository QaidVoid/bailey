//! Sandbox execution backends.
//!
//! Both the [`enforce`] and [`audit`] backends consume the same
//! [`crate::policy::Policy`]. Enforcement builds a deny-by-default world;
//! audit runs the target permissively while recording its access. The
//! [`probe`] module detects which kernel features are available.

pub mod audit;
pub mod audit_helper;
pub(crate) mod audit_notify;
pub mod cgroup;
pub(crate) mod dbus;
pub mod enforce;
pub(crate) mod fdpass;
pub mod forward;
pub mod fuse;
pub(crate) mod idmap;
pub mod isolation;
pub(crate) mod meeting;
pub mod network;
pub(crate) mod pidfd;
pub mod privileges;
pub mod probe;
pub mod relay;
pub mod report;
pub(crate) mod terminal;
pub mod world;

use std::ffi::OsString;
use std::io;
use std::path::PathBuf;

use crate::policy::Policy;

/// A program to run under a backend.
#[derive(Debug, Clone)]
pub struct Target {
    /// Path to the executable.
    pub program: PathBuf,
    /// Arguments passed to the executable.
    pub args: Vec<OsString>,
    /// Working directory, or `None` to inherit the current one.
    pub cwd: Option<PathBuf>,
}

/// A suffix another process cannot predict.
///
/// Drawn from the hasher seeds the standard library takes from the operating
/// system, so a name built from it cannot be pre-created by a process that
/// only knows the pid.
pub(crate) fn random_suffix() -> String {
    use std::hash::{BuildHasher, Hasher};

    let mut hasher = std::collections::hash_map::RandomState::new().build_hasher();
    hasher.write_u32(std::process::id());
    format!("{:016x}", hasher.finish())
}

/// An error produced while establishing a sandbox or running a target.
#[derive(Debug, thiserror::Error)]
pub enum BackendError {
    /// A required kernel feature is unavailable.
    #[error("required kernel feature unavailable: {0}")]
    Unsupported(String),
    /// An underlying I/O error occurred.
    #[error("io error: {0}")]
    Io(#[from] std::io::Error),
    /// A path the policy names could not be examined, so the run would start
    /// narrower than the policy says. The message carries the path and cause.
    #[error("{0}")]
    UnreadablePath(String),
    /// A command bailey runs on the caller's behalf failed. The message
    /// carries the command and cause.
    #[error("{0}")]
    Command(String),
    /// The sandbox was ready, and the target could not be executed in it.
    #[error("the target could not be executed: {0}")]
    NotExecuted(io::Error),
}

impl BackendError {
    /// What it means that the process of a target could not be started. The
    /// kernel refused the program, unless it had no process left to give.
    pub(crate) fn starting(error: io::Error) -> Self {
        match error.raw_os_error() {
            Some(libc::EAGAIN | libc::ENOMEM) => Self::Io(error),
            _ => Self::NotExecuted(error),
        }
    }
}

/// A sandbox execution backend.
pub trait Backend {
    /// Run `target` confined by `policy`, returning the target's exit code.
    fn run(&self, policy: &Policy, target: &Target) -> Result<i32, BackendError>;
}

#[cfg(test)]
mod fixture_ownership;
