//! Lifecycle hooks and their execution.
//!
//! Hooks are user-defined shell commands run at defined points in a sandbox
//! run. A failing `pre-launch` hook aborts the run; a `post-exit` hook is
//! best-effort and does not.

use std::cell::Cell;
use std::io;
use std::process::Command;
use std::ptr::NonNull;
use std::sync::atomic::{AtomicI32, Ordering};

/// Commands run at defined points in a sandbox run.
#[derive(Debug, Clone, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct Hooks {
    /// Commands run before the target starts. A failure aborts the run.
    pub pre_launch: Vec<String>,
    /// Commands run after the target terminates.
    pub post_exit: Vec<String>,
}

/// The `[hooks]` keys that name commands a config will run, in the order they
/// run.
///
/// One definition, so a report of what a config will do cannot name a key the
/// schema does not read. `on_violation` is absent on purpose: a config that
/// still sets it is accepted for backwards compatibility, and nothing can ever
/// trigger it.
pub const HOOK_KEYS: [&str; 2] = ["pre_launch", "post_exit"];

/// An error produced while running a hook command.
#[derive(Debug, thiserror::Error)]
pub enum HookError {
    /// The hook command failed to spawn.
    #[error("failed to spawn hook `{command}`: {source}")]
    Spawn {
        /// The command that failed to spawn.
        command: String,
        /// The underlying I/O error.
        #[source]
        source: std::io::Error,
    },
    /// The hook command ran but exited with a non-zero status.
    #[error("hook `{command}` exited with status {code}")]
    Failed {
        /// The command that failed.
        command: String,
        /// The reported exit code (`-1` if terminated by a signal).
        code: i32,
    },
}

impl Hooks {
    /// Run the `pre-launch` commands in order, aborting on the first failure.
    pub fn run_pre_launch(&self) -> Result<(), HookError> {
        run_all(&self.pre_launch, &[])
    }

    /// Run the `post-exit` commands in order.
    ///
    /// The target's exit code is exposed to each command as the
    /// `BAILEY_EXIT_CODE` environment variable.
    pub fn run_post_exit(&self, exit_code: i32) -> Result<(), HookError> {
        run_all(
            &self.post_exit,
            &[("BAILEY_EXIT_CODE", exit_code.to_string())],
        )
    }
}

/// The hooks of one run, which belong to the process that begins them.
///
/// Once the `pre_launch` commands succeeded, the `post_exit` ones run when this
/// is dropped, however the run went. A process forked meanwhile runs neither.
pub(crate) struct Lifecycle<'a> {
    hooks: &'a Hooks,
    owner: Cell<Option<u32>>,
    code: SharedCode,
}

/// The exit code the `post_exit` commands are told, in memory that a process
/// forked meanwhile shares: the target may be that process's child.
struct SharedCode(NonNull<AtomicI32>);

impl SharedCode {
    fn new(code: i32) -> io::Result<Self> {
        let memory = unsafe {
            libc::mmap(
                std::ptr::null_mut(),
                size_of::<AtomicI32>(),
                libc::PROT_READ | libc::PROT_WRITE,
                libc::MAP_SHARED | libc::MAP_ANONYMOUS,
                -1,
                0,
            )
        };
        if memory == libc::MAP_FAILED {
            return Err(io::Error::last_os_error());
        }
        let shared = Self(NonNull::new(memory.cast()).expect("a mapping has an address"));
        shared.get().store(code, Ordering::SeqCst);
        Ok(shared)
    }

    fn get(&self) -> &AtomicI32 {
        unsafe { self.0.as_ref() }
    }
}

impl Drop for SharedCode {
    fn drop(&mut self) {
        unsafe { libc::munmap(self.0.as_ptr().cast(), size_of::<AtomicI32>()) };
    }
}

impl<'a> Lifecycle<'a> {
    pub(crate) fn of(hooks: &'a Hooks) -> io::Result<Self> {
        Ok(Self {
            hooks,
            owner: Cell::new(None),
            code: SharedCode::new(1)?,
        })
    }

    pub(crate) fn begin(&self) -> Result<(), HookError> {
        self.hooks.run_pre_launch()?;
        self.owner.set(Some(std::process::id()));
        Ok(())
    }

    /// Note the exit code the `post_exit` commands are to be told. It is 1 for
    /// a run that never got that far.
    pub(crate) fn exited(&self, code: i32) {
        self.code.get().store(code, Ordering::SeqCst);
    }
}

impl Drop for Lifecycle<'_> {
    fn drop(&mut self) {
        if self.owner.get() == Some(std::process::id())
            && let Err(error) = self
                .hooks
                .run_post_exit(self.code.get().load(Ordering::SeqCst))
        {
            tell!("bailey: post-exit hook failed: {error}");
        }
    }
}

fn run_all(commands: &[String], env: &[(&str, String)]) -> Result<(), HookError> {
    for command in commands {
        let mut cmd = Command::new("sh");
        cmd.arg("-c").arg(command);
        for (key, value) in env {
            cmd.env(key, value);
        }
        let status = cmd.status().map_err(|source| HookError::Spawn {
            command: command.clone(),
            source,
        })?;
        if !status.success() {
            return Err(HookError::Failed {
                command: command.clone(),
                code: status.code().unwrap_or(-1),
            });
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pre_launch_aborts_on_failure() {
        let hooks = Hooks {
            pre_launch: vec!["exit 1".into()],
            ..Default::default()
        };
        assert!(matches!(
            hooks.run_pre_launch(),
            Err(HookError::Failed { code: 1, .. })
        ));
    }

    #[test]
    fn pre_launch_succeeds_when_all_pass() {
        let hooks = Hooks {
            pre_launch: vec!["true".into(), "true".into()],
            ..Default::default()
        };
        assert!(hooks.run_pre_launch().is_ok());
    }
}
