//! Bailey: a layered, deny-by-default sandbox for running untrusted programs on
//! Linux.
//!
//! The crate is organized around a single mechanism-independent
//! [`policy::Policy`] that is produced by the cascading [`config`] resolver and
//! consumed by the execution [`backend`]s. Enforcement and audit are separate
//! backends over that shared policy, because Landlock has no permissive mode:
//! observing what a program needs and denying what it may not do are different
//! mechanisms.
//!
//! A program that confines others itself, such as a service supervisor, builds
//! on [`embed`].

/// Write a line to standard error, which may be closed: that must not cost the
/// user the changes that are being settled, or the status of the target.
macro_rules! tell {
    ($($said:tt)*) => {{
        use std::io::Write as _;
        let _ = writeln!(std::io::stderr(), $($said)*);
    }};
}

pub mod backend;
/// The wire protocol between bailey and the `bailey-broker` helper.
pub mod broker;
pub(crate) mod caches;
pub mod cli;
pub mod config;
pub mod embed;
pub(crate) mod engines;
pub(crate) mod environment;
pub mod event;
pub mod hook;
pub mod hooks;
pub(crate) mod launch;
pub mod policy;
pub mod profiles;
pub(crate) mod proposal;
pub mod reconcile;
pub mod registry;
pub mod strings;
pub mod trust;
pub mod workspace;

/// Serialization for the tests that mutate the process environment.
///
/// A test that sets a variable races every test reading one, which is how a
/// run that passed alone fails beside its neighbours. Anything that touches
/// the environment holds this while it does.
#[cfg(test)]
pub(crate) mod test_support {
    use std::sync::{Mutex, MutexGuard, OnceLock};

    fn lock() -> &'static Mutex<()> {
        static LOCK: OnceLock<Mutex<()>> = OnceLock::new();
        LOCK.get_or_init(|| Mutex::new(()))
    }

    /// Report a unit test as skipped, and record the skip where CI asks for it,
    /// as `tests/common/mod.rs` does.
    pub(crate) fn skip(reason: &str) {
        use std::io::Write;

        eprintln!("skipping: {reason}");
        let Some(path) = std::env::var_os("BAILEY_TEST_SKIP_LOG") else {
            return;
        };
        let log = std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(path);
        let thread = std::thread::current();
        let test = thread.name().unwrap_or("unknown");
        if let Ok(mut log) = log {
            let line = format!("{}::{test}\t{reason}\n", env!("CARGO_CRATE_NAME"));
            let _ = log.write_all(line.as_bytes());
        }
    }

    /// Holds the environment steady until the guard is dropped.
    pub(crate) fn env_lock() -> MutexGuard<'static, ()> {
        lock()
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }
}
