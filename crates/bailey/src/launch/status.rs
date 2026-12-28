//! The status bailey exits with when the target did not decide it.

use crate::backend::BackendError;

/// bailey failed, so the target was not started or its end was not seen.
pub(crate) const FAILED: i32 = 125;
/// The target was found, and could not be executed.
pub(crate) const NOT_EXECUTED: i32 = 126;
/// The target was not found.
pub(crate) const NOT_FOUND: i32 = 127;

/// A program that cannot be the target of a run.
#[derive(Debug, thiserror::Error)]
#[error("{reason}")]
pub(crate) struct Unusable {
    pub reason: String,
    pub status: i32,
}

/// The status that tells a caller what `error` kept from running.
pub(crate) fn of(error: &anyhow::Error) -> i32 {
    if let Some(unusable) = error.downcast_ref::<Unusable>() {
        return unusable.status;
    }
    match error.downcast_ref::<BackendError>() {
        Some(BackendError::NotExecuted(_)) => NOT_EXECUTED,
        _ => FAILED,
    }
}
