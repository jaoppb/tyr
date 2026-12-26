//! The state lock of `tyr-state-dir` (`local-state.md` section 6, `TM-DISK-11`) as the
//! [`StateLock`] of Identity, with the bound a command waits.

use std::time::Duration;

use tyr_identity::{LockError, StateLock};
use tyr_state_dir::StateGuard;

use crate::{StateDir, state_error};

/// The longest any command waits for the lock: 45 seconds, past the 30 of a request to the server.
pub const LOCK_WAIT: Duration = Duration::from_secs(45);

/// A [`StateDir`] with the bound of the wait: the [`StateLock`] adapter.
#[derive(Debug, Clone)]
pub struct StateLocker {
    state: StateDir,
    wait: Duration,
}

impl StateLocker {
    /// The lock of `state`, waiting at most `wait` ([`LOCK_WAIT`] in production).
    #[must_use]
    pub const fn new(state: StateDir, wait: Duration) -> Self {
        Self { state, wait }
    }
}

impl StateLock for StateLocker {
    type Guard = StateGuard;

    fn acquire(&self) -> Result<StateGuard, LockError> {
        self.state.lock(self.wait)
    }
}

impl StateDir {
    /// Take the state lock, waiting at most `wait`. The directory is created `0700` and the
    /// `lock` file `0600` when they are absent; the file is opened without following a symbolic
    /// link and checked as every state file. Nothing is printed while waiting.
    ///
    /// # Errors
    ///
    /// [`LockError::Busy`] when the bound passes; [`LockError::State`] when the directory or the
    /// file is unsafe or cannot be used.
    pub fn lock(&self, wait: Duration) -> Result<StateGuard, LockError> {
        self.root.lock(wait).map_err(|error| match error {
            tyr_state_dir::Error::Busy => LockError::Busy,
            other => state_error(other).into(),
        })
    }
}
