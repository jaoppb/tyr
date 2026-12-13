//! Keyring use cases. Pure: no I/O and no runtime.
//!
//! This slice has one use case, "report status", and only the locked state exists.

use tyr_keyring_domain::{IdleTimeout, LockState};

/// What "report status" answers.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Status {
    /// The lock state.
    pub state: LockState,
    /// The idle timeout.
    pub idle_timeout: IdleTimeout,
}

/// The agent's keyring. Always locked here.
#[derive(Debug, Clone, Copy)]
pub struct Keyring {
    idle_timeout: IdleTimeout,
}

impl Keyring {
    /// A new keyring, locked, with the configured idle timeout.
    #[must_use]
    pub const fn locked(idle_timeout: IdleTimeout) -> Self {
        Self { idle_timeout }
    }

    /// Use case "report status".
    #[must_use]
    pub const fn report_status(&self) -> Status {
        Status {
            state: LockState::Locked,
            idle_timeout: self.idle_timeout,
        }
    }
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use super::*;

    #[test]
    fn reports_locked_with_the_configured_timeout() {
        let timeout = IdleTimeout::new(Duration::from_secs(30)).unwrap();
        let status = Keyring::locked(timeout).report_status();
        assert_eq!(status.state, LockState::Locked);
        assert_eq!(status.idle_timeout.as_secs(), 30);
    }
}
