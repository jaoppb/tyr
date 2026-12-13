//! Keyring use cases. Pure: no I/O and no runtime.
//!
//! This slice has one use case, "report status", and only the locked state exists.

#![forbid(unsafe_code)]

use tyr_keyring_domain::{IdleTimeout, LockState};

/// What "report status" answers.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Status {
    pub state: LockState,
    pub idle_timeout: IdleTimeout,
}

/// The agent's keyring. Always locked here.
#[derive(Debug, Clone, Copy)]
pub struct Keyring {
    idle_timeout: IdleTimeout,
}

impl Keyring {
    /// A new keyring, locked, with the configured idle timeout.
    pub fn locked(idle_timeout: IdleTimeout) -> Self {
        Self { idle_timeout }
    }

    /// Use case "report status".
    pub fn report_status(&self) -> Status {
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
