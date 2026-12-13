//! Keyring model: the lock state and the idle timeout.
//!
//! Pure: no I/O and no runtime. Only the locked state is constructed in this slice; unlocking
//! arrives with a later issue.

use std::time::Duration;

use thiserror::Error;

/// Whether the agent holds the user key.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LockState {
    /// The agent does not hold the user key.
    Locked,
    /// The agent holds the user key.
    Unlocked,
}

/// How long the agent stays unlocked after its last use. At least one second.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct IdleTimeout(Duration);

/// The idle timeout was shorter than one second.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
#[error("the idle timeout must be at least 1 second")]
pub struct IdleTimeoutTooShort;

impl IdleTimeout {
    /// The default of `TM-MEM-2`: 15 minutes.
    pub const DEFAULT: Self = Self(Duration::from_mins(15));

    /// Builds an idle timeout.
    ///
    /// # Errors
    ///
    /// Returns [`IdleTimeoutTooShort`] when `duration` is under one second.
    pub fn new(duration: Duration) -> Result<Self, IdleTimeoutTooShort> {
        if duration < Duration::from_secs(1) {
            return Err(IdleTimeoutTooShort);
        }
        Ok(Self(duration))
    }

    /// The timeout in whole seconds.
    #[must_use]
    pub const fn as_secs(self) -> u64 {
        self.0.as_secs()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_less_than_a_second() {
        assert_eq!(IdleTimeout::new(Duration::ZERO), Err(IdleTimeoutTooShort));
        assert_eq!(
            IdleTimeout::new(Duration::from_millis(999)),
            Err(IdleTimeoutTooShort)
        );
    }

    #[test]
    fn accepts_one_second_and_up() {
        assert_eq!(
            IdleTimeout::new(Duration::from_secs(1)).unwrap().as_secs(),
            1
        );
    }

    #[test]
    fn default_is_fifteen_minutes() {
        assert_eq!(IdleTimeout::DEFAULT.as_secs(), 900);
    }
}
