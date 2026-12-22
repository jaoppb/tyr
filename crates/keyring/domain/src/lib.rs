//! Keyring model: custody of the user key, the idle deadline, and the closed error sets.
//!
//! Pure: no I/O, no runtime and no clock reads; the caller passes the time in
//! (`TM-MEM-1`, `TM-MEM-2`, `TM-MEM-3`, `TM-MEM-5`).

use std::fmt;
use std::time::{Duration, Instant};

use thiserror::Error;
use tyr_crypto::{Kdf, KdfError, UserKey};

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

    /// The deadline `now` plus the timeout. `None` when the sum does not fit the clock: the key
    /// then never expires. There is no maximum value.
    #[must_use]
    pub fn deadline(self, now: Instant) -> Option<Instant> {
        now.checked_add(self.0)
    }
}

/// Raw KDF parameters as received, not yet checked against the bounds of
/// `bitwarden-contracts.md` section 12.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KdfParams {
    /// PBKDF2-HMAC-SHA256.
    Pbkdf2 {
        /// Iterations.
        iterations: u32,
    },
    /// Argon2id.
    Argon2id {
        /// Iterations.
        iterations: u32,
        /// Memory in MiB.
        memory_mib: u32,
        /// Parallelism.
        parallelism: u32,
    },
}

impl KdfParams {
    /// Check the numbers against the floor and ceiling.
    ///
    /// # Errors
    ///
    /// [`KdfError`] naming the first parameter outside its bounds.
    pub const fn validate(self) -> Result<Kdf, KdfError> {
        match self {
            Self::Pbkdf2 { iterations } => Kdf::pbkdf2(iterations),
            Self::Argon2id {
                iterations,
                memory_mib,
                parallelism,
            } => Kdf::argon2id(iterations, memory_mib, parallelism),
        }
    }
}

/// A KDF could not run.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
pub enum KdfFailure {
    /// A parameter is outside its bounds; the message names it and the bound.
    #[error("{0}")]
    Refused(KdfError),
    /// The derivation failed at run time.
    #[error("key derivation failed")]
    Derivation,
}

impl From<KdfError> for KdfFailure {
    fn from(error: KdfError) -> Self {
        match error {
            KdfError::Derivation => Self::Derivation,
            other => Self::Refused(other),
        }
    }
}

/// Why an unlock did not succeed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
pub enum UnlockError {
    /// The MAC of the protected key did not verify: the password is wrong.
    #[error("the master password is wrong")]
    WrongPassword,
    /// The protected key is malformed, or verifies but is not a 64-byte key.
    #[error("the protected key is invalid")]
    InvalidProtectedKey,
    /// The protected key has a type other than 2.
    #[error("unsupported protected key type")]
    UnsupportedProtectedKey,
    /// The KDF was refused or failed.
    #[error("{0}")]
    Kdf(#[from] KdfFailure),
}

/// Why one cipherstring was not decrypted. The messages are fixed and carry no data.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
pub enum ItemError {
    /// The cipherstring is malformed.
    #[error("malformed cipherstring")]
    Malformed,
    /// A well-known type that is not accepted (0, 3 to 7).
    #[error("unsupported cipherstring type")]
    UnsupportedType,
    /// A type number that is not known.
    #[error("unknown cipherstring type")]
    UnknownType,
    /// The MAC does not match.
    #[error("MAC mismatch")]
    MacMismatch,
    /// The PKCS#7 padding is invalid.
    #[error("invalid padding")]
    InvalidPadding,
    /// An unwrapped item key is not 64 bytes.
    #[error("invalid key length")]
    InvalidKeyLength,
}

/// Why one blob cipher was not opened. The messages are fixed and carry no data.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
pub enum BlobItemError {
    /// The item key could not be unwrapped.
    #[error("item key: {0}")]
    ItemKey(ItemError),
    /// The wrapped content-encryption key could not be decrypted.
    #[error("wrapped key: {0}")]
    WrappedKey(ItemError),
    /// Not the structure of section 22.6.
    #[error("malformed blob")]
    Malformed,
    /// An algorithm, a content version or an item type `tyr` does not open.
    #[error("unsupported blob")]
    Unsupported,
    /// The header does not fit the key, or authentication or the padding failed.
    #[error("the blob could not be authenticated")]
    Rejected,
}

/// Why an item TOTP code was not computed. The messages are fixed and carry no data.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
pub enum TotpError {
    /// The TOTP cipherstring could not be parsed or decrypted.
    #[error("{0}")]
    Secret(ItemError),
    /// The item key could not be unwrapped.
    #[error("item key: {0}")]
    ItemKey(ItemError),
    /// The blob could not be opened.
    #[error("{0}")]
    Blob(BlobItemError),
    /// The blob stores no TOTP secret.
    #[error("the item has no TOTP secret")]
    Absent,
    /// The decrypted secret is not one of the forms of `bitwarden-contracts.md` section 18.
    #[error("unsupported TOTP secret")]
    Unsupported,
    /// The wall clock is missing or reads a time before the UNIX epoch, or the digest could not
    /// be formatted.
    #[error("the code could not be computed")]
    Internal,
}

/// Why one value was not encrypted. The message is fixed and carries no data.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
pub enum EncryptEntryError {
    /// A value marked as a TOTP secret is not one of the forms of `bitwarden-contracts.md`
    /// section 18.
    #[error("unsupported TOTP secret")]
    UnsupportedTotp,
}

/// The request needs the user key and the agent is locked.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
#[error("the agent is locked")]
pub struct Locked;

enum State {
    Locked,
    Unlocked {
        key: UserKey,
        deadline: Option<Instant>,
    },
}

/// Who holds the user key, and until when. The only owner of the key in the agent.
///
/// Dropping the key (lock, expiry, replacement, drop of the custody) zeroizes it. No `Clone`;
/// `Debug` prints the state only.
pub struct Custody {
    state: State,
}

impl Custody {
    /// Custody with no key.
    #[must_use]
    pub const fn locked() -> Self {
        Self {
            state: State::Locked,
        }
    }

    /// Hold `key` until `deadline` (`None`: never expires). The old key, if any, is dropped.
    pub fn unlock(&mut self, key: UserKey, deadline: Option<Instant>) {
        self.state = State::Unlocked { key, deadline };
    }

    /// Drop the key.
    pub fn lock(&mut self) {
        self.state = State::Locked;
    }

    /// Move the deadline. No effect when locked.
    pub const fn touch(&mut self, new_deadline: Option<Instant>) {
        if let State::Unlocked { deadline, .. } = &mut self.state {
            *deadline = new_deadline;
        }
    }

    /// Lock when the deadline has passed (`now >= deadline`). Returns whether it locked.
    pub fn expire_if_due(&mut self, now: Instant) -> bool {
        let due = matches!(
            &self.state,
            State::Unlocked { deadline: Some(deadline), .. } if now >= *deadline
        );
        if due {
            self.state = State::Locked;
        }
        due
    }

    /// The lock state.
    #[must_use]
    pub const fn lock_state(&self) -> LockState {
        match self.state {
            State::Locked => LockState::Locked,
            State::Unlocked { .. } => LockState::Unlocked,
        }
    }

    /// The held key, when unlocked.
    #[must_use]
    pub const fn user_key(&self) -> Option<&UserKey> {
        match &self.state {
            State::Locked => None,
            State::Unlocked { key, .. } => Some(key),
        }
    }

    /// The deadline; `None` when locked or when the key never expires.
    #[must_use]
    pub const fn deadline(&self) -> Option<Instant> {
        match &self.state {
            State::Unlocked { deadline, .. } => *deadline,
            State::Locked => None,
        }
    }
}

impl fmt::Debug for Custody {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Custody")
            .field("state", &self.lock_state())
            .finish_non_exhaustive()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn key() -> UserKey {
        UserKey::from_bytes(&[7; 64]).unwrap()
    }

    fn at(base: Instant, secs: u64) -> Instant {
        base + Duration::from_secs(secs)
    }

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

    #[test]
    fn the_deadline_is_now_plus_the_timeout_and_overflow_means_never() {
        let now = Instant::now();
        let timeout = IdleTimeout::new(Duration::from_secs(30)).unwrap();
        assert_eq!(timeout.deadline(now), Some(at(now, 30)));
        let huge = IdleTimeout::new(Duration::MAX).unwrap();
        assert_eq!(huge.deadline(now), None);
    }

    #[test]
    fn kdf_params_are_checked_against_the_bounds() {
        assert!(KdfParams::Pbkdf2 { iterations: 5000 }.validate().is_ok());
        assert!(KdfParams::Pbkdf2 { iterations: 4999 }.validate().is_err());
        assert!(
            KdfParams::Argon2id {
                iterations: 3,
                memory_mib: 64,
                parallelism: 4
            }
            .validate()
            .is_ok()
        );
        assert!(
            KdfParams::Argon2id {
                iterations: 3,
                memory_mib: 2049,
                parallelism: 4
            }
            .validate()
            .is_err()
        );
    }

    #[test]
    fn custody_starts_locked_and_unlock_replaces_the_key() {
        let now = Instant::now();
        let mut custody = Custody::locked();
        assert_eq!(custody.lock_state(), LockState::Locked);
        assert!(custody.user_key().is_none());
        custody.unlock(key(), Some(at(now, 10)));
        assert_eq!(custody.lock_state(), LockState::Unlocked);
        assert!(custody.user_key().is_some());
        assert_eq!(custody.deadline(), Some(at(now, 10)));
        custody.unlock(key(), Some(at(now, 20)));
        assert_eq!(custody.deadline(), Some(at(now, 20)));
    }

    #[test]
    fn lock_drops_the_key_and_is_idempotent() {
        let mut custody = Custody::locked();
        custody.unlock(key(), None);
        custody.lock();
        assert_eq!(custody.lock_state(), LockState::Locked);
        assert!(custody.user_key().is_none());
        custody.lock();
        assert_eq!(custody.lock_state(), LockState::Locked);
    }

    #[test]
    fn touch_moves_the_deadline_only_while_unlocked() {
        let now = Instant::now();
        let mut custody = Custody::locked();
        custody.touch(Some(at(now, 5)));
        assert_eq!(custody.deadline(), None);
        assert_eq!(custody.lock_state(), LockState::Locked);
        custody.unlock(key(), Some(at(now, 10)));
        custody.touch(Some(at(now, 30)));
        assert_eq!(custody.deadline(), Some(at(now, 30)));
    }

    #[test]
    fn expiry_happens_exactly_at_the_deadline() {
        let now = Instant::now();
        let mut custody = Custody::locked();
        custody.unlock(key(), Some(at(now, 10)));
        assert!(!custody.expire_if_due(at(now, 9)));
        assert_eq!(custody.lock_state(), LockState::Unlocked);
        assert!(custody.expire_if_due(at(now, 10)));
        assert_eq!(custody.lock_state(), LockState::Locked);
        assert!(!custody.expire_if_due(at(now, 11)));
    }

    #[test]
    fn a_key_without_a_deadline_never_expires() {
        let now = Instant::now();
        let mut custody = Custody::locked();
        custody.unlock(key(), None);
        assert!(!custody.expire_if_due(at(now, 1_000_000)));
        assert_eq!(custody.lock_state(), LockState::Unlocked);
    }

    #[test]
    fn debug_prints_the_state_only() {
        let mut custody = Custody::locked();
        custody.unlock(key(), None);
        assert_eq!(format!("{custody:?}"), "Custody { state: Unlocked, .. }");
    }

    #[test]
    fn the_encrypt_entry_error_has_the_fixed_message_of_the_contract() {
        assert_eq!(
            EncryptEntryError::UnsupportedTotp.to_string(),
            "unsupported TOTP secret"
        );
    }

    #[test]
    fn item_errors_have_the_fixed_messages_of_the_contract() {
        let messages = [
            (ItemError::Malformed, "malformed cipherstring"),
            (ItemError::UnsupportedType, "unsupported cipherstring type"),
            (ItemError::UnknownType, "unknown cipherstring type"),
            (ItemError::MacMismatch, "MAC mismatch"),
            (ItemError::InvalidPadding, "invalid padding"),
            (ItemError::InvalidKeyLength, "invalid key length"),
        ];
        for (error, message) in messages {
            assert_eq!(error.to_string(), message);
        }
    }
}
