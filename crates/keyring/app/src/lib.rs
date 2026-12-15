//! Keyring use cases. Pure: no I/O, no runtime and no clock reads; time comes from the [`Clock`]
//! port.
//!
//! Stateless use cases ([`derive_user_key`], [`password_hash`]) run the KDF without any keyring
//! lock held; [`Keyring`] holds the user key and the idle deadline. Requirements: `TM-MEM-1`,
//! `TM-MEM-2`, `TM-MEM-3`, `TM-MEM-5`.

use std::sync::Arc;
use std::time::Instant;

use tyr_cipherstring::{CipherString, ParseError};
use tyr_crypto::{DecryptError, Kdf, MasterKey, UserKey};
use tyr_keyring_domain::{
    Custody, IdleTimeout, ItemError, KdfFailure, KdfParams, Locked, UnlockError,
};

pub use tyr_crypto::{Plaintext, SecretString};
pub use tyr_keyring_domain::LockState;

/// The source of time. The agent uses the runtime clock; tests use a fake one.
pub trait Clock: Send + Sync {
    /// The current instant.
    fn now(&self) -> Instant;
}

/// A user key that was unwrapped and verified. Opaque: the only way to unlock a [`Keyring`].
pub struct VerifiedUserKey(UserKey);

/// An unlock request that passed every check that needs no key: the KDF bounds and the protected
/// key syntax and type. Deriving from it is the only expensive step.
pub struct UnlockPlan {
    kdf: Kdf,
    protected_key: CipherString,
}

impl UnlockPlan {
    /// Run the checks that need no key, before any derivation.
    ///
    /// # Errors
    ///
    /// [`UnlockError`] when the KDF parameters are out of bounds or the protected key is
    /// malformed or not of type 2.
    pub fn new(kdf: KdfParams, protected_key: &str) -> Result<Self, UnlockError> {
        let kdf = kdf.validate().map_err(KdfFailure::from)?;
        let protected_key = protected_key
            .parse::<CipherString>()
            .map_err(|error| match error {
                ParseError::Malformed => UnlockError::InvalidProtectedKey,
                ParseError::UnsupportedType | ParseError::UnknownType => {
                    UnlockError::UnsupportedProtectedKey
                }
            })?;
        Ok(Self { kdf, protected_key })
    }

    /// Run the KDF, unwrap the protected key and verify its MAC. The master key and the stretched
    /// key are dropped, and so zeroized, before this returns (`TM-MEM-1`).
    ///
    /// # Errors
    ///
    /// [`UnlockError::WrongPassword`] on a MAC mismatch, [`UnlockError::InvalidProtectedKey`]
    /// when the verified key is not a 64-byte key, [`UnlockError::Kdf`] when the KDF fails.
    pub fn derive(&self, password: &[u8], email: &str) -> Result<VerifiedUserKey, UnlockError> {
        let master = MasterKey::derive(password, email, &self.kdf).map_err(KdfFailure::from)?;
        let key = master
            .stretch()
            .unwrap_user_key(&self.protected_key)
            .map_err(|error| match error {
                DecryptError::MacMismatch => UnlockError::WrongPassword,
                DecryptError::InvalidPadding | DecryptError::InvalidKeyLength => {
                    UnlockError::InvalidProtectedKey
                }
            })?;
        Ok(VerifiedUserKey(key))
    }
}

/// Derive and verify the user key from the master password.
///
/// # Errors
///
/// [`UnlockError`]; see [`UnlockPlan::new`] and [`UnlockPlan::derive`].
pub fn derive_user_key(
    password: &[u8],
    email: &str,
    kdf: KdfParams,
    protected_key: &str,
) -> Result<VerifiedUserKey, UnlockError> {
    UnlockPlan::new(kdf, protected_key)?.derive(password, email)
}

/// The master password hash of `bitwarden-contracts.md` section 10.3, in base64. The master key
/// and the hash bytes are dropped before this returns (`TM-MEM-1`).
///
/// # Errors
///
/// [`KdfFailure`] when the KDF is refused or fails.
pub fn password_hash(
    password: &[u8],
    email: &str,
    kdf: KdfParams,
) -> Result<SecretString, KdfFailure> {
    let kdf = kdf.validate()?;
    let master = MasterKey::derive(password, email, &kdf)?;
    Ok(master.password_hash(password).to_base64())
}

/// What "report status" answers.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Status {
    /// The lock state.
    pub state: LockState,
    /// The idle timeout.
    pub idle_timeout: IdleTimeout,
}

/// One group of a decrypt batch: an optional wrapped item key and its cipherstrings.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Group<'a> {
    /// The wrapped item key; `None` means the user key.
    pub item_key: Option<&'a str>,
    /// The cipherstrings.
    pub items: Vec<&'a str>,
}

/// The outcome of one group.
pub enum GroupOutcome {
    /// One result per cipherstring, in order.
    Items(Vec<Result<Plaintext, ItemError>>),
    /// The item key could not be unwrapped: every cipherstring of the group fails with it.
    ItemKeyFailed(ItemError),
}

const fn item_error(error: ParseError) -> ItemError {
    match error {
        ParseError::Malformed => ItemError::Malformed,
        ParseError::UnsupportedType => ItemError::UnsupportedType,
        ParseError::UnknownType => ItemError::UnknownType,
    }
}

const fn decrypt_error(error: DecryptError) -> ItemError {
    match error {
        DecryptError::MacMismatch => ItemError::MacMismatch,
        DecryptError::InvalidPadding => ItemError::InvalidPadding,
        DecryptError::InvalidKeyLength => ItemError::InvalidKeyLength,
    }
}

fn decrypt_items(
    group: &Group<'_>,
    decrypt: impl Fn(&CipherString) -> Result<Plaintext, DecryptError>,
) -> GroupOutcome {
    GroupOutcome::Items(
        group
            .items
            .iter()
            .map(|item| {
                item.parse::<CipherString>()
                    .map_err(item_error)
                    .and_then(|cipherstring| decrypt(&cipherstring).map_err(decrypt_error))
            })
            .collect(),
    )
}

fn decrypt_group(key: &UserKey, group: &Group<'_>) -> GroupOutcome {
    let Some(wrapped) = group.item_key else {
        return decrypt_items(group, |cipherstring| key.decrypt_field(cipherstring));
    };
    let unwrapped = wrapped
        .parse::<CipherString>()
        .map_err(item_error)
        .and_then(|wrapped| key.unwrap_item_key(&wrapped).map_err(decrypt_error));
    match unwrapped {
        Ok(item_key) => decrypt_items(group, |cipherstring| item_key.decrypt_field(cipherstring)),
        Err(error) => GroupOutcome::ItemKeyFailed(error),
    }
}

/// The agent's keyring: the custody of the user key and the idle rules. Starts locked.
///
/// Every operation that reads the lock state first locks the key when the deadline has passed.
/// No `Clone` or `Copy`; `Debug` prints the state only.
pub struct Keyring {
    idle_timeout: IdleTimeout,
    clock: Arc<dyn Clock>,
    custody: Custody,
}

impl std::fmt::Debug for Keyring {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Keyring")
            .field("custody", &self.custody)
            .finish_non_exhaustive()
    }
}

impl Keyring {
    /// A new keyring, locked, with the configured idle timeout.
    #[must_use]
    pub const fn new(idle_timeout: IdleTimeout, clock: Arc<dyn Clock>) -> Self {
        Self {
            idle_timeout,
            clock,
            custody: Custody::locked(),
        }
    }

    /// Lock when the deadline has passed. Returns whether it locked.
    pub fn expire_if_due(&mut self) -> bool {
        self.custody.expire_if_due(self.clock.now())
    }

    /// Use case "report status".
    pub fn report_status(&mut self) -> Status {
        self.expire_if_due();
        Status {
            state: self.custody.lock_state(),
            idle_timeout: self.idle_timeout,
        }
    }

    /// Use case "unlock": hold the verified key and start the idle timer. A previously held key
    /// is dropped.
    pub fn unlock(&mut self, key: VerifiedUserKey) {
        self.expire_if_due();
        let deadline = self.idle_timeout.deadline(self.clock.now());
        self.custody.unlock(key.0, deadline);
    }

    /// Use case "lock": drop the key. Succeeds also when already locked.
    pub fn lock(&mut self) {
        self.custody.lock();
    }

    /// Use case "decrypt": one outcome per group. Does not move the deadline; call
    /// [`Keyring::confirm_decrypt`] once the answer was encoded within the limit.
    ///
    /// # Errors
    ///
    /// [`Locked`] when the agent holds no key.
    pub fn decrypt(&mut self, groups: &[Group<'_>]) -> Result<Vec<GroupOutcome>, Locked> {
        self.expire_if_due();
        let key = self.custody.user_key().ok_or(Locked)?;
        Ok(groups
            .iter()
            .map(|group| decrypt_group(key, group))
            .collect())
    }

    /// Restart the idle timer after a `decrypt` that decrypted something and was answered `ok`.
    pub fn confirm_decrypt(&mut self) {
        if self.expire_if_due() {
            return;
        }
        let deadline = self.idle_timeout.deadline(self.clock.now());
        self.custody.touch(deadline);
    }

    /// The deadline, without reading the clock; `None` when locked or never expiring.
    #[must_use]
    pub const fn deadline(&self) -> Option<Instant> {
        self.custody.deadline()
    }

    /// Whether the key is held, without reading the clock.
    #[must_use]
    pub const fn holds_key(&self) -> bool {
        self.custody.user_key().is_some()
    }
}
