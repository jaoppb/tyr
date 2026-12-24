//! Identity use cases and ports: report the account, sign in, refresh the session, sign out.
//!
//! Pure: no I/O. Every port is a blocking trait; the adapters (`tyr-store`, `tyr-key-bridge`)
//! implement them. No error carries data (`TM-LEAK-1`, `TM-LEAK-2`).

use thiserror::Error;
use tyr_identity_domain::{Account, Email, KdfParams, MasterPassword, ProtectedUserKey, Session};

mod server;
mod sign_in;
mod unlock;

pub use server::{DeviceIds, Endpoint, GrantOutcome, PasswordHasher, ServerAccess, ServerError};
pub use sign_in::{
    RefreshError, SignInError, SignInOutcome, SignInRequest, SignedIn, check_sign_in,
    refresh_session, sign_in,
};
pub use unlock::{UnlockError, unlock};

/// Why the local state could not be used. Carries no path and no content.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
pub enum StateError {
    /// A directory or file has the wrong type, owner or permissions (`TM-DISK-5`, `TM-DISK-7`).
    #[error("the local state has unsafe ownership or permissions")]
    Unsafe,
    /// The content is not what `local-state.md` defines, or there is no usable directory.
    #[error("the local state is unreadable")]
    Unreadable,
    /// An I/O failure.
    #[error("the local state could not be read or written")]
    Io,
}

/// Why the state lock could not be taken (`local-state.md` section 6).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
pub enum LockError {
    /// The bound passed with the lock held by another process.
    #[error("another command is changing the state")]
    Busy,
    /// The lock file could not be used.
    #[error(transparent)]
    State(#[from] StateError),
}

/// The state lock (`TM-DISK-11`): one exclusive advisory lock that serialises the commands that
/// change the account's state or hand a key to the agent. The guard releases it when dropped.
pub trait StateLock {
    /// What holds the lock.
    type Guard;

    /// Take the lock, waiting up to the bound.
    ///
    /// # Errors
    ///
    /// [`LockError::Busy`] when the bound passes; [`LockError::State`] when the lock file is
    /// unsafe or cannot be used.
    fn acquire(&self) -> Result<Self::Guard, LockError>;
}

/// Where the account and the session are kept.
pub trait LocalState {
    /// The account, or `None` when there is none.
    ///
    /// # Errors
    ///
    /// [`StateError`] when the state is unsafe, unreadable or cannot be read.
    fn load_account(&self) -> Result<Option<Account>, StateError>;

    /// The session, or `None` when there is none.
    ///
    /// # Errors
    ///
    /// [`StateError`] when the state is unsafe, unreadable or cannot be read.
    fn load_session(&self) -> Result<Option<Session>, StateError>;

    /// Replace the account.
    ///
    /// # Errors
    ///
    /// [`StateError`] when it cannot be written.
    fn save_account(&mut self, account: &Account) -> Result<(), StateError>;

    /// Replace the session.
    ///
    /// # Errors
    ///
    /// [`StateError`] when it cannot be written.
    fn save_session(&mut self, session: &Session) -> Result<(), StateError>;

    /// Delete the session; the account stays. A missing session is fine.
    ///
    /// # Errors
    ///
    /// [`StateError`] when it cannot be deleted.
    fn delete_session(&mut self) -> Result<(), StateError>;
}

/// Why the key's keeper could not be told to take or drop the key.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
pub enum CustodyError {
    /// The keeper does not answer.
    #[error("the key keeper is unavailable")]
    Unavailable,
    /// The master password was wrong.
    #[error("wrong master password")]
    WrongPassword,
    /// The keeper does not support the account's key derivation.
    #[error("the key derivation is not supported")]
    Unsupported,
    /// Any other failure.
    #[error("the key keeper failed")]
    Failed,
}

/// Key handover: telling the keeper of the user key to take or drop it.
pub trait KeyCustody {
    /// A derived and verified user key that is not held yet. Dropping it wipes it.
    type Derived;

    /// Derive the user key from `password` and check it against `protected_key`. The slow part:
    /// the caller holds no lock (`local-state.md` section 6.5).
    ///
    /// # Errors
    ///
    /// [`CustodyError`].
    fn derive(
        &mut self,
        password: &MasterPassword,
        email: &Email,
        kdf: &KdfParams,
        protected_key: &ProtectedUserKey,
    ) -> Result<Self::Derived, CustodyError>;

    /// Hold `key`.
    ///
    /// # Errors
    ///
    /// [`CustodyError`].
    fn install(&mut self, key: Self::Derived) -> Result<(), CustodyError>;

    /// Drop the key.
    ///
    /// # Errors
    ///
    /// [`CustodyError`].
    fn lock(&mut self) -> Result<(), CustodyError>;
}

/// What `auth status` reports.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AccountStatus {
    /// Whether a session exists.
    pub logged_in: bool,
    /// The account, kept across logout.
    pub account: Option<Account>,
}

/// Report the account and whether it is logged in. A session without an account is unreadable.
///
/// # Errors
///
/// [`StateError`] from the state; [`StateError::Unreadable`] for a session without an account.
pub fn account_status(state: &impl LocalState) -> Result<AccountStatus, StateError> {
    let account = state.load_account()?;
    let logged_in = state.load_session()?.is_some();
    if logged_in && account.is_none() {
        return Err(StateError::Unreadable);
    }
    Ok(AccountStatus { logged_in, account })
}

/// What a command that prompts must find unchanged after the prompt: the email, the KDF and the
/// protected user key (`local-state.md` section 6). No content is printed or logged.
#[derive(Clone, PartialEq, Eq)]
pub struct Identity {
    email: Email,
    kdf: KdfParams,
    protected_key: ProtectedUserKey,
}

impl core::fmt::Debug for Identity {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("Identity")
    }
}

/// The identity of the account that is logged in, or `None` when there is no session or no
/// account.
///
/// # Errors
///
/// [`StateError`] from the state.
pub fn identity(state: &impl LocalState) -> Result<Option<Identity>, StateError> {
    let (Some(account), Some(session)) = (state.load_account()?, state.load_session()?) else {
        return Ok(None);
    };
    Ok(Some(Identity {
        email: account.email,
        kdf: session.kdf,
        protected_key: session.protected_key,
    }))
}

/// Why signing out failed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
pub enum SignOutError {
    /// There is no session.
    #[error("not signed in")]
    NotSignedIn,
    /// The state could not be used.
    #[error(transparent)]
    State(#[from] StateError),
    /// The state lock was not free within the bound; nothing was deleted.
    #[error("another command is changing the state")]
    StateBusy,
    /// The key could not be dropped; nothing was deleted.
    #[error(transparent)]
    Custody(#[from] CustodyError),
}

/// Data to forget at sign-out that Identity does not own, such as the vault cache. The
/// composition root supplies it, so neither context imports the other (`TM-MEM-4`).
pub trait SignOutCleanup {
    /// Delete what must not outlive the session. Nothing to delete is fine.
    ///
    /// # Errors
    ///
    /// [`StateError`] when it cannot be deleted.
    fn forget(&mut self) -> Result<(), StateError>;
}

impl From<LockError> for SignOutError {
    fn from(error: LockError) -> Self {
        match error {
            LockError::Busy => Self::StateBusy,
            LockError::State(error) => Self::State(error),
        }
    }
}

/// Sign out.
///
/// The order is: no session is [`SignOutError::NotSignedIn`]; with a `custody`, lock; then the
/// state lock, held until the end; the session is read again (a logout that finished meanwhile
/// is [`SignOutError::NotSignedIn`]); `ending` runs, so that the caller can end what depends on
/// the session (the account stamp and epoch of the agent, `local-state.md` section 6.5); the
/// `custody` locks again, the one that counts: an unlock that was waiting for the state lock
/// cannot hand the key back after the logout; then `cleanup.forget()`; then delete the session,
/// last. An error at any step stops there, so a
/// logout that stopped halfway is still logged in and can be run again. The account is never
/// touched (`TM-MEM-4`).
///
/// # Errors
///
/// [`SignOutError::NotSignedIn`] with no session; [`SignOutError::StateBusy`]; the lock error;
/// the state error of the cleanup or of deleting the session.
pub fn sign_out(
    state: &mut impl LocalState,
    mut custody: Option<&mut impl KeyCustody>,
    cleanup: &mut impl SignOutCleanup,
    lock: &impl StateLock,
    ending: impl FnOnce(),
) -> Result<(), SignOutError> {
    if state.load_session()?.is_none() {
        return Err(SignOutError::NotSignedIn);
    }
    if let Some(custody) = custody.as_deref_mut() {
        custody.lock()?;
    }
    let _held = lock.acquire()?;
    if state.load_session()?.is_none() {
        return Err(SignOutError::NotSignedIn);
    }
    ending();
    if let Some(custody) = custody {
        custody.lock()?;
    }
    cleanup.forget()?;
    state.delete_session()?;
    Ok(())
}
