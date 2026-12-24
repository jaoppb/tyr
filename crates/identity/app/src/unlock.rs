//! The unlock use case (`cli-surface.md` section 3.4).

use thiserror::Error;

use tyr_identity_domain::MasterPassword;

use crate::{
    CustodyError, KeyCustody, LocalState, LockError, StateError, StateLock, account_status,
};

/// Why unlocking failed. No variant carries data.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
pub enum UnlockError {
    /// There is no session.
    #[error("not signed in")]
    NotSignedIn,
    /// The state could not be used.
    #[error(transparent)]
    State(#[from] StateError),
    /// The state lock was not free within the bound; nothing reached the keeper.
    #[error("another command is changing the state")]
    StateBusy,
    /// The account or the session changed while the password was asked; nothing reached the
    /// keeper.
    #[error("the account changed while the prompt was open")]
    AccountChanged,
    /// The key's keeper could not take the key.
    #[error(transparent)]
    Custody(#[from] CustodyError),
}

impl From<LockError> for UnlockError {
    fn from(error: LockError) -> Self {
        match error {
            LockError::Busy => Self::StateBusy,
            LockError::State(error) => Self::State(error),
        }
    }
}

/// Unlock: hand the master password to the key's keeper.
///
/// The keeper gets the account's email, the KDF parameters and the protected user key too, and
/// verifies the password. One attempt. The caller owns the password and drops it (`TM-MEM-12`).
/// Nothing is written.
///
/// The state lock is held for the handover only. Under it the account and the session are read
/// again, and `still_current` is asked whether what the person was prompted for is still the
/// account: the CLI compares what it read before the prompt, the agent the account stamp
/// (`local-state.md` section 6.2).
///
/// # Errors
///
/// [`UnlockError::NotSignedIn`] with no session; [`UnlockError::StateBusy`] when the lock is not
/// free within the bound; [`UnlockError::AccountChanged`] when the account changed meanwhile (a
/// logout is the same); the state and custody errors as they are.
pub fn unlock(
    state: &impl LocalState,
    custody: &mut impl KeyCustody,
    password: &MasterPassword,
    still_current: &impl Fn() -> bool,
    lock: &impl StateLock,
) -> Result<(), UnlockError> {
    if !account_status(state)?.logged_in {
        return Err(UnlockError::NotSignedIn);
    }
    let (Some(account), Some(session)) = (state.load_account()?, state.load_session()?) else {
        return Err(UnlockError::AccountChanged);
    };
    if !still_current() {
        return Err(UnlockError::AccountChanged);
    }
    let key = custody.derive(
        password,
        &account.email,
        &session.kdf,
        &session.protected_key,
    )?;
    let _held = lock.acquire()?;
    // A logout or another login during the derivation: the key is dropped, unheld.
    if !account_status(state)?.logged_in || !still_current() {
        return Err(UnlockError::AccountChanged);
    }
    custody.install(key)?;
    Ok(())
}
