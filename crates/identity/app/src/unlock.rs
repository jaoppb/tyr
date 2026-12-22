//! The unlock use case (`cli-surface.md` section 3.4).

use thiserror::Error;

use crate::{
    CredentialPrompt, CustodyError, KeyCustody, LocalState, LockError, PromptError, StateError,
    StateLock, account_status,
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
    /// The account or the session changed while the prompt was open; nothing reached the keeper.
    #[error("the account changed while the prompt was open")]
    AccountChanged,
    /// The master password could not be asked for.
    #[error(transparent)]
    Prompt(#[from] PromptError),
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

/// Unlock: ask for the master password and hand it to the key's keeper.
///
/// The keeper gets the account's email, the KDF parameters and the protected user key too, and
/// verifies the password. One attempt. The password is dropped right after the handover
/// (`TM-MEM-12`). Nothing is written.
///
/// The state lock is taken after the prompt, never while it is open, and held for the handover
/// only. Under it the account and the session are read again and the handover happens only if
/// the email, the KDF and the protected key are what they were before the prompt.
///
/// # Errors
///
/// [`UnlockError::NotSignedIn`] with no session, before anything is asked;
/// [`UnlockError::StateBusy`] when the lock is not free within the bound;
/// [`UnlockError::AccountChanged`] when the account changed meanwhile (a logout is the same);
/// the state, prompt and custody errors as they are.
pub fn unlock(
    state: &impl LocalState,
    custody: &mut impl KeyCustody,
    prompt: &mut impl CredentialPrompt,
    lock: &impl StateLock,
) -> Result<(), UnlockError> {
    let status = account_status(state)?;
    if !status.logged_in {
        return Err(UnlockError::NotSignedIn);
    }
    let (Some(account), Some(session)) = (status.account, state.load_session()?) else {
        return Err(UnlockError::State(StateError::Unreadable));
    };
    let password = prompt.master_password()?;
    let _held = lock.acquire()?;
    let (Some(now_account), Some(now_session)) = (state.load_account()?, state.load_session()?)
    else {
        return Err(UnlockError::AccountChanged);
    };
    if now_account.email != account.email
        || now_session.kdf != session.kdf
        || now_session.protected_key != session.protected_key
    {
        return Err(UnlockError::AccountChanged);
    }
    let result = custody.unlock(
        &password,
        &account.email,
        &session.kdf,
        &session.protected_key,
    );
    drop(password);
    result?;
    Ok(())
}
