//! The unlock use case (`cli-surface.md` section 3.4).

use thiserror::Error;

use crate::{
    CredentialPrompt, CustodyError, KeyCustody, LocalState, PromptError, StateError, account_status,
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
    /// The master password could not be asked for.
    #[error(transparent)]
    Prompt(#[from] PromptError),
    /// The key's keeper could not take the key.
    #[error(transparent)]
    Custody(#[from] CustodyError),
}

/// Unlock: ask for the master password and hand it to the key's keeper.
///
/// The keeper gets the account's email, the KDF parameters and the protected user key too, and
/// verifies the password. One attempt. The password is dropped right after the handover (`TM-MEM-12`). Nothing is written.
///
/// # Errors
///
/// [`UnlockError::NotSignedIn`] with no session, before anything is asked; the state, prompt and
/// custody errors as they are.
pub fn unlock(
    state: &impl LocalState,
    custody: &mut impl KeyCustody,
    prompt: &mut impl CredentialPrompt,
) -> Result<(), UnlockError> {
    let status = account_status(state)?;
    if !status.logged_in {
        return Err(UnlockError::NotSignedIn);
    }
    let (Some(account), Some(session)) = (status.account, state.load_session()?) else {
        return Err(UnlockError::State(StateError::Unreadable));
    };
    let password = prompt.master_password()?;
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
