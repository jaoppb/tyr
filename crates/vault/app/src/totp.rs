//! The item TOTP code: a port that asks the agent, and the use case over a selection.
//!
//! The TOTP secret is sent to the port still encrypted; Vault never holds it decrypted and
//! never sees its format. The code is SECRET: it is a [`Plaintext`] (wiped on drop) with no
//! `Clone`, `Debug` or `Display` (`TM-LEAK-1`, `TM-MEM-12`).

use thiserror::Error;
use tyr_cipherstring::CipherString;
use tyr_vault_domain::{Blob, Content, Plaintext};

use crate::select::Selection;

/// A current code and its timing.
pub struct TotpCode {
    /// The code: digits, or the characters of the Steam alphabet. SECRET.
    pub code: Plaintext,
    /// The step in seconds.
    pub period: u32,
    /// Seconds until the code changes, from `period` down to 1.
    pub remaining_secs: u32,
}

/// Why a code could not be had. No variant carries data.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
pub enum CodeError {
    /// The key is locked.
    #[error("the vault is locked")]
    Locked,
    /// The key's keeper did not answer.
    #[error("the key's keeper is not available")]
    Unavailable,
    /// The secret's format, or its cipherstring type, is not supported.
    #[error("the TOTP secret is not supported")]
    Unsupported,
    /// The secret or its key could not be decrypted.
    #[error("the TOTP secret could not be decrypted")]
    Undecryptable,
    /// Any other failure.
    #[error("the request failed")]
    Failed,
}

/// Where the encrypted TOTP secret of an item is.
#[derive(Debug, Clone, Copy)]
pub enum TotpSecret<'a> {
    /// The secret's cipherstring.
    Field(&'a CipherString),
    /// Inside a blob cipher.
    Blob(&'a Blob),
}

/// What computes the code of an encrypted TOTP secret: the agent, behind an adapter.
pub trait CodeSource {
    /// The current code of `secret`, decrypted with `item_key` (`None`: the user key).
    ///
    /// # Errors
    ///
    /// [`CodeError`].
    fn totp(
        &mut self,
        item_key: Option<&CipherString>,
        secret: TotpSecret<'_>,
    ) -> Result<TotpCode, CodeError>;
}

/// Why an item's code could not be had.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
pub enum TotpError {
    /// The item has no TOTP secret.
    #[error("the item has no TOTP secret")]
    FieldAbsent,
    /// See [`CodeError::Locked`].
    #[error("the vault is locked")]
    Locked,
    /// See [`CodeError::Unavailable`].
    #[error("the key's keeper is not available")]
    Unavailable,
    /// See [`CodeError::Unsupported`].
    #[error("the TOTP secret is not supported")]
    Unsupported,
    /// See [`CodeError::Undecryptable`].
    #[error("the TOTP secret could not be decrypted")]
    Undecryptable,
    /// See [`CodeError::Failed`].
    #[error("the request failed")]
    Failed,
}

impl From<CodeError> for TotpError {
    fn from(error: CodeError) -> Self {
        match error {
            CodeError::Locked => Self::Locked,
            CodeError::Unavailable => Self::Unavailable,
            CodeError::Unsupported => Self::Unsupported,
            CodeError::Undecryptable => Self::Undecryptable,
            CodeError::Failed => Self::Failed,
        }
    }
}

/// The current code of the selected item. The port is not called when the item has no TOTP
/// secret.
///
/// # Errors
///
/// [`TotpError`].
pub fn item_totp(
    selection: &Selection<'_>,
    source: &mut impl CodeSource,
) -> Result<TotpCode, TotpError> {
    let secret = match &selection.item.content {
        Content::Fields(held) => held.totp.as_ref().map(TotpSecret::Field),
        Content::Blob(blob) => selection.has_totp.then_some(TotpSecret::Blob(blob)),
    }
    .ok_or(TotpError::FieldAbsent)?;
    Ok(source.totp(selection.item.item_key.as_ref(), secret)?)
}
