//! The decrypt port: how Vault asks for field values without holding a key.

use thiserror::Error;
use tyr_cipherstring::CipherString;
use tyr_vault_domain::Plaintext;

/// One field could not be decrypted. A unit type: the reason the agent gave is not carried
/// (`TM-LEAK-3`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
#[error("a field could not be decrypted")]
pub struct FieldError;

/// Why a whole decrypt request failed. No variant carries data.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
pub enum DecryptError {
    /// The key is locked.
    #[error("the vault is locked")]
    Locked,
    /// The key's keeper did not answer.
    #[error("the key's keeper is not available")]
    Unavailable,
    /// Any other failure.
    #[error("the request failed")]
    Failed,
}

/// The fields to decrypt with one key.
#[derive(Debug, Clone)]
pub struct DecryptGroup<'a> {
    /// The wrapped item key; `None` means the user key.
    pub item_key: Option<&'a CipherString>,
    /// The cipherstrings.
    pub fields: Vec<&'a CipherString>,
}

/// What decrypts cipherstrings: the agent, behind an adapter.
pub trait Decryptor {
    /// Decrypt every group. The answer has one entry per group, and in each entry one result
    /// per field, in the caller's order.
    ///
    /// # Errors
    ///
    /// [`DecryptError`] when the whole request failed.
    fn decrypt(
        &mut self,
        groups: &[DecryptGroup<'_>],
    ) -> Result<Vec<Vec<Result<Plaintext, FieldError>>>, DecryptError>;
}
