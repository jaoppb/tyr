//! The decrypt port: how Vault asks for field values without holding a key.

use thiserror::Error;
use tyr_cipherstring::CipherString;
use tyr_vault_domain::{Blob, Plaintext};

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

/// One blob to open, and which of its optional parts are wanted.
#[derive(Debug, Clone, Copy)]
pub struct BlobRequest<'a> {
    /// The wrapped item key; `None` means the user key.
    pub item_key: Option<&'a CipherString>,
    /// The blob.
    pub blob: &'a Blob,
    /// Return the password.
    pub password: bool,
    /// Return the URIs.
    pub uris: bool,
    /// Return the notes.
    pub notes: bool,
}

/// An opened blob. The TOTP secret is never part of it. No `Debug`: the values are PRIVATE or
/// SECRET.
pub struct OpenedBlob {
    /// The name.
    pub name: Plaintext,
    /// The username.
    pub username: Option<Plaintext>,
    /// Whether it stores a password.
    pub has_password: bool,
    /// Whether it stores a TOTP secret.
    pub has_totp: bool,
    /// The password, when wanted and stored.
    pub password: Option<Plaintext>,
    /// The URIs, when wanted, in the stored order.
    pub uris: Vec<Plaintext>,
    /// The notes, when wanted and stored.
    pub notes: Option<Plaintext>,
}

/// What decrypts cipherstrings and opens blob ciphers: the agent, behind an adapter.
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

    /// Open every blob. The answer has one result per request, in order: a blob that cannot be
    /// opened fails alone.
    ///
    /// # Errors
    ///
    /// [`DecryptError`] when the whole request failed.
    fn open_blobs(
        &mut self,
        requests: &[BlobRequest<'_>],
    ) -> Result<Vec<Result<OpenedBlob, FieldError>>, DecryptError>;
}
