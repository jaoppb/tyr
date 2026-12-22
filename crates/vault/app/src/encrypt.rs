//! The encrypt port: how Vault asks for values to be encrypted without holding a key.
//!
//! The mirror of the decrypt port. Its callers are the writes of `v0.3.0`: the folder writes
//! (#136) and `item create` (#137).

use thiserror::Error;
use tyr_cipherstring::CipherString;
use tyr_vault_domain::Plaintext;

/// One value was not encrypted. No variant carries data: the reason the agent gave is not kept
/// beyond these two classes (`TM-LEAK-3`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
pub enum EncryptFieldError {
    /// A value marked as a TOTP secret is not one of the supported forms.
    #[error("unsupported TOTP secret")]
    UnsupportedTotp,
    /// Any other failure of this value.
    #[error("a field could not be encrypted")]
    Failed,
}

/// Why a whole encrypt request failed. No variant carries data.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
pub enum EncryptError {
    /// The key is locked.
    #[error("the vault is locked")]
    Locked,
    /// The key's keeper did not answer.
    #[error("the key's keeper is not available")]
    Unavailable,
    /// The key's keeper cannot encrypt: it does not announce the capability.
    #[error("the key's keeper cannot encrypt")]
    Unsupported,
    /// The request, or the answer to it, passes the size limit; nothing was sent.
    #[error("the batch is too large")]
    TooLarge,
    /// Any other failure.
    #[error("the request failed")]
    Failed,
}

/// The key a group is encrypted under. A new key cannot be combined with a supplied one.
#[derive(Debug, Clone, Copy)]
pub enum EncryptKey<'a> {
    /// The user key.
    User,
    /// A wrapped item key, which the user key unwraps.
    Item(&'a CipherString),
    /// A fresh item key, made by the keeper and returned wrapped under the user key.
    New,
}

/// What a value is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FieldKind {
    /// Any bytes.
    Plain,
    /// A TOTP secret, checked by the keeper before it is encrypted.
    TotpSecret,
}

/// One value to encrypt.
#[derive(Clone, Copy)]
pub struct EncryptField<'a> {
    /// The plaintext.
    pub value: &'a Plaintext,
    /// What the value is.
    pub kind: FieldKind,
    /// A stored cipherstring under the group's key, to be told whether it holds this value.
    pub same_as: Option<&'a CipherString>,
}

/// The values to encrypt with one key.
pub struct EncryptGroup<'a> {
    /// The key.
    pub key: EncryptKey<'a>,
    /// The values.
    pub fields: Vec<EncryptField<'a>>,
}

/// The answer for one group.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EncryptedGroup {
    /// The new item key wrapped under the user key; `Some` only for [`EncryptKey::New`].
    pub item_key: Option<CipherString>,
    /// One result per field, in the caller's order.
    pub results: Vec<Result<CipherString, EncryptFieldError>>,
    /// The fields, by position, that are equal to their `same_as`.
    pub same: Vec<usize>,
}

/// What encrypts values: the agent, behind an adapter.
pub trait Encryptor {
    /// Encrypt every group. The answer has one entry per group, and in each entry one result per
    /// field, in the caller's order.
    ///
    /// # Errors
    ///
    /// [`EncryptError`] when the whole request failed.
    fn encrypt(&mut self, groups: &[EncryptGroup<'_>])
    -> Result<Vec<EncryptedGroup>, EncryptError>;
}
