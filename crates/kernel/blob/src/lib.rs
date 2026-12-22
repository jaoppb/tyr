//! The blob format of a cipher (`bitwarden-contracts.md` section 22.6): the CBOR reader, the
//! `COSE_Key` and `COSE_Encrypt0` structures and their checks, the padding rule and the version 1
//! login content.
//!
//! Pure, and it holds no cryptographic primitive: the caller unwraps the content-encryption key
//! and runs AES-256-GCM with the key, nonce, associated data and ciphertext this crate reads out.
//! Everything returned borrows from the buffer given, so no copy of a secret is made here. Every
//! input is server-supplied: no path panics, and no error carries data (`TM-LEAK-1`).

mod cbor;
mod content;
mod envelope;
mod key;
mod padding;

use thiserror::Error;

pub use cbor::{MAX_DEPTH, MAX_INPUT_LEN, Value, decode};
pub use content::{Login, Uri, parse_login};
pub use envelope::{Envelope, parse_envelope};
pub use key::{Cek, parse_cek};
pub use padding::unpad;

/// Why a blob was refused. The messages are fixed and carry no data.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
pub enum BlobError {
    /// Not the CBOR or the shape of section 22.6.
    #[error("malformed blob")]
    Malformed,
    /// The protected key id is not the content-encryption key's.
    #[error("blob header mismatch")]
    KeyId,
    /// A namespace of the protected header is present and wrong.
    #[error("blob header mismatch")]
    Namespace,
    /// The protected content type is not the padded CBOR one.
    #[error("blob header mismatch")]
    ContentType,
    /// The algorithm is not AES-256-GCM.
    #[error("unsupported blob")]
    Algorithm,
    /// The padding of the decrypted bytes is invalid.
    #[error("invalid padding")]
    Padding,
    /// The content version is not `"1"`.
    #[error("unsupported blob content")]
    ContentVersion,
    /// The content is of another item type than a login.
    #[error("unsupported blob content")]
    NotALogin,
}
