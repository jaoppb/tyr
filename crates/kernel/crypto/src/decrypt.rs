//! MAC-then-decrypt for type 2 cipherstrings (`bitwarden-contracts.md` section 12, rule 1).

use aes::Aes256;
use aes_gcm::aead::{Aead, Payload};
use aes_gcm::{Aes256Gcm, Nonce};
use cbc::Decryptor;
use cbc::cipher::block_padding::Pkcs7;
use cbc::cipher::{BlockModeDecrypt, KeyIvInit};
use hmac::{Hmac, KeyInit, Mac};
use sha2::Sha256;
use subtle::ConstantTimeEq;
use thiserror::Error;
use tyr_cipherstring::CipherString;
use zeroize::Zeroizing;

use crate::secret::Plaintext;

/// A key was built from a byte string of the wrong length.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
#[error("invalid key length")]
pub struct KeyLengthError;

/// A decryption was refused. The messages carry no data.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
pub enum DecryptError {
    /// The MAC does not match; checked before any decryption.
    #[error("MAC mismatch")]
    MacMismatch,
    /// The MAC matched but the PKCS#7 padding is invalid.
    #[error("invalid padding")]
    InvalidPadding,
    /// A key has the wrong length, or an unwrapped key is not 64 bytes.
    #[error("invalid key length")]
    InvalidKeyLength,
}

impl DecryptError {
    /// The rejection class shared with `vectors.json`, for the classes that have one.
    #[must_use]
    pub const fn class(self) -> Option<&'static str> {
        match self {
            Self::MacMismatch => Some("mac_mismatch"),
            Self::InvalidPadding | Self::InvalidKeyLength => None,
        }
    }
}

impl From<KeyLengthError> for DecryptError {
    fn from(_: KeyLengthError) -> Self {
        Self::InvalidKeyLength
    }
}

/// Verify the MAC in constant time, then decrypt AES-256-CBC and remove the PKCS#7 padding.
pub fn decrypt(
    encryption_key: &[u8],
    mac_key: &[u8],
    cipherstring: &CipherString,
) -> Result<Plaintext, DecryptError> {
    let mut mac = <Hmac<Sha256> as KeyInit>::new_from_slice(mac_key)
        .map_err(|_| DecryptError::InvalidKeyLength)?;
    mac.update(cipherstring.iv());
    mac.update(cipherstring.ciphertext());
    let expected = mac.finalize().into_bytes();
    if !bool::from(expected.as_slice().ct_eq(cipherstring.mac())) {
        return Err(DecryptError::MacMismatch);
    }

    let mut buffer = Zeroizing::new(cipherstring.ciphertext().to_vec());
    let decryptor = Decryptor::<Aes256>::new_from_slices(encryption_key, cipherstring.iv())
        .map_err(|_| DecryptError::InvalidKeyLength)?;
    let length = decryptor
        .decrypt_padded::<Pkcs7>(&mut buffer)
        .map_err(|_| DecryptError::InvalidPadding)?
        .len();
    buffer.truncate(length);
    Ok(Plaintext::new(buffer))
}

/// Open AES-256-GCM (`bitwarden-contracts.md` section 22.6).
///
/// A 32-byte key, a 12-byte nonce, the associated data and the ciphertext with its 16-byte tag
/// appended. A tag that does not verify is [`DecryptError::MacMismatch`] and nothing is returned.
///
/// # Errors
///
/// [`DecryptError::InvalidKeyLength`] for a key or a nonce of the wrong length,
/// [`DecryptError::MacMismatch`] when authentication fails.
pub fn open_aes256_gcm(
    key: &[u8],
    nonce: &[u8],
    associated_data: &[u8],
    ciphertext: &[u8],
) -> Result<Plaintext, DecryptError> {
    let cipher = Aes256Gcm::new_from_slice(key).map_err(|_| DecryptError::InvalidKeyLength)?;
    let nonce = Nonce::try_from(nonce).map_err(|_| DecryptError::InvalidKeyLength)?;
    let payload = Payload {
        msg: ciphertext,
        aad: associated_data,
    };
    cipher
        .decrypt(&nonce, payload)
        .map(|plain| Plaintext::new(Zeroizing::new(plain)))
        .map_err(|_| DecryptError::MacMismatch)
}
