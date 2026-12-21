//! Key types and the derivation and unwrapping chain of `bitwarden-contracts.md` section 10.

use argon2::{Algorithm, Argon2, Params as Argon2Params, Version};
use base64ct::{Base64, Encoding};
use hkdf::Hkdf;
use pbkdf2::pbkdf2_hmac;
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;
use tyr_cipherstring::{CipherString, IV_LEN};
use zeroize::{ZeroizeOnDrop, Zeroizing};

use crate::decrypt::{DecryptError, KeyLengthError, decrypt};
use crate::encrypt::encrypt;
use crate::kdf::{Kdf, KdfError, Params};
use crate::secret::{Plaintext, SecretString};

const HALF: usize = 32;
const PAIR: usize = 64;

/// A key type: a private byte array, built only from bytes of the exact length, compared only in
/// constant time, and never readable through a public accessor.
macro_rules! key_type {
    ($(#[$meta:meta])* $name:ident, $len:expr) => {
        $(#[$meta])*
        pub struct $name(Zeroizing<[u8; $len]>);

        impl $name {
            /// Build the key from exactly the right number of bytes.
            ///
            /// # Errors
            /// [`KeyLengthError`] when `bytes` has the wrong length.
            pub fn from_bytes(bytes: &[u8]) -> Result<Self, KeyLengthError> {
                let array: [u8; $len] = bytes.try_into().map_err(|_| KeyLengthError)?;
                Ok(Self(Zeroizing::new(array)))
            }

            /// Constant-time equality.
            #[must_use]
            pub fn ct_eq(&self, other: &Self) -> bool {
                bool::from(self.0.as_slice().ct_eq(other.0.as_slice()))
            }

            fn bytes(&self) -> &[u8; $len] {
                &self.0
            }
        }

        impl ZeroizeOnDrop for $name {}
    };
}

key_type!(
    /// The 32-byte master key derived from the master password.
    MasterKey,
    HALF
);
key_type!(
    /// The 64-byte stretched master key: encryption key then MAC key.
    StretchedMasterKey,
    PAIR
);
key_type!(
    /// The 64-byte user key: encryption key then MAC key.
    UserKey,
    PAIR
);
key_type!(
    /// The 64-byte item key: encryption key then MAC key.
    ItemKey,
    PAIR
);

/// The master password hash sent to the server as the password (section 10.3).
pub struct MasterPasswordHash(Zeroizing<[u8; HALF]>);

impl MasterPasswordHash {
    /// The hash in standard base64 with padding.
    #[must_use]
    pub fn to_base64(&self) -> SecretString {
        SecretString::new(Zeroizing::new(Base64::encode_string(self.0.as_slice())))
    }
}

impl ZeroizeOnDrop for MasterPasswordHash {}

impl MasterKey {
    /// Derive the master key (section 10.1). The email is trimmed and lowercased here. The caller
    /// owns and zeroizes the password buffer (`TM-MEM-12`).
    ///
    /// # Errors
    /// [`KdfError::Derivation`] when the KDF fails at run time.
    pub fn derive(password: &[u8], email: &str, kdf: &Kdf) -> Result<Self, KdfError> {
        let email = email.trim().to_lowercase();
        let mut key = Zeroizing::new([0_u8; HALF]);
        match kdf.params() {
            Params::Pbkdf2 { iterations } => {
                pbkdf2_hmac::<Sha256>(password, email.as_bytes(), iterations, key.as_mut_slice());
            }
            Params::Argon2id {
                iterations,
                memory_mib,
                parallelism,
            } => {
                let salt = Sha256::digest(email.as_bytes());
                // The memory is MiB times 1024 KiB; the bounds keep this far from overflow.
                let params =
                    Argon2Params::new(memory_mib * 1024, iterations, parallelism, Some(HALF))
                        .map_err(|_| KdfError::Derivation)?;
                Argon2::new(Algorithm::Argon2id, Version::V0x13, params)
                    .hash_password_into(password, salt.as_slice(), key.as_mut_slice())
                    .map_err(|_| KdfError::Derivation)?;
            }
        }
        Ok(Self(key))
    }

    /// The master password hash: one PBKDF2 iteration with the master key as password and the
    /// master password as salt (section 10.3). The two-iteration local purpose is not implemented.
    #[must_use]
    pub fn password_hash(&self, password: &[u8]) -> MasterPasswordHash {
        let mut hash = Zeroizing::new([0_u8; HALF]);
        pbkdf2_hmac::<Sha256>(self.bytes(), password, 1, hash.as_mut_slice());
        MasterPasswordHash(hash)
    }

    /// Stretch the master key into an encryption key and a MAC key with HKDF-Expand (section
    /// 10.4).
    #[must_use]
    pub fn stretch(&self) -> StretchedMasterKey {
        let Ok(hkdf) = Hkdf::<Sha256>::from_prk(self.bytes()) else {
            unreachable!("a 32-byte key is a valid HKDF pseudorandom key")
        };
        let mut stretched = Zeroizing::new([0_u8; PAIR]);
        let (encryption, mac) = stretched.split_at_mut(HALF);
        let (Ok(()), Ok(())) = (hkdf.expand(b"enc", encryption), hkdf.expand(b"mac", mac)) else {
            unreachable!("32 bytes is a valid HKDF output length")
        };
        StretchedMasterKey(stretched)
    }
}

/// Unwrap a 64-byte key under a 64-byte key pair.
fn unwrap_pair(
    key: &[u8; PAIR],
    cipherstring: &CipherString,
) -> Result<Zeroizing<[u8; PAIR]>, DecryptError> {
    let (encryption, mac) = key.split_at(HALF);
    let plaintext = decrypt(encryption, mac, cipherstring)?;
    let bytes: [u8; PAIR] = plaintext
        .expose_bytes()
        .try_into()
        .map_err(|_| DecryptError::InvalidKeyLength)?;
    Ok(Zeroizing::new(bytes))
}

fn decrypt_field(key: &[u8; PAIR], cipherstring: &CipherString) -> Result<Plaintext, DecryptError> {
    let (encryption, mac) = key.split_at(HALF);
    decrypt(encryption, mac, cipherstring)
}

/// Encrypt under a 64-byte key pair: encryption key then MAC key.
fn encrypt_field(key: &[u8; PAIR], plaintext: &[u8], iv: &[u8; IV_LEN]) -> CipherString {
    let (Ok(encryption), Ok(mac)) = (
        <&[u8; HALF]>::try_from(&key[..HALF]),
        <&[u8; HALF]>::try_from(&key[HALF..]),
    ) else {
        unreachable!("a 64-byte key splits into two 32-byte halves")
    };
    encrypt(encryption, mac, iv, plaintext)
}

impl StretchedMasterKey {
    /// Unwrap the protected user key (section 10.4).
    ///
    /// # Errors
    /// [`DecryptError`]; an unwrapped key that is not 64 bytes is `InvalidKeyLength`.
    pub fn unwrap_user_key(&self, protected: &CipherString) -> Result<UserKey, DecryptError> {
        unwrap_pair(self.bytes(), protected).map(UserKey)
    }
}

impl UserKey {
    /// Unwrap an item key (section 10.5).
    ///
    /// # Errors
    /// [`DecryptError`]; an unwrapped key that is not 64 bytes is `InvalidKeyLength`.
    pub fn unwrap_item_key(&self, wrapped: &CipherString) -> Result<ItemKey, DecryptError> {
        unwrap_pair(self.bytes(), wrapped).map(ItemKey)
    }

    /// Wrap an item key under this key (section 21.14). The caller supplies the 16 IV bytes,
    /// fresh for this wrap.
    #[must_use]
    pub fn wrap_item_key(&self, item_key: &ItemKey, iv: &[u8; IV_LEN]) -> CipherString {
        encrypt_field(self.bytes(), item_key.bytes(), iv)
    }

    /// Encrypt a field directly under the user key, such as a folder name (section 21.14). The
    /// caller supplies the 16 IV bytes, fresh for this field.
    #[must_use]
    pub fn encrypt_field(&self, plaintext: &[u8], iv: &[u8; IV_LEN]) -> CipherString {
        encrypt_field(self.bytes(), plaintext, iv)
    }

    /// Decrypt a field encrypted directly under the user key, such as a folder name.
    ///
    /// # Errors
    /// [`DecryptError`].
    pub fn decrypt_field(&self, cipherstring: &CipherString) -> Result<Plaintext, DecryptError> {
        decrypt_field(self.bytes(), cipherstring)
    }
}

impl ItemKey {
    /// Encrypt a field of the cipher this item key belongs to (section 21.14). The caller
    /// supplies the 16 IV bytes, fresh for this field.
    #[must_use]
    pub fn encrypt_field(&self, plaintext: &[u8], iv: &[u8; IV_LEN]) -> CipherString {
        encrypt_field(self.bytes(), plaintext, iv)
    }

    /// Decrypt a field of the cipher this item key belongs to.
    ///
    /// # Errors
    /// [`DecryptError`].
    pub fn decrypt_field(&self, cipherstring: &CipherString) -> Result<Plaintext, DecryptError> {
        decrypt_field(self.bytes(), cipherstring)
    }
}
