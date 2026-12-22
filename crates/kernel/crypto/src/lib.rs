//! The cryptographic kernel: key derivation, key wrapping and unwrapping, and field encryption
//! and decryption (`bitwarden-contracts.md` sections 10 to 12 and 21.14), and the AES-256-GCM of
//! a blob cipher (section 22.6).
//!
//! Pure: no I/O and no randomness; the IV of an encryption and the bytes of a new key come from
//! the caller. This is the only crate that may call the cryptographic primitives
//! (`TM-CRYPTO-3`). Every secret type zeroizes on drop and implements no
//! `Clone`, `Debug`, `Display` or serde trait (`TM-MEM-8`).

mod decrypt;
mod encrypt;
mod hmac;
mod kdf;
mod keys;
mod secret;

pub use decrypt::{DecryptError, KeyLengthError, open_aes256_gcm};
pub use hmac::{HmacAlgorithm, HmacDigest, hmac};
pub use kdf::{
    ARGON2ID_MAX_ITERATIONS, ARGON2ID_MAX_MEMORY_MIB, ARGON2ID_MAX_PARALLELISM,
    ARGON2ID_MIN_ITERATIONS, ARGON2ID_MIN_MEMORY_MIB, ARGON2ID_MIN_PARALLELISM, Kdf, KdfError,
    KdfParameter, PBKDF2_MAX_ITERATIONS, PBKDF2_MIN_ITERATIONS,
};
pub use keys::{ItemKey, MasterKey, MasterPasswordHash, StretchedMasterKey, UserKey};
pub use secret::{Plaintext, SecretString};
