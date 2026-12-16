//! The cryptographic kernel: key derivation, key unwrapping and field decryption
//! (`bitwarden-contracts.md` sections 10 to 12).
//!
//! Pure: no I/O, no randomness and no encryption. This is the only crate that may call the
//! cryptographic primitives (`TM-CRYPTO-3`). Every secret type zeroizes on drop and implements no
//! `Clone`, `Debug`, `Display` or serde trait (`TM-MEM-8`).

mod decrypt;
mod hmac;
mod kdf;
mod keys;
mod secret;

pub use decrypt::{DecryptError, KeyLengthError};
pub use hmac::{HmacAlgorithm, HmacDigest, hmac};
pub use kdf::{
    ARGON2ID_MAX_ITERATIONS, ARGON2ID_MAX_MEMORY_MIB, ARGON2ID_MAX_PARALLELISM,
    ARGON2ID_MIN_ITERATIONS, ARGON2ID_MIN_MEMORY_MIB, ARGON2ID_MIN_PARALLELISM, Kdf, KdfError,
    KdfParameter, PBKDF2_MAX_ITERATIONS, PBKDF2_MIN_ITERATIONS,
};
pub use keys::{ItemKey, MasterKey, MasterPasswordHash, StretchedMasterKey, UserKey};
pub use secret::{Plaintext, SecretString};
