//! HMAC for one-time codes (`bitwarden-contracts.md` section 18; RFC 2104, RFC 6238).
//!
//! Every MAC is called from this crate (`TM-CRYPTO-3`). The `tyr-otp` crate parses the secret and
//! formats the code; it hands the message here and takes the digest back.

use hmac::{Hmac, KeyInit, Mac};
use sha1::Sha1;
use sha2::{Sha256, Sha512};
use zeroize::{ZeroizeOnDrop, Zeroizing};

/// The hash behind an HMAC for a one-time code.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HmacAlgorithm {
    /// HMAC-SHA-1, 20 byte digest (TOTP only, `threat-model.md` section 8).
    Sha1,
    /// HMAC-SHA-256, 32 byte digest.
    Sha256,
    /// HMAC-SHA-512, 64 byte digest.
    Sha512,
}

/// An HMAC digest. It zeroizes on drop and implements no `Clone`, `Debug` or `Display`
/// (`TM-MEM-8`): for a one-time code it is the whole secret.
pub struct HmacDigest(Zeroizing<Vec<u8>>);

impl HmacDigest {
    /// The digest bytes.
    #[must_use]
    pub fn expose_bytes(&self) -> &[u8] {
        &self.0
    }
}

impl ZeroizeOnDrop for HmacDigest {}

fn mac_of<M: Mac + KeyInit>(key: &[u8], message: &[u8]) -> Zeroizing<Vec<u8>> {
    // HMAC accepts a key of any length, so `new_from_slice` cannot fail here.
    let mut mac = <M as KeyInit>::new_from_slice(key)
        .unwrap_or_else(|_| unreachable!("HMAC accepts a key of any length"));
    mac.update(message);
    Zeroizing::new(mac.finalize().into_bytes().to_vec())
}

/// The HMAC of `message` under a `key` of any length.
#[must_use]
pub fn hmac(algorithm: HmacAlgorithm, key: &[u8], message: &[u8]) -> HmacDigest {
    HmacDigest(match algorithm {
        HmacAlgorithm::Sha1 => mac_of::<Hmac<Sha1>>(key, message),
        HmacAlgorithm::Sha256 => mac_of::<Hmac<Sha256>>(key, message),
        HmacAlgorithm::Sha512 => mac_of::<Hmac<Sha512>>(key, message),
    })
}
