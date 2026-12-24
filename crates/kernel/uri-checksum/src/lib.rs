//! The checksum of a login URI (`bitwarden-contracts.md` section 21.15): the standard base64 of
//! the SHA-256 of the URI's bytes. It is stored encrypted beside the URI, and the official clients
//! drop a URI of an item with its own key when the checksum is missing or wrong.
//!
//! Pure: no key, no I/O. The URI is PRIVATE and so is its checksum, which identifies it.

use base64ct::{Base64, Encoding};
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

/// The checksum of `uri`.
#[must_use]
pub fn uri_checksum(uri: &[u8]) -> Zeroizing<String> {
    let digest = Zeroizing::new(<[u8; 32]>::from(Sha256::digest(uri)));
    Zeroizing::new(Base64::encode_string(digest.as_slice()))
}

/// Whether `stored` is the checksum of `uri`; base64 padding is not significant.
#[must_use]
pub fn is_uri_checksum(uri: &[u8], stored: &[u8]) -> bool {
    let unpadded = |mut text: &[u8]| {
        while let [rest @ .., b'='] = text {
            text = rest;
        }
        text.to_vec()
    };
    unpadded(uri_checksum(uri).as_bytes()) == unpadded(stored)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The known answer of `bitwarden/sdk-internal` for `https://test.com`.
    const VECTOR: &str = "OWk2vQvwYD1nhLZdA+ltrpBWbDa2JmHyjUEWxRZSS8w=";

    #[test]
    fn the_checksum_of_the_vector_is_the_one_of_the_official_sdk() {
        assert_eq!(uri_checksum(b"https://test.com").as_str(), VECTOR);
    }

    #[test]
    fn a_checksum_is_recognised_with_or_without_padding_and_nothing_else_is() {
        let uri = b"https://test.com";
        assert!(is_uri_checksum(uri, VECTOR.as_bytes()));
        assert!(is_uri_checksum(
            uri,
            VECTOR.trim_end_matches('=').as_bytes()
        ));
        assert!(!is_uri_checksum(b"https://test.com/", VECTOR.as_bytes()));
        assert!(!is_uri_checksum(uri, b""));
        assert!(!is_uri_checksum(uri, b"not a checksum"));
    }
}
