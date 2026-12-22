//! The `blob_cases` of `vectors.json`, as far as the primitives go (`bitwarden-contracts.md`
//! section 22.6): the `wrapped_cek` unwrap and the AES-256-GCM open. The structures are
//! `tyr-blob`'s. A case this test does not recognise fails it, and the count is asserted.

// The shared helpers also hold what only the other vector tests use.
#[allow(dead_code)]
mod support;

use serde_json::Value;
use support::{hex, input, pair};
use tyr_cipherstring::CipherString;
use tyr_crypto::{DecryptError, ItemKey, open_aes256_gcm};

const CASES: usize = 19;

const VECTORS: &str =
    include_str!("../../../../docs/architecture/bitwarden-contracts/vectors.json");

fn part(case: &Value, field: &str) -> Vec<u8> {
    hex(case["parts"][field]
        .as_str()
        .unwrap_or_else(|| panic!("parts {field}")))
}

#[test]
fn every_blob_vector_unwraps_and_opens_as_it_says() {
    let file: Value = serde_json::from_str(VECTORS).expect("vectors.json is JSON");
    let cases = file["blob_cases"].as_array().expect("blob_cases");
    for case in cases {
        let name = case["name"].as_str().expect("name");
        // The wrapping key, user or item, is a 64-byte key: one type decrypts either.
        let wrapping = ItemKey::from_bytes(&pair(
            input(case, "encryption_key_hex"),
            input(case, "mac_key_hex"),
        ))
        .expect("key");
        let wrapped: CipherString = input(case, "wrapped_cek").parse().expect(name);
        let unwrapped = wrapping.decrypt_field(&wrapped);
        let class = case["expected"]["rejection_class"].as_str();
        if class == Some("mac_mismatch") {
            assert_eq!(unwrapped.err(), Some(DecryptError::MacMismatch), "{name}");
            continue;
        }
        let unwrapped = unwrapped.expect(name);
        assert_eq!(
            unwrapped.expose_bytes(),
            part(case, "cek_plaintext_hex"),
            "{name}"
        );
        let opened = open_aes256_gcm(
            &part(case, "cek_key_hex"),
            &part(case, "nonce_hex"),
            &part(case, "aad_hex"),
            &part(case, "ciphertext_hex"),
        );
        match class {
            Some("decrypt") => {
                assert_eq!(opened.err(), Some(DecryptError::MacMismatch), "{name}");
            }
            // Refused for the header, before any decryption: nothing to say about the bytes.
            Some("key_id" | "namespace" | "content_type" | "algorithm") => {}
            None | Some("padding" | "content_version" | "not_a_login") => {
                assert_eq!(
                    opened.expect(name).expose_bytes(),
                    part(case, "padded_plaintext_hex"),
                    "{name}"
                );
            }
            Some(other) => panic!("{name}: unknown class {other}"),
        }
    }
    assert_eq!(
        cases.len(),
        CASES,
        "update CASES and handle the new vectors"
    );
}

#[test]
fn a_wrong_key_or_nonce_length_is_refused() {
    let refused = |key: &[u8], nonce: &[u8]| open_aes256_gcm(key, nonce, b"", &[0; 16]).err();
    assert_eq!(
        refused(&[0; 16], &[0; 12]),
        Some(DecryptError::InvalidKeyLength)
    );
    assert_eq!(
        refused(&[0; 32], &[0; 16]),
        Some(DecryptError::InvalidKeyLength)
    );
}
