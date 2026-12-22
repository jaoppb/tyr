//! The protocol rules of `bitwarden-contracts.md` section 12 beyond the vectors.

mod support;

use hmac::{Hmac, KeyInit, Mac};
use serde_json::Value;
use sha2::Sha256;
use support::{cases, hex, input, pair};
use tyr_cipherstring::CipherString;
use tyr_crypto::{
    ARGON2ID_MAX_ITERATIONS, ARGON2ID_MAX_MEMORY_MIB, ARGON2ID_MAX_PARALLELISM,
    ARGON2ID_MIN_ITERATIONS, ARGON2ID_MIN_MEMORY_MIB, ARGON2ID_MIN_PARALLELISM, DecryptError,
    ItemKey, Kdf, KdfError, KdfParameter, MasterKey, PBKDF2_MAX_ITERATIONS, PBKDF2_MIN_ITERATIONS,
    StretchedMasterKey, UserKey,
};

/// The case with this exact name.
fn case(name: &str) -> Value {
    cases()
        .into_iter()
        .find(|case| case["name"] == name)
        .unwrap_or_else(|| panic!("no vector named {name}"))
}

fn wire(iv: &[u8], ciphertext: &[u8], mac: &[u8]) -> CipherString {
    use base64ct::{Base64, Encoding};
    format!(
        "2.{}|{}|{}",
        Base64::encode_string(iv),
        Base64::encode_string(ciphertext),
        Base64::encode_string(mac)
    )
    .parse()
    .expect("well formed")
}

fn mac_over(mac_key: &[u8], iv: &[u8], ciphertext: &[u8]) -> Vec<u8> {
    let mut mac = <Hmac<Sha256> as KeyInit>::new_from_slice(mac_key).expect("key");
    mac.update(iv);
    mac.update(ciphertext);
    mac.finalize().into_bytes().to_vec()
}

#[test]
fn rule_1_mac_is_checked_before_the_padding() {
    let key = ItemKey::from_bytes(&[1; 64]).expect("key");
    // Both the MAC and the padding are wrong: the MAC wins and no decryption is reported.
    let both_wrong = wire(&[2; 16], &[0x42; 16], &[0; 32]);
    assert_eq!(
        key.decrypt_field(&both_wrong).err(),
        Some(DecryptError::MacMismatch)
    );
}

#[test]
fn invalid_padding_is_reported_when_the_mac_is_valid() {
    let key = ItemKey::from_bytes(&[1; 64]).expect("key");
    let (iv, ciphertext) = ([2_u8; 16], [0x42_u8; 16]);
    let cipherstring = wire(&iv, &ciphertext, &mac_over(&[1; 32], &iv, &ciphertext));
    assert_eq!(
        key.decrypt_field(&cipherstring).err(),
        Some(DecryptError::InvalidPadding)
    );
}

#[test]
fn a_valid_mac_and_padding_decrypt() {
    let folder = case("field_decrypt_user_key_folder_name_pbkdf2");
    let key = UserKey::from_bytes(&pair(
        input(&folder, "encryption_key_hex"),
        input(&folder, "mac_key_hex"),
    ))
    .expect("key");
    let cipherstring: CipherString = input(&folder, "cipherstring").parse().expect("well formed");
    let plain = key.decrypt_field(&cipherstring).expect("decrypts");
    assert_eq!(plain.expose_bytes(), b"Spike Folder");
}

#[test]
fn rule_5_unwrapped_keys_must_be_64_bytes() {
    let folder = case("field_decrypt_user_key_folder_name_pbkdf2");
    let key_bytes = pair(
        input(&folder, "encryption_key_hex"),
        input(&folder, "mac_key_hex"),
    );
    // A valid field cipherstring (a 12-byte plaintext) is not a key.
    let field: CipherString = input(&folder, "cipherstring").parse().expect("well formed");
    let user = UserKey::from_bytes(&key_bytes).expect("key");
    assert_eq!(
        user.unwrap_item_key(&field).err(),
        Some(DecryptError::InvalidKeyLength)
    );
    let stretched = StretchedMasterKey::from_bytes(&key_bytes).expect("key");
    assert_eq!(
        stretched.unwrap_user_key(&field).err(),
        Some(DecryptError::InvalidKeyLength)
    );
}

/// The protected key of the wrong-length test of the keyring and the agent server
/// (`crates/keyring/app/tests/support/mod.rs`, `SHORT_PROTECTED_KEY`).
const SHORT_PROTECTED_KEY: &str = "2.oKGio6SlpqeoqaqrrK2urw==|MrQWZJze0Df9fxdjGCNA0uO6lp+K9nDbRWeL8kyrHvpC2qeao0sIlTIKenA/xR2p|YkjMCCE2F9QsupG35SdZ54JXDFxQ+udIK0MpiC/aSzQ=";

#[test]
fn a_protected_key_with_a_valid_mac_and_a_32_byte_plaintext_is_an_invalid_key_length() {
    use aes::Aes256;
    use cbc::Encryptor;
    use cbc::cipher::block_padding::Pkcs7;
    use cbc::cipher::{BlockModeEncrypt, KeyIvInit};

    let vector = case("stretched_master_key_pbkdf2");
    let encryption = hex(vector["expected"]["encryption_key_hex"]
        .as_str()
        .expect("encryption key"));
    let mac_key = hex(vector["expected"]["mac_key_hex"].as_str().expect("mac key"));
    let iv: Vec<u8> = (0xa0..=0xaf).collect();
    let plaintext: Vec<u8> = (0x40..=0x5f).collect();
    let ciphertext = Encryptor::<Aes256>::new_from_slices(&encryption, &iv)
        .expect("key and iv")
        .encrypt_padded_vec::<Pkcs7>(&plaintext);
    let rebuilt = wire(&iv, &ciphertext, &mac_over(&mac_key, &iv, &ciphertext));
    let protected: CipherString = SHORT_PROTECTED_KEY.parse().expect("well formed");
    assert_eq!(rebuilt.iv(), protected.iv());
    assert_eq!(rebuilt.ciphertext(), protected.ciphertext());
    assert_eq!(rebuilt.mac(), protected.mac());

    let stretched = StretchedMasterKey::from_bytes(&[encryption, mac_key].concat()).expect("key");
    assert_eq!(
        stretched.unwrap_user_key(&protected).err(),
        Some(DecryptError::InvalidKeyLength)
    );
}

#[test]
fn rule_5_keys_are_built_from_exact_lengths_only() {
    for length in [0, 63, 65, 32] {
        let bytes = vec![5_u8; length];
        assert!(
            StretchedMasterKey::from_bytes(&bytes).is_err(),
            "stretched {length}"
        );
        assert!(UserKey::from_bytes(&bytes).is_err(), "user {length}");
        assert!(ItemKey::from_bytes(&bytes).is_err(), "item {length}");
    }
    for length in [0, 31, 33, 64] {
        assert!(
            MasterKey::from_bytes(&vec![5_u8; length]).is_err(),
            "master {length}"
        );
    }
    assert!(MasterKey::from_bytes(&[5; 32]).is_ok());
    assert!(StretchedMasterKey::from_bytes(&[5; 64]).is_ok());
    assert!(UserKey::from_bytes(&[5; 64]).is_ok());
    assert!(ItemKey::from_bytes(&[5; 64]).is_ok());
}

#[test]
fn key_equality_is_by_value_and_distinguishes_keys() {
    let a = UserKey::from_bytes(&[1; 64]).expect("key");
    let same = UserKey::from_bytes(&[1; 64]).expect("key");
    let other = UserKey::from_bytes(&[2; 64]).expect("key");
    assert!(a.ct_eq(&same));
    assert!(!a.ct_eq(&other));
}

#[test]
fn decrypt_error_classes() {
    assert_eq!(DecryptError::MacMismatch.class(), Some("mac_mismatch"));
    assert_eq!(DecryptError::InvalidPadding.class(), None);
    assert_eq!(DecryptError::InvalidKeyLength.class(), None);
}

#[test]
fn rule_6_the_kdf_floor_is_enforced() {
    assert!(Kdf::pbkdf2(PBKDF2_MIN_ITERATIONS).is_ok());
    assert_eq!(
        Kdf::pbkdf2(PBKDF2_MIN_ITERATIONS - 1),
        Err(KdfError::BelowMinimum {
            parameter: KdfParameter::Pbkdf2Iterations,
            minimum: 5_000
        })
    );
    assert!(
        Kdf::argon2id(
            ARGON2ID_MIN_ITERATIONS,
            ARGON2ID_MIN_MEMORY_MIB,
            ARGON2ID_MIN_PARALLELISM
        )
        .is_ok()
    );
    let (i, m, p) = (
        ARGON2ID_MIN_ITERATIONS,
        ARGON2ID_MIN_MEMORY_MIB,
        ARGON2ID_MIN_PARALLELISM,
    );
    assert_eq!(
        Kdf::argon2id(i - 1, m, p),
        Err(KdfError::BelowMinimum {
            parameter: KdfParameter::Argon2idIterations,
            minimum: 2
        })
    );
    assert_eq!(
        Kdf::argon2id(i, m - 1, p),
        Err(KdfError::BelowMinimum {
            parameter: KdfParameter::Argon2idMemoryMib,
            minimum: 16
        })
    );
    assert_eq!(
        Kdf::argon2id(i, m, p - 1),
        Err(KdfError::BelowMinimum {
            parameter: KdfParameter::Argon2idParallelism,
            minimum: 1
        })
    );
}

#[test]
fn rule_7_the_kdf_ceiling_is_enforced() {
    assert!(Kdf::pbkdf2(PBKDF2_MAX_ITERATIONS).is_ok());
    assert_eq!(
        Kdf::pbkdf2(PBKDF2_MAX_ITERATIONS + 1),
        Err(KdfError::AboveMaximum {
            parameter: KdfParameter::Pbkdf2Iterations,
            maximum: 10_000_000
        })
    );
    let (i, m, p) = (
        ARGON2ID_MAX_ITERATIONS,
        ARGON2ID_MAX_MEMORY_MIB,
        ARGON2ID_MAX_PARALLELISM,
    );
    assert!(Kdf::argon2id(i, m, p).is_ok());
    assert_eq!(
        Kdf::argon2id(i + 1, m, p),
        Err(KdfError::AboveMaximum {
            parameter: KdfParameter::Argon2idIterations,
            maximum: 20
        })
    );
    assert_eq!(
        Kdf::argon2id(i, m + 1, p),
        Err(KdfError::AboveMaximum {
            parameter: KdfParameter::Argon2idMemoryMib,
            maximum: 2048
        })
    );
    assert_eq!(
        Kdf::argon2id(i, m, p + 1),
        Err(KdfError::AboveMaximum {
            parameter: KdfParameter::Argon2idParallelism,
            maximum: 32
        })
    );
}

#[test]
fn kdf_errors_name_the_parameter() {
    let error = Kdf::pbkdf2(1).expect_err("below the floor");
    assert_eq!(
        error.to_string(),
        "PBKDF2 iterations is below the minimum of 5000"
    );
}

#[test]
fn the_email_is_trimmed_and_lowercased_before_derivation() {
    let kdf = Kdf::pbkdf2(PBKDF2_MIN_ITERATIONS).expect("in range");
    let plain = MasterKey::derive(b"pw", "user@example.invalid", &kdf).expect("derives");
    let noisy = MasterKey::derive(b"pw", "  User@Example.INVALID\n", &kdf).expect("derives");
    assert!(plain.ct_eq(&noisy));
    let other = MasterKey::derive(b"pw", "someone@example.invalid", &kdf).expect("derives");
    assert!(!plain.ct_eq(&other));
}

#[test]
fn the_hex_helper_decodes() {
    assert_eq!(hex("00ff10"), vec![0, 255, 16]);
}

/// The cipherstring of `BAD_PADDING_UNDER_PBKDF2_USER_KEY` in
/// `crates/keyring/app/tests/support/mod.rs`, used there to make an item key fail with an invalid
/// padding.
const BAD_PADDING_UNDER_PBKDF2_USER_KEY: &str = "2.wMHCw8TFxsfIycrLzM3Ozw==|0zIRE6CaNFi6MiZw1U/O9g==|z4ljAnaxXzuoBJqdeiZT137ayZyS+gUCaQLQzkCvLaI=";

#[test]
fn a_valid_mac_with_an_invalid_pkcs7_block_under_the_vector_user_key() {
    let folder = case("field_decrypt_user_key_folder_name_pbkdf2");
    let user = UserKey::from_bytes(&pair(
        input(&folder, "encryption_key_hex"),
        input(&folder, "mac_key_hex"),
    ))
    .expect("key");
    let cipherstring: CipherString = BAD_PADDING_UNDER_PBKDF2_USER_KEY
        .parse()
        .expect("well formed");
    assert_eq!(
        user.unwrap_item_key(&cipherstring).err(),
        Some(DecryptError::InvalidPadding)
    );
}
