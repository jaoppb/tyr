//! Runs every case of `bitwarden-contracts/vectors.json`, negative cases included. A case this
//! test does not recognise fails it, and the count of cases run is asserted, so a new vector
//! cannot be skipped silently.

mod support;

use serde_json::Value;
use support::{cases, hex, input, pair};
use tyr_cipherstring::{CipherString, ParseError};
use tyr_crypto::{DecryptError, ItemKey, Kdf, MasterKey, StretchedMasterKey, UserKey};

const CASES: usize = 88;

fn kdf(case: &Value) -> Kdf {
    let number =
        |field: &str| u32::try_from(case["inputs"][field].as_u64().expect(field)).expect(field);
    match input(case, "kdf") {
        "pbkdf2-sha256" => Kdf::pbkdf2(number("iterations")).expect("vector KDF is in range"),
        "argon2id" => Kdf::argon2id(
            number("iterations"),
            number("memory_mib"),
            number("parallelism"),
        )
        .expect("vector KDF is in range"),
        other => panic!("unknown kdf {other}"),
    }
}

/// The class of a refusal, from either layer.
fn class(result: Result<(), Refusal>) -> String {
    match result.expect_err("the case must be refused") {
        Refusal::Parse(error) => error.class().to_owned(),
        Refusal::Decrypt(error) => error.class().expect("a vector class").to_owned(),
    }
}

enum Refusal {
    Parse(ParseError),
    Decrypt(DecryptError),
}

fn parse(text: &str) -> Result<CipherString, Refusal> {
    text.parse().map_err(Refusal::Parse)
}

fn assert_rejected(case: &Value, result: Result<(), Refusal>) {
    let name = case["name"].as_str().expect("name");
    assert_eq!(case["expected"]["rejected"], true, "{name}");
    assert_eq!(
        class(result),
        case["expected"]["rejection_class"].as_str().expect("class"),
        "{name}"
    );
}

fn expect_hex(case: &Value, field: &str) -> Vec<u8> {
    hex(case["expected"][field]
        .as_str()
        .unwrap_or_else(|| panic!("expected {field}")))
}

fn run(case: &Value) {
    if case["name"]
        .as_str()
        .expect("name")
        .starts_with("negative_")
        || case["expected"]["rejected"] == true
    {
        run_rejected(case);
    } else {
        run_accepted(case);
    }
}

fn run_rejected(case: &Value) {
    let name = case["name"].as_str().expect("name");
    let user_inputs = || {
        pair(
            input(case, "encryption_key_hex"),
            input(case, "mac_key_hex"),
        )
    };
    if name.starts_with("negative_user_key_") {
        let key = StretchedMasterKey::from_bytes(&user_inputs()).expect("key");
        let result = parse(input(case, "cipherstring"))
            .and_then(|cs| key.unwrap_user_key(&cs).map(drop).map_err(Refusal::Decrypt));
        assert_rejected(case, result);
    } else if name.starts_with("negative_item_field_") {
        let key = ItemKey::from_bytes(&user_inputs()).expect("key");
        let result = parse(input(case, "cipherstring"))
            .and_then(|cs| key.decrypt_field(&cs).map(drop).map_err(Refusal::Decrypt));
        assert_rejected(case, result);
    } else if name.starts_with("item_field_under_user_key_rejected_") {
        let key = UserKey::from_bytes(&user_inputs()).expect("key");
        let result = parse(input(case, "cipherstring"))
            .and_then(|cs| key.decrypt_field(&cs).map(drop).map_err(Refusal::Decrypt));
        assert_rejected(case, result);
    } else {
        panic!("rejected vector {name} is not handled by this test");
    }
}

fn run_accepted(case: &Value) {
    let name = case["name"].as_str().expect("name");
    let user_inputs = || {
        pair(
            input(case, "encryption_key_hex"),
            input(case, "mac_key_hex"),
        )
    };
    if name.starts_with("field_decrypt_user_key_") {
        let key = UserKey::from_bytes(&user_inputs()).expect("key");
        let cs: CipherString = input(case, "cipherstring").parse().expect(name);
        let plain = key.decrypt_field(&cs).expect(name);
        assert_eq!(
            plain.expose_bytes(),
            case["expected"]["plaintext_utf8"]
                .as_str()
                .expect(name)
                .as_bytes(),
            "{name}"
        );
    } else if name.starts_with("field_decrypt_item_key_") {
        let key = ItemKey::from_bytes(&user_inputs()).expect("key");
        let cs: CipherString = input(case, "cipherstring").parse().expect(name);
        let plain = key.decrypt_field(&cs).expect(name);
        assert_eq!(
            plain.expose_bytes(),
            case["expected"]["plaintext_utf8"]
                .as_str()
                .expect(name)
                .as_bytes(),
            "{name}"
        );
    } else if name.starts_with("item_key_unwrap_") {
        let key = UserKey::from_bytes(&user_inputs()).expect("key");
        let cs: CipherString = input(case, "cipherstring").parse().expect(name);
        let unwrapped = key.unwrap_item_key(&cs).expect(name);
        let expected = ItemKey::from_bytes(&pair(
            case["expected"]["item_encryption_key_hex"]
                .as_str()
                .expect(name),
            case["expected"]["item_mac_key_hex"].as_str().expect(name),
        ))
        .expect("key");
        assert!(unwrapped.ct_eq(&expected), "{name}");
    } else if name.starts_with("user_key_unwrap_") {
        let stretched = StretchedMasterKey::from_bytes(&pair(
            input(case, "stretched_encryption_key_hex"),
            input(case, "stretched_mac_key_hex"),
        ))
        .expect("key");
        let cs: CipherString = input(case, "protected_user_key").parse().expect(name);
        let unwrapped = stretched.unwrap_user_key(&cs).expect(name);
        let expected = UserKey::from_bytes(&pair(
            case["expected"]["user_encryption_key_hex"]
                .as_str()
                .expect(name),
            case["expected"]["user_mac_key_hex"].as_str().expect(name),
        ))
        .expect("key");
        assert!(unwrapped.ct_eq(&expected), "{name}");
    } else if name.starts_with("master_key_") {
        let derived = MasterKey::derive(
            input(case, "master_password").as_bytes(),
            input(case, "email"),
            &kdf(case),
        )
        .expect(name);
        let expected = MasterKey::from_bytes(&expect_hex(case, "master_key_hex")).expect("key");
        assert!(derived.ct_eq(&expected), "{name}");
    } else if name.starts_with("master_password_hash_") {
        let key = MasterKey::from_bytes(&hex(input(case, "master_key_hex"))).expect("key");
        let hash = key.password_hash(input(case, "master_password").as_bytes());
        assert_eq!(
            hash.to_base64().expose_str(),
            case["expected"]["hash_base64"].as_str().expect(name),
            "{name}"
        );
    } else if name.starts_with("stretched_master_key_") {
        let key = MasterKey::from_bytes(&hex(input(case, "master_key_hex"))).expect("key");
        let expected = StretchedMasterKey::from_bytes(&pair(
            case["expected"]["encryption_key_hex"].as_str().expect(name),
            case["expected"]["mac_key_hex"].as_str().expect(name),
        ))
        .expect("key");
        assert!(key.stretch().ct_eq(&expected), "{name}");
    } else {
        panic!("vector {name} is not handled by this test");
    }
}

#[test]
fn every_vector_case_passes() {
    let all = cases();
    for case in &all {
        run(case);
    }
    assert_eq!(all.len(), CASES, "update CASES and handle the new vectors");
}
