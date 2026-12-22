//! `open_blobs` and `totp_blob` over every `blob_cases` entry of `vectors.json`: the composed
//! reader of `bitwarden-contracts.md` section 22.6 reproduces each known answer and refusal.
//! A case this test does not recognise fails it.

mod support;

use std::sync::Arc;
use std::time::{Duration, Instant};

use serde_json::Value;
use support::{Account, Kdf};
use tyr_keyring::{BlobParts, BlobRequest, Clock, Keyring, derive_user_key};
use tyr_keyring_domain::{BlobItemError, IdleTimeout, ItemError, KdfParams, Locked, TotpError};

const VECTORS: &str =
    include_str!("../../../../docs/architecture/bitwarden-contracts/vectors.json");

const CASES: usize = 19;

struct Now;

impl Clock for Now {
    fn now(&self) -> Instant {
        Instant::now()
    }
}

fn keyring() -> Keyring {
    let timeout = IdleTimeout::new(Duration::from_mins(15)).unwrap();
    Keyring::new(timeout, Arc::new(Now))
}

fn unlocked(account: &Account) -> Keyring {
    let params = match account.kdf {
        Kdf::Pbkdf2 { iterations } => KdfParams::Pbkdf2 { iterations },
        Kdf::Argon2id {
            iterations,
            memory_mib,
            parallelism,
        } => KdfParams::Argon2id {
            iterations,
            memory_mib,
            parallelism,
        },
    };
    let key = derive_user_key(
        account.password.as_bytes(),
        &account.email,
        params,
        &account.protected_key,
    )
    .expect("the vector unlocks");
    let mut keyring = keyring();
    keyring.unlock(key);
    keyring
}

fn cases() -> Vec<Value> {
    let file: Value = serde_json::from_str(VECTORS).expect("vectors.json is JSON");
    file["blob_cases"].as_array().expect("blob_cases").clone()
}

fn request(case: &Value) -> BlobRequest<'_> {
    let inputs = &case["inputs"];
    BlobRequest {
        item_key: inputs["item_key"].as_str(),
        parts: BlobParts {
            wrapped_cek: inputs["wrapped_cek"].as_str().expect("wrapped_cek"),
            envelope: inputs["envelope"].as_str().expect("envelope"),
        },
        password: true,
        uris: true,
        notes: true,
    }
}

fn refusal(class: &str) -> BlobItemError {
    match class {
        "mac_mismatch" => BlobItemError::WrappedKey(ItemError::MacMismatch),
        "key_id" | "namespace" | "content_type" | "decrypt" | "padding" => BlobItemError::Rejected,
        "algorithm" | "content_version" | "not_a_login" => BlobItemError::Unsupported,
        other => panic!("unknown class {other}"),
    }
}

fn text(held: &[u8]) -> &str {
    std::str::from_utf8(held).unwrap()
}

#[test]
fn every_blob_vector_opens_or_is_refused_as_it_says() {
    let cases = cases();
    let account = support::pbkdf2();
    let mut pbkdf2 = unlocked(&account);
    let mut argon2id = unlocked(&support::argon2id());
    for case in &cases {
        let name = case["name"].as_str().expect("name");
        let keyring = if name.ends_with("argon2id") {
            &mut argon2id
        } else {
            &mut pbkdf2
        };
        let mut answered = keyring.open_blobs(&[request(case)]).expect("unlocked");
        let outcome = answered.outcomes.pop().expect("one");
        if let Some(class) = case["expected"]["rejection_class"].as_str() {
            assert_eq!(outcome.err(), Some(refusal(class)), "{name}");
            assert_eq!(answered.opened, 0, "{name}");
        } else {
            let opened = outcome.unwrap_or_else(|error| panic!("{name}: {error}"));
            let expected = &case["expected"]["content"];
            assert_eq!(Some(text(&opened.name)), expected["name"].as_str());
            for (held, key) in [
                (&opened.username, "username"),
                (&opened.password, "password"),
                (&opened.notes, "notes"),
            ] {
                assert_eq!(
                    held.as_deref().map(|held| text(held)),
                    expected[key].as_str()
                );
            }
            assert_eq!(opened.has_password, !expected["password"].is_null());
            assert_eq!(opened.has_totp, !expected["totp"].is_null());
            let uris: Vec<(String, Option<i64>)> = opened
                .uris
                .expect("asked")
                .iter()
                .map(|uri| (String::from_utf8(uri.uri.to_vec()).unwrap(), uri.rule))
                .collect();
            let held: Vec<(String, Option<i64>)> = expected["uris"]
                .as_array()
                .expect("uris")
                .iter()
                .map(|uri| {
                    (
                        uri["uri"].as_str().unwrap().to_owned(),
                        uri["match"].as_i64(),
                    )
                })
                .collect();
            assert_eq!(uris, held, "{name}");
        }
    }
    assert_eq!(
        cases.len(),
        CASES,
        "update CASES and handle the new vectors"
    );
}

#[test]
fn only_the_wanted_parts_come_back_and_a_failed_blob_fails_alone() {
    let cases = cases();
    let case = |wanted: &str| {
        cases
            .iter()
            .find(|case| case["name"] == wanted)
            .expect("case")
    };
    let mut bare = request(case("blob_login_item_key_pbkdf2"));
    (bare.password, bare.uris, bare.notes) = (false, false, false);
    let broken = request(case("negative_blob_flipped_tag"));
    let mut keyring = unlocked(&support::pbkdf2());
    let answered = keyring.open_blobs(&[broken, bare]).expect("unlocked");
    assert_eq!(answered.opened, 1);
    assert!(answered.outcomes[0].is_err());
    let opened = answered.outcomes[1]
        .as_ref()
        .unwrap_or_else(|error| panic!("{error}"));
    assert!(opened.has_password && opened.has_totp);
    assert!(opened.password.is_none() && opened.uris.is_none() && opened.notes.is_none());
}

#[test]
fn a_blob_without_a_secret_has_no_code_and_a_locked_keyring_opens_nothing() {
    let cases = cases();
    let minimal = cases
        .iter()
        .find(|case| case["name"] == "blob_minimal_item_key_pbkdf2")
        .expect("case");
    let wanted = request(minimal);
    let mut keyring = unlocked(&support::pbkdf2());
    let answer = keyring
        .totp_blob(wanted.item_key, wanted.parts)
        .expect("unlocked");
    assert_eq!(answer.err(), Some(TotpError::Absent));
    keyring.lock();
    assert!(matches!(keyring.open_blobs(&[wanted]), Err(Locked)));
    assert!(matches!(
        keyring.totp_blob(wanted.item_key, wanted.parts),
        Err(Locked)
    ));
}
