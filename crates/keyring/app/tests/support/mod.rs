//! The two accounts of `bitwarden-contracts/vectors.json`, shared by the keyring, server and
//! client tests (`#[path]` includes this file). Synthetic values only (`TM-LEAK-7`).

#![allow(dead_code, reason = "each test crate uses a different part")]

use serde_json::Value;

const VECTORS: &str =
    include_str!("../../../../../docs/architecture/bitwarden-contracts/vectors.json");

/// The KDF of an account, with the numbers of the vector.
#[derive(Debug, Clone, Copy)]
pub enum Kdf {
    Pbkdf2 {
        iterations: u32,
    },
    Argon2id {
        iterations: u32,
        memory_mib: u32,
        parallelism: u32,
    },
}

/// A cipherstring that must be refused, with the class of `vectors.json`.
#[derive(Debug, Clone)]
pub struct Negative {
    pub name: String,
    pub cipherstring: String,
    pub class: String,
}

/// One account of the vectors.
#[derive(Debug, Clone)]
pub struct Account {
    pub suffix: &'static str,
    pub email: String,
    pub password: String,
    pub kdf: Kdf,
    pub protected_key: String,
    pub hash_base64: String,
    pub folder_cipher: String,
    pub folder_plain: String,
    pub wrapped_item_key: String,
    /// `(field, cipherstring, plaintext)` under the item key.
    pub item_fields: Vec<(String, String, String)>,
    /// An item-key field sent without the item key: a MAC mismatch.
    pub under_user_key_rejected: String,
    /// Refusals of cipherstrings that sit under the user key (also valid protected-key negatives).
    pub user_negatives: Vec<Negative>,
    /// Refusals of cipherstrings that sit under the item key.
    pub item_negatives: Vec<Negative>,
}

fn cases() -> Vec<Value> {
    let root: Value = serde_json::from_str(VECTORS).expect("vectors.json");
    root["cases"].as_array().expect("cases").clone()
}

fn find<'a>(cases: &'a [Value], name: &str) -> &'a Value {
    cases
        .iter()
        .find(|case| case["name"] == name)
        .unwrap_or_else(|| panic!("vector {name}"))
}

fn text(case: &Value, section: &str, field: &str) -> String {
    case[section][field]
        .as_str()
        .unwrap_or_else(|| panic!("{field}"))
        .to_owned()
}

fn number(case: &Value, field: &str) -> u32 {
    u32::try_from(case["inputs"][field].as_u64().expect(field)).expect(field)
}

fn negatives(cases: &[Value], prefix: &str) -> Vec<Negative> {
    let found: Vec<Negative> = cases
        .iter()
        .filter(|case| case["name"].as_str().is_some_and(|n| n.starts_with(prefix)))
        .map(|case| Negative {
            name: case["name"].as_str().expect("name").to_owned(),
            cipherstring: text(case, "inputs", "cipherstring"),
            class: text(case, "expected", "rejection_class"),
        })
        .collect();
    assert_eq!(found.len(), 10, "{prefix}");
    found
}

fn account(cases: &[Value], suffix: &'static str) -> Account {
    let master = find(cases, &format!("master_key_{suffix}"));
    let kdf = if suffix == "pbkdf2" {
        Kdf::Pbkdf2 {
            iterations: number(master, "iterations"),
        }
    } else {
        Kdf::Argon2id {
            iterations: number(master, "iterations"),
            memory_mib: number(master, "memory_mib"),
            parallelism: number(master, "parallelism"),
        }
    };
    let item_fields = [
        "name",
        "username",
        "password",
        "totp_secret",
        "uri",
        "notes",
    ]
    .iter()
    .map(|field| {
        let case = find(cases, &format!("field_decrypt_item_key_{field}_{suffix}"));
        (
            (*field).to_owned(),
            text(case, "inputs", "cipherstring"),
            text(case, "expected", "plaintext_utf8"),
        )
    })
    .collect();
    let folder = find(
        cases,
        &format!("field_decrypt_user_key_folder_name_{suffix}"),
    );
    Account {
        suffix,
        email: text(master, "inputs", "email"),
        password: text(master, "inputs", "master_password"),
        kdf,
        protected_key: text(
            find(cases, &format!("user_key_unwrap_{suffix}")),
            "inputs",
            "protected_user_key",
        ),
        hash_base64: text(
            find(cases, &format!("master_password_hash_{suffix}")),
            "expected",
            "hash_base64",
        ),
        folder_cipher: text(folder, "inputs", "cipherstring"),
        folder_plain: text(folder, "expected", "plaintext_utf8"),
        wrapped_item_key: text(
            find(cases, &format!("item_key_unwrap_{suffix}")),
            "inputs",
            "cipherstring",
        ),
        item_fields,
        under_user_key_rejected: text(
            find(
                cases,
                &format!("item_field_under_user_key_rejected_{suffix}"),
            ),
            "inputs",
            "cipherstring",
        ),
        user_negatives: negatives(cases, &format!("negative_user_key_{suffix}_")),
        item_negatives: negatives(cases, &format!("negative_item_field_{suffix}_")),
    }
}

/// The PBKDF2 account.
pub fn pbkdf2() -> Account {
    account(&cases(), "pbkdf2")
}

/// The Argon2id account.
pub fn argon2id() -> Account {
    account(&cases(), "argon2id")
}

/// A type 2 cipherstring that unwraps under the PBKDF2 account's stretched master key
/// (`stretched_master_key_pbkdf2`) with a valid MAC, but holds a 32-byte plaintext (the bytes
/// `0x40..=0x5f`), not a 64-byte user key. IV `0xa0..=0xaf`. `tyr-crypto`'s `rules.rs` rebuilds
/// it from the vector and proves it.
pub const SHORT_PROTECTED_KEY: &str = "2.oKGio6SlpqeoqaqrrK2urw==|MrQWZJze0Df9fxdjGCNA0uO6lp+K9nDbRWeL8kyrHvpC2qeao0sIlTIKenA/xR2p|YkjMCCE2F9QsupG35SdZ54JXDFxQ+udIK0MpiC/aSzQ=";
