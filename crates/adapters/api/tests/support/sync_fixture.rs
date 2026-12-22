//! A `/sync` body for the vector account of `vectors.json`, for tests only, so that the later
//! decrypting issues (#37, #38) can read the same cache. Synthetic values only (`TM-LEAK-7`).
//!
//! Included with `#[path]` by the tests of `tyr-api` and `tyr-cli`.
#![allow(dead_code, reason = "each test binary uses a part of the fixture")]

use serde_json::{Value, json};

const VECTORS: &str =
    include_str!("../../../../../docs/architecture/bitwarden-contracts/vectors.json");

/// The login items and folders the base body keeps.
pub const KEPT_ITEMS: usize = 2;
pub const KEPT_FOLDERS: usize = 1;
/// Every cipher of the base body: the cache keeps them all, whatever they are.
pub const CIPHERS: usize = 5;
/// The user of the base body (`profile.id`).
pub const USER_ID: &str = "40000000-0000-4000-8000-000000000001";

pub const FOLDER_ID: &str = "f0000000-0000-4000-8000-000000000001";
pub const ITEM_WITH_KEY_ID: &str = "10000000-0000-4000-8000-000000000001";
pub const ITEM_WITHOUT_KEY_ID: &str = "10000000-0000-4000-8000-000000000002";
/// The ids of the entries the base body skips.
pub const SKIPPED_IDS: [&str; 3] = [
    "20000000-0000-4000-8000-000000000001",
    "20000000-0000-4000-8000-000000000002",
    "20000000-0000-4000-8000-000000000003",
];
pub const REVISION_DATE: &str = "2026-01-15T10:30:00.123456Z";

fn case(name: &str) -> Value {
    let file: Value = serde_json::from_str(VECTORS).expect("vectors.json is JSON");
    file["cases"]
        .as_array()
        .expect("cases")
        .iter()
        .find(|case| case["name"] == name)
        .unwrap_or_else(|| panic!("vector {name}"))
        .clone()
}

fn cipherstring(name: &str) -> String {
    case(name)["inputs"]["cipherstring"]
        .as_str()
        .unwrap_or_else(|| panic!("cipherstring of {name}"))
        .to_owned()
}

fn plaintext(name: &str) -> String {
    case(name)["expected"]["plaintext_utf8"]
        .as_str()
        .unwrap_or_else(|| panic!("plaintext of {name}"))
        .to_owned()
}

/// The protected user key of the account: `profile.key`, and the session's protected key.
pub fn profile_key() -> String {
    case("user_key_unwrap_pbkdf2")["inputs"]["protected_user_key"]
        .as_str()
        .expect("protected user key")
        .to_owned()
}

/// The wrapped item key of the first item.
pub fn item_key() -> String {
    cipherstring("item_key_unwrap_pbkdf2")
}

pub fn folder_name() -> String {
    cipherstring("field_decrypt_user_key_folder_name_pbkdf2")
}

/// Every cipherstring the base body keeps, as the server wrote it.
pub fn kept_cipherstrings() -> Vec<String> {
    let mut all = vec![folder_name(), item_key()];
    for field in [
        "name",
        "username",
        "password",
        "totp_secret",
        "uri",
        "notes",
    ] {
        all.push(cipherstring(&format!(
            "field_decrypt_item_key_{field}_pbkdf2"
        )));
    }
    all
}

/// Every plaintext of the vectors the cache must never hold (`TM-DISK-2`).
pub fn plaintexts() -> Vec<String> {
    let mut all = vec![plaintext("field_decrypt_user_key_folder_name_pbkdf2")];
    for field in [
        "name",
        "username",
        "password",
        "totp_secret",
        "uri",
        "notes",
    ] {
        all.push(plaintext(&format!("field_decrypt_item_key_{field}_pbkdf2")));
    }
    all
}

pub fn folder(id: &str) -> Value {
    json!({
        "id": id,
        "name": folder_name(),
        "revisionDate": REVISION_DATE,
        "object": "folder",
    })
}

/// A login item with an item key and every field of the vectors, the way the web vault writes
/// it: placeholders for the other types, `favorite`, `reprompt`, `match` and a URI checksum.
pub fn login_item(id: &str) -> Value {
    json!({
        "object": "cipherDetails",
        "id": id,
        "type": 1,
        "organizationId": null,
        "folderId": FOLDER_ID,
        "deletedDate": null,
        "revisionDate": REVISION_DATE,
        "creationDate": REVISION_DATE,
        "favorite": true,
        "reprompt": 1,
        "key": item_key(),
        "name": cipherstring("field_decrypt_item_key_name_pbkdf2"),
        "notes": cipherstring("field_decrypt_item_key_notes_pbkdf2"),
        "login": {
            "username": cipherstring("field_decrypt_item_key_username_pbkdf2"),
            "password": cipherstring("field_decrypt_item_key_password_pbkdf2"),
            "totp": cipherstring("field_decrypt_item_key_totp_secret_pbkdf2"),
            "uris": [{
                "uri": cipherstring("field_decrypt_item_key_uri_pbkdf2"),
                "match": 3,
                "uriChecksum": "checksum-placeholder",
            }],
            "passwordRevisionDate": null,
        },
        "card": {},
        "identity": {},
        "secureNote": {},
        "sshKey": {},
        "fields": [],
        "attachments": null,
        "collectionIds": [],
    })
}

/// A login item without an item key, in no folder, with a name only.
pub fn bare_item(id: &str) -> Value {
    json!({
        "id": id,
        "type": 1,
        "organizationId": null,
        "folderId": null,
        "deletedDate": null,
        "revisionDate": REVISION_DATE,
        "key": null,
        "name": folder_name(),
        "notes": null,
        "login": {"username": null, "password": null, "totp": null, "uris": null},
    })
}

/// A cipher that is skipped for `reason`, with fields that must not be examined.
fn skipped(id: &str, reason: &str) -> Value {
    let mut cipher = login_item(id);
    cipher["name"] = json!(5);
    cipher["login"] = json!("not an object");
    cipher["revisionDate"] = json!(null);
    match reason {
        "type" => cipher["type"] = json!(2),
        "organization" => cipher["organizationId"] = json!("30000000-0000-4000-8000-000000000001"),
        _ => cipher["deletedDate"] = json!("2026-01-14T00:00:00Z"),
    }
    cipher
}

/// The whole body: the account's `profile`, one folder, two login items to keep, three ciphers
/// to skip, and the keys `tyr` never reads.
pub fn document() -> Value {
    json!({
        "object": "sync",
        "profile": {
            "object": "profile",
            "id": USER_ID,
            "email": "user@example.test",
            "key": profile_key(),
            "privateKey": null,
        },
        "folders": [folder(FOLDER_ID)],
        "ciphers": [
            login_item(ITEM_WITH_KEY_ID),
            skipped(SKIPPED_IDS[0], "type"),
            bare_item(ITEM_WITHOUT_KEY_ID),
            skipped(SKIPPED_IDS[1], "organization"),
            skipped(SKIPPED_IDS[2], "deleted"),
        ],
        "collections": [],
        "policies": [],
        "policiesNew": [],
        "sends": [],
        "domains": {"object": "domains", "equivalentDomains": [], "globalEquivalentDomains": []},
        "userDecryption": {"masterPasswordUnlock": null},
    })
}

/// The base body as text.
pub fn body() -> String {
    document().to_string()
}

/// The base body with its `profile.key` replaced (`None` is `null`).
pub fn body_with_profile_key(key: Option<&str>) -> String {
    let mut body = document();
    body["profile"]["key"] = key.map_or(Value::Null, |key| json!(key));
    body.to_string()
}

/// The base body with one more cipher.
pub fn with_cipher(cipher: &Value) -> Value {
    let mut body = document();
    body["ciphers"]
        .as_array_mut()
        .expect("ciphers")
        .push(cipher.clone());
    body
}

/// The base body with one more folder.
pub fn with_folder(folder: &Value) -> Value {
    let mut body = document();
    body["folders"]
        .as_array_mut()
        .expect("folders")
        .push(folder.clone());
    body
}
