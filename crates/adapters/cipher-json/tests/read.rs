//! `JsonCipherReader` against cipher objects cut out of a `/sync` body: the skip and drop rules of
//! `bitwarden-contracts.md` section 9.1, the tolerated shapes, the trashed items and the blob
//! ciphers of section 22.4. Synthetic values only (`TM-LEAK-7`).

#[path = "../../api/tests/support/sync_fixture.rs"]
mod sync_fixture;

use serde_json::{Value, json};
use sync_fixture as fixture;
use tyr_cipher_json::JsonCipherReader;
use tyr_vault::{
    CipherFormat, CipherRead, CipherReader, CipherTargets, Derived, NotUnderstood, derive_strict,
};
use tyr_vault_domain::{Content, Fields, LoginItem, RawCipher};

/// The ciphers of a `/sync` body, each as the exact text it has in the body.
fn raw_ciphers(body: &Value) -> Vec<RawCipher> {
    body["ciphers"]
        .as_array()
        .expect("ciphers")
        .iter()
        .map(|cipher| RawCipher::new(cipher.to_string()))
        .collect()
}

/// The fields of an item of the field format.
fn held(item: &LoginItem) -> &Fields {
    match &item.content {
        Content::Fields(fields) => fields,
        Content::Blob(_) => panic!("a blob item has no fields"),
    }
}

struct Vault {
    items: Vec<LoginItem>,
    dropped: u32,
}

fn fetch(body: &Value) -> Result<Vault, NotUnderstood> {
    let Derived { items, dropped, .. } = derive_strict(&raw_ciphers(body), &JsonCipherReader)?;
    Ok(Vault { items, dropped })
}

fn vault_of(body: &Value) -> Vault {
    fetch(body).expect("a derived vault")
}

fn read(cipher: &Value) -> CipherRead {
    JsonCipherReader.read(&RawCipher::new(cipher.to_string()))
}

#[test]
fn a_known_field_of_the_wrong_type_on_a_kept_entry_is_not_understood() {
    let item = fixture::login_item(fixture::ITEM_WITH_KEY_ID);
    for (field, wrong) in [
        ("id", json!(5)),
        ("folderId", json!(5)),
        ("revisionDate", json!(5)),
        ("key", json!([])),
        ("name", json!({})),
        ("notes", json!(true)),
        ("login", json!("text")),
    ] {
        let mut cipher = item.clone();
        cipher[field] = wrong;
        assert!(fetch(&fixture::with_cipher(&cipher)).is_err(), "{field}");
    }
    for (field, wrong) in [
        ("username", json!(1)),
        ("password", json!(1.5)),
        ("totp", json!([1])),
        ("uris", json!("x")),
        ("uris", json!([5])),
        ("uris", json!([{"uri": 5}])),
        ("uris", json!([{"match": "3"}])),
        ("uris", json!([{"match": true}])),
        ("uris", json!([{"match": {}}])),
        ("uris", json!([{"match": [3]}])),
    ] {
        let mut cipher = item.clone();
        cipher["login"][field] = wrong;
        assert!(
            fetch(&fixture::with_cipher(&cipher)).is_err(),
            "login.{field}"
        );
    }
}

const BAD_CIPHERSTRINGS: [&str; 5] = [
    "not a cipherstring",
    "0.AAAAAAAAAAAAAAAAAAAAAA==|AAAAAAAAAAAAAAAAAAAAAA==",
    "4.AAAAAAAAAAAAAAAAAAAAAA==|AAAAAAAAAAAAAAAAAAAAAA==|AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
    "2.AAAA|AAAA|AAAA",
    "",
];

#[test]
fn skipped_ciphers_are_neither_kept_nor_counted_nor_examined() {
    // The base body already holds one of each reason, with unusable fields.
    let vault = vault_of(&fixture::document());
    assert_eq!(vault.dropped, 0);
    let ids: Vec<&str> = vault.items.iter().map(|item| item.id.as_str()).collect();
    assert_eq!(
        ids,
        [fixture::ITEM_WITH_KEY_ID, fixture::ITEM_WITHOUT_KEY_ID]
    );
    // A cipher without a `type` is skipped as well.
    let mut cipher = fixture::login_item("20000000-0000-4000-8000-000000000009");
    cipher.as_object_mut().unwrap().remove("type");
    cipher["name"] = json!(5);
    let vault = vault_of(&fixture::with_cipher(&cipher));
    assert_eq!((vault.items.len(), vault.dropped), (fixture::KEPT_ITEMS, 0));
    // So is a type that is not the number 1.
    for kind in [json!("1"), json!(0), json!(null), json!([1]), json!(1.5)] {
        let mut cipher = fixture::login_item("20000000-0000-4000-8000-000000000009");
        cipher["type"] = kind;
        cipher["name"] = json!(5);
        let vault = vault_of(&fixture::with_cipher(&cipher));
        assert_eq!((vault.items.len(), vault.dropped), (fixture::KEPT_ITEMS, 0));
    }
    // Any non-null `organizationId` or `deletedDate` skips, whatever its type.
    for (field, value) in [
        ("organizationId", json!("x")),
        ("organizationId", json!(0)),
        ("organizationId", json!(false)),
        ("deletedDate", json!({})),
        ("deletedDate", json!("")),
    ] {
        let mut cipher = fixture::login_item("20000000-0000-4000-8000-000000000009");
        cipher[field] = value;
        cipher["name"] = json!(5);
        let vault = vault_of(&fixture::with_cipher(&cipher));
        assert_eq!((vault.items.len(), vault.dropped), (fixture::KEPT_ITEMS, 0));
    }
}

#[test]
fn each_cause_that_drops_an_item_is_counted_and_the_others_are_kept() {
    let valid = fixture::login_item("10000000-0000-4000-8000-0000000000aa");
    let mut causes: Vec<(String, Value)> = Vec::new();
    let mut cause = |name: &str, edit: &dyn Fn(&mut Value)| {
        let mut cipher = valid.clone();
        edit(&mut cipher);
        causes.push((name.to_owned(), cipher));
    };
    cause("id not a uuid", &|c| c["id"] = json!("not-a-uuid"));
    cause("id null", &|c| c["id"] = json!(null));
    cause("id missing", &|c| {
        c.as_object_mut().unwrap().remove("id");
    });
    cause("folderId not a uuid", &|c| c["folderId"] = json!("nope"));
    cause("name null", &|c| c["name"] = json!(null));
    cause("name missing", &|c| {
        c.as_object_mut().unwrap().remove("name");
    });
    cause("revisionDate null", &|c| c["revisionDate"] = json!(null));
    cause("revisionDate empty", &|c| c["revisionDate"] = json!(""));
    cause("revisionDate long", &|c| {
        c["revisionDate"] = json!("x".repeat(65));
    });
    cause("revisionDate control", &|c| {
        c["revisionDate"] = json!("a\u{1}b");
    });
    for bad in BAD_CIPHERSTRINGS {
        cause(&format!("key {bad:?}"), &|c| c["key"] = json!(bad));
        cause(&format!("name {bad:?}"), &|c| c["name"] = json!(bad));
        cause(&format!("notes {bad:?}"), &|c| c["notes"] = json!(bad));
        cause(&format!("username {bad:?}"), &|c| {
            c["login"]["username"] = json!(bad);
        });
        cause(&format!("password {bad:?}"), &|c| {
            c["login"]["password"] = json!(bad);
        });
        cause(&format!("totp {bad:?}"), &|c| {
            c["login"]["totp"] = json!(bad);
        });
        cause(&format!("uri {bad:?}"), &|c| {
            c["login"]["uris"][0]["uri"] = json!(bad);
        });
    }
    for (name, cipher) in causes {
        let vault = vault_of(&fixture::with_cipher(&cipher));
        assert_eq!(vault.dropped, 1, "{name}");
        assert_eq!(vault.items.len(), fixture::KEPT_ITEMS, "{name}");
    }
}

#[test]
fn the_tolerated_shapes_are_kept() {
    let valid = fixture::login_item("10000000-0000-4000-8000-0000000000bb");
    let keep = |edit: &dyn Fn(&mut Value)| {
        let mut cipher = valid.clone();
        edit(&mut cipher);
        let vault = vault_of(&fixture::with_cipher(&cipher));
        assert_eq!(vault.dropped, 0, "{cipher}");
        assert_eq!(vault.items.len(), fixture::KEPT_ITEMS + 1, "{cipher}");
        vault.items.into_iter().last().unwrap()
    };
    let item = keep(&|c| c["login"] = json!(null));
    assert!(held(&item).username.is_none() && held(&item).uris.is_empty());
    let item = keep(&|c| {
        c.as_object_mut().unwrap().remove("login");
    });
    assert!(held(&item).password.is_none() && held(&item).uris.is_empty());
    let item = keep(&|c| c["login"]["uris"] = json!(null));
    assert!(held(&item).uris.is_empty() && held(&item).username.is_some());
    let item = keep(&|c| c["login"]["uris"][0]["uri"] = json!(null));
    assert_eq!(held(&item).uris, [] as [tyr_vault_domain::LoginUri; 0]);
    let item = keep(&|c| c["login"]["uris"] = json!([{"match": null}, {}]));
    assert_eq!(held(&item).uris, [] as [tyr_vault_domain::LoginUri; 0]);
    let item = keep(&|c| {
        let object = c.as_object_mut().unwrap();
        for field in ["key", "notes", "folderId", "favorite", "reprompt"] {
            object.remove(field);
        }
    });
    assert!(item.item_key.is_none() && held(&item).notes.is_none() && item.folder_id.is_none());
}

#[test]
fn an_identifier_in_upper_case_is_kept_lower_case() {
    let mut cipher = fixture::login_item("10000000-0000-4000-8000-0000000000ab");
    cipher["id"] = json!("10000000-0000-4000-8000-0000000000AB");
    let vault = vault_of(&fixture::with_cipher(&cipher));
    assert_eq!(
        vault.items.last().unwrap().id.as_str(),
        "10000000-0000-4000-8000-0000000000ab"
    );
}

#[test]
fn the_rule_of_a_uri_is_kept_as_the_server_sent_it() {
    let valid = fixture::login_item("10000000-0000-4000-8000-0000000000bb");
    let uri = valid["login"]["uris"][0]["uri"].clone();
    let rule_of = |rule: Option<Value>| {
        let mut cipher = valid.clone();
        let mut entry = json!({"uri": uri});
        if let Some(rule) = rule {
            entry["match"] = rule;
        }
        cipher["login"]["uris"] = json!([entry]);
        let vault = vault_of(&fixture::with_cipher(&cipher));
        (
            vault.dropped,
            held(vault.items.last().unwrap()).uris.clone(),
        )
    };
    for (given, kept) in [
        (None, None),
        (Some(json!(null)), None),
        (Some(json!(0)), Some(0)),
        (Some(json!(5)), Some(5)),
        (Some(json!(255)), Some(255)),
    ] {
        let (dropped, uris) = rule_of(given.clone());
        assert_eq!(dropped, 0, "{given:?}");
        assert_eq!(uris.len(), 1, "{given:?}");
        assert_eq!(uris[0].match_rule, kept, "{given:?}");
    }
    // A number the cache cannot hold drops the item, and counts it.
    for given in [json!(256), json!(-1), json!(1.5), json!(3.0)] {
        let (dropped, _) = rule_of(Some(given.clone()));
        assert_eq!(dropped, 1, "{given}");
    }
}

#[test]
fn a_trashed_login_is_a_trashed_item_and_never_an_untrashed_one() {
    let mut cipher = fixture::login_item("20000000-0000-4000-8000-0000000000c1");
    cipher["deletedDate"] = json!("2026-01-14T00:00:00Z");
    let CipherRead::Trashed(item) = read(&cipher) else {
        panic!("a trashed item")
    };
    assert_eq!(item.id.as_str(), "20000000-0000-4000-8000-0000000000c1");
    // Not in the untrashed items, and not counted as anything.
    let derived = derive_strict(
        &raw_ciphers(&fixture::with_cipher(&cipher)),
        &JsonCipherReader,
    )
    .unwrap();
    assert_eq!(
        (derived.items.len(), derived.trashed.len()),
        (fixture::KEPT_ITEMS, 1)
    );
    assert_eq!((derived.dropped, derived.blobs), (0, 0));
}

#[test]
fn a_trashed_cipher_that_cannot_be_read_is_left_alone_and_never_fails_a_sync() {
    for edit in [
        (|c: &mut Value| c["name"] = json!(null)) as fn(&mut Value),
        |c| c["name"] = json!(5),
        |c| c["login"] = json!("x"),
        |c| c["id"] = json!("nope"),
    ] {
        let mut cipher = fixture::login_item("20000000-0000-4000-8000-0000000000c2");
        cipher["deletedDate"] = json!("2026-01-14T00:00:00Z");
        edit(&mut cipher);
        assert_eq!(read(&cipher), CipherRead::Skipped);
    }
}

fn blob(data: Value) -> Value {
    let mut cipher = fixture::login_item("20000000-0000-4000-8000-0000000000b1");
    cipher["name"] = json!(null);
    cipher["notes"] = json!(null);
    cipher["login"] = json!(null);
    cipher["data"] = data;
    cipher
}

const WRAPPED: &str = "2.AAAAAAAAAAAAAAAAAAAAAA==|AAAAAAAAAAAAAAAAAAAAAA==|AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=";

fn container(format_version: &Value, wrapped_cek: &Value, envelope: &Value) -> Value {
    json!(
        json!({"format_version": format_version, "wrapped_cek": wrapped_cek, "envelope": envelope})
            .to_string()
    )
}

fn readable() -> Value {
    container(&json!(1), &json!(WRAPPED), &json!("AAECAw=="))
}

#[test]
fn a_readable_blob_is_a_login_item_like_any_other() {
    for key in [
        json!(null),
        fixture::login_item(fixture::ITEM_WITH_KEY_ID)["key"].clone(),
    ] {
        let mut cipher = blob(readable());
        cipher["key"] = key.clone();
        let CipherRead::Login(item) = read(&cipher) else {
            panic!("a login item for key {key}")
        };
        assert_eq!(item.id.as_str(), "20000000-0000-4000-8000-0000000000b1");
        assert_eq!(item.item_key.is_some(), !key.is_null());
        let Content::Blob(sealed) = &item.content else {
            panic!("blob content")
        };
        assert_eq!(sealed.wrapped_cek.to_wire(), WRAPPED);
        assert_eq!(sealed.envelope, "AAECAw==");
        assert!(!format!("{item:?}").contains("AAECAw"), "{item:?}");

        cipher["deletedDate"] = json!("2026-01-14T00:00:00Z");
        assert!(matches!(read(&cipher), CipherRead::Trashed(_)), "{key}");
    }
    let body = fixture::with_cipher(&blob(readable()));
    let derived = derive_strict(&raw_ciphers(&body), &JsonCipherReader).unwrap();
    assert_eq!(
        (derived.items.len(), derived.dropped, derived.blobs),
        (fixture::KEPT_ITEMS + 1, 0, 0)
    );
}

#[test]
fn an_unreadable_blob_is_counted_on_its_own_and_is_neither_dropped_nor_shown() {
    let type7 = "7.AAAAAAAAAAAAAAAAAAAAAA==";
    let causes = [
        (
            "version 2",
            container(&json!(2), &json!(WRAPPED), &json!("AA==")),
        ),
        (
            "version text",
            container(&json!("1"), &json!(WRAPPED), &json!("AA==")),
        ),
        (
            "version 1.0",
            container(&json!(1.0), &json!(WRAPPED), &json!("AA==")),
        ),
        (
            "cek type 7",
            container(&json!(1), &json!(type7), &json!("AA==")),
        ),
        (
            "cek not a cipherstring",
            container(&json!(1), &json!("2.x"), &json!("AA==")),
        ),
        (
            "cek missing",
            json!(r#"{"format_version":1,"envelope":"AA=="}"#),
        ),
        (
            "envelope not base64",
            container(&json!(1), &json!(WRAPPED), &json!("A A=")),
        ),
        (
            "envelope unpadded",
            container(&json!(1), &json!(WRAPPED), &json!("AAE")),
        ),
        (
            "envelope empty",
            container(&json!(1), &json!(WRAPPED), &json!("")),
        ),
        (
            "envelope number",
            container(&json!(1), &json!(WRAPPED), &json!(5)),
        ),
    ];
    let mut ciphers: Vec<(String, Value)> = causes
        .into_iter()
        .map(|(name, data)| (name.to_owned(), blob(data)))
        .collect();
    let mut by_key = blob(readable());
    by_key["key"] = json!(type7);
    ciphers.push(("item key type 7".to_owned(), by_key));
    for (name, mut cipher) in ciphers {
        assert_eq!(read(&cipher), CipherRead::Blob, "{name}");
        let body = fixture::with_cipher(&cipher);
        let derived = derive_strict(&raw_ciphers(&body), &JsonCipherReader).unwrap();
        assert_eq!(
            (derived.items.len(), derived.dropped, derived.blobs),
            (fixture::KEPT_ITEMS, 0, 1),
            "{name}"
        );
        // In the trash it is left alone, as any cipher that cannot be read there.
        cipher["deletedDate"] = json!("2026-01-14T00:00:00Z");
        assert_eq!(read(&cipher), CipherRead::Skipped, "{name}");
    }
    // A null name with no `data` is a damaged entry, not a blob.
    let mut legacy = blob(readable());
    legacy.as_object_mut().unwrap().remove("data");
    assert_eq!(read(&legacy), CipherRead::Dropped);
}

#[test]
fn a_readable_blob_with_a_damaged_head_is_dropped_and_a_wrong_key_type_is_not_understood() {
    let mut cipher = blob(readable());
    cipher["revisionDate"] = json!(null);
    assert_eq!(read(&cipher), CipherRead::Dropped);
    let mut cipher = blob(readable());
    cipher["key"] = json!([]);
    assert_eq!(read(&cipher), CipherRead::NotUnderstood);
}

#[test]
fn the_facts_of_a_write_name_the_format() {
    let facts = |cipher: &Value| {
        JsonCipherReader
            .facts(&RawCipher::new(cipher.to_string()))
            .expect("facts")
            .format
    };
    let legacy = fixture::login_item(fixture::ITEM_WITH_KEY_ID);
    assert_eq!(facts(&legacy), CipherFormat::Fields);
    assert_eq!(facts(&blob(readable())), CipherFormat::ReadableBlob);
    let data = container(&json!(2), &json!(WRAPPED), &json!("AA=="));
    assert_eq!(facts(&blob(data)), CipherFormat::UnreadableBlob);
}

#[test]
fn only_a_data_string_whose_object_has_format_version_is_a_blob() {
    for data in [
        json!(null),
        json!(5),
        json!({"format_version": 1}),
        json!("not json"),
        json!("[1]"),
        json!(r#"{"version":1}"#),
        json!(r#""format_version""#),
        json!(""),
    ] {
        assert_eq!(read(&blob(data.clone())), CipherRead::Dropped, "{data}");
    }
    // Any value of the key counts, as the server's own check does.
    assert_eq!(
        read(&blob(json!(r#"{"format_version":null}"#))),
        CipherRead::Blob
    );
    // The other types and organizations are skipped before the blob check.
    let mut cipher = blob(json!(r#"{"format_version":1}"#));
    cipher["type"] = json!(2);
    assert_eq!(read(&cipher), CipherRead::Skipped);
}

#[test]
fn something_that_is_not_a_cipher_object_is_not_understood() {
    for text in ["", "7", "[]", "not json", "{"] {
        assert_eq!(
            JsonCipherReader.read(&RawCipher::new(text.to_owned())),
            CipherRead::NotUnderstood,
            "{text}"
        );
    }
}

#[test]
fn nothing_of_a_cipher_is_in_the_debug_of_what_is_read() {
    let item = vault_of(&fixture::document()).items.remove(0);
    let text = format!(
        "{item:?} {:?}",
        read(&fixture::login_item(fixture::ITEM_WITH_KEY_ID))
    );
    for secret in fixture::kept_cipherstrings() {
        for part in secret.trim_start_matches("2.").split('|') {
            assert!(!text.contains(part), "{text}");
        }
    }
}

#[test]
fn the_answer_of_a_cipher_write_is_kept_byte_for_byte_when_it_is_an_object_with_an_id() {
    use tyr_vault::CipherAnswers;
    let id = "0b1c2d3e-4f50-4a61-8b72-93a4b5c6d7e1";
    let body = format!(r#" {{ "zzz":1 ,"id":"{id}" , "name": "x" }} "#);
    let (found, raw) = JsonCipherReader.cipher(body.as_bytes()).expect("a cipher");
    assert_eq!(found.as_str(), id);
    assert_eq!(raw.as_str(), body, "the text is the server's, unchanged");
    for bad in [
        "",
        "{}",
        "[]",
        "null",
        "not json",
        r#"{"id": null}"#,
        r#"{"id": 5}"#,
        r#"{"id": "not-a-uuid"}"#,
    ] {
        assert!(JsonCipherReader.cipher(bad.as_bytes()).is_none(), "{bad}");
    }
    assert!(JsonCipherReader.cipher(&[0xff, 0xfe]).is_none());
}
