//! Blob ciphers (`bitwarden-contracts.md` section 22) through the real binary and the real agent
//! in process: they are read, listed, selected and searched like any login. The blobs are those of
//! `vectors.json`. Writes on them are in `item_edit.rs` and `item_delete.rs`. Synthetic values
//! only (`TM-LEAK-7`).

use std::process::Output;

use serde_json::{Value, json};
use tyr_vault_domain::VaultView;

use crate::auth_login::vectors::{self, Account};
use crate::harness::{
    FOLDER_ID, ITEM_A_ID, OnDecrypt, OnTotp, StateHome, assert_error, assert_valid, blob_case,
    blob_item, fake_agent_scripted, json_of, plain, scratch, stderr_lines, tyr_stdin,
    vector_snapshot,
};
use crate::item_list::World;

/// The blob login in the folder.
const LOGIN: &str = "30000001-4f50-4a61-8b72-93a4b5c6d7e8";
/// A blob with a name only.
const MINIMAL: &str = "30000002-4f50-4a61-8b72-93a4b5c6d7e8";
/// A blob with no item key, under the user key.
const USER_KEY: &str = "30000003-4f50-4a61-8b72-93a4b5c6d7e8";
/// A trashed blob login.
const TRASHED: &str = "30000004-4f50-4a61-8b72-93a4b5c6d7e8";
/// A blob whose tag does not verify.
const DAMAGED: &str = "30000005-4f50-4a61-8b72-93a4b5c6d7e8";

fn accounts() -> [Account; 2] {
    [vectors::pbkdf2(), vectors::argon2id()]
}

fn login_case(account: &Account) -> String {
    format!("blob_login_item_key_{}", account.suffix)
}

/// What the blob of `case` holds.
fn content(case: &str) -> Value {
    blob_case(case)["expected"]["content"].clone()
}

fn text(content: &Value, key: &str) -> String {
    content[key].as_str().unwrap().to_owned()
}

/// The legacy items A and B, a blob login in the folder and, for the first account, the minimal
/// one and the one under the user key.
fn mixed(account: &Account) -> VaultView {
    let mut view = vector_snapshot(account);
    view.items
        .push(blob_item(LOGIN, &login_case(account), Some(FOLDER_ID)));
    view.trashed
        .push(blob_item(TRASHED, &login_case(account), None));
    if account.suffix == "pbkdf2" {
        view.items
            .push(blob_item(MINIMAL, "blob_minimal_item_key_pbkdf2", None));
        view.items
            .push(blob_item(USER_KEY, "blob_login_user_key_pbkdf2", None));
    }
    view
}

fn world(account: Account) -> World {
    let view = mixed(&account);
    World::with_snapshot(account, &view, true)
}

fn json_run(world: &World, args: &[&str]) -> Value {
    let mut all = args.to_vec();
    all.push("--json");
    let out = world.run(&all);
    assert_eq!(
        out.status.code(),
        Some(0),
        "{args:?} {:?}",
        stderr_lines(&out)
    );
    assert_eq!(out.stderr, [] as [u8; 0], "{args:?}");
    json_of(&out.stdout)
}

fn ids(list: &Value) -> Vec<&str> {
    list.as_array()
        .unwrap()
        .iter()
        .map(|item| item["id"].as_str().unwrap())
        .collect()
}

fn value(out: &Output) -> String {
    assert_eq!(out.status.code(), Some(0), "{:?}", stderr_lines(out));
    String::from_utf8(out.stdout.clone()).unwrap()
}

#[test]
fn blob_items_are_listed_with_the_legacy_ones_and_in_the_trash() {
    for account in accounts() {
        let world = world(account);
        let expected = content(&login_case(&world.account));
        let list = json_run(&world, &["item", "list"]);
        assert_valid("item_list", &list);
        let held: &Value = list
            .as_array()
            .unwrap()
            .iter()
            .find(|item| item["id"] == LOGIN)
            .unwrap();
        assert_eq!(
            held,
            &json!({"id": LOGIN, "name": text(&expected, "name"),
                    "username": text(&expected, "username"),
                    "folder": world.account.folder_plain})
        );
        let listed = ids(&list);
        assert!(listed.contains(&ITEM_A_ID) && !listed.contains(&TRASHED));
        if world.account.suffix == "pbkdf2" {
            assert!(listed.contains(&MINIMAL) && listed.contains(&USER_KEY));
        }
        let trash = json_run(&world, &["item", "list", "--trash"]);
        assert_eq!(ids(&trash), [TRASHED]);
    }
}

#[test]
fn a_blob_login_is_read_in_every_mode() {
    for account in accounts() {
        let world = world(account);
        let expected = content(&login_case(&world.account));
        let uris: Vec<&str> = expected["uris"]
            .as_array()
            .unwrap()
            .iter()
            .map(|uri| uri["uri"].as_str().unwrap())
            .collect();
        let document = json_run(&world, &["item", "get", LOGIN]);
        assert_valid("item_get", &document);
        assert_eq!(
            document,
            json!({"id": LOGIN, "name": text(&expected, "name"),
                   "username": text(&expected, "username"),
                   "password": text(&expected, "password"), "uris": uris,
                   "folder": world.account.folder_plain, "notes": text(&expected, "notes"),
                   "has_totp": true})
        );
        for (field, held) in [
            ("id", LOGIN.to_owned()),
            ("name", text(&expected, "name")),
            ("username", text(&expected, "username")),
            ("password", text(&expected, "password")),
            ("uri", uris[0].to_owned()),
            ("notes", text(&expected, "notes")),
            ("folder", world.account.folder_plain.clone()),
        ] {
            let out = world.run(&["item", "get", LOGIN, "--field", field]);
            assert_eq!(value(&out), held, "{field}");
        }
        let human = value(&world.run(&["item", "get", LOGIN]));
        for held in [
            &text(&expected, "name"),
            &text(&expected, "notes"),
            &uris[1].to_owned(),
        ] {
            assert!(human.contains(held.as_str()), "{human}");
        }
        assert!(!human.contains(&text(&expected, "password")), "{human}");
        for out in [human, document.to_string()] {
            assert!(!out.contains(&text(&expected, "totp")), "{out}");
        }
    }
}

#[test]
fn a_blob_with_a_name_only_has_the_absent_fields_of_any_login() {
    let world = world(vectors::pbkdf2());
    let document = json_run(&world, &["item", "get", MINIMAL]);
    assert_eq!(
        document,
        json!({"id": MINIMAL, "name": "pbk Blob Minimal", "username": null, "password": null,
               "uris": [], "folder": null, "notes": null, "has_totp": false})
    );
    for field in ["username", "password", "uri", "notes", "folder"] {
        let out = world.run(&["item", "get", MINIMAL, "--field", field]);
        assert_eq!(out.status.code(), Some(13), "{field}");
    }
    let out = world.run(&["item", "totp", MINIMAL, "--json"]);
    assert_eq!(out.status.code(), Some(13));
    assert_error(&out, "field_absent");
}

#[test]
fn a_blob_gives_the_code_of_its_secret() {
    // Both blobs hold the secret of the first account's legacy items, so the code is that one's.
    for account in accounts() {
        let world = world(account);
        let document = json_run(&world, &["item", "totp", LOGIN]);
        assert_eq!(document["code"], "324550");
    }
}

#[test]
fn a_blob_is_selected_by_name_by_url_and_by_the_narrowing_flags() {
    // Every synthetic URI shares a base domain, so the view holds no other item with one.
    let account = vectors::pbkdf2();
    let mut view = vector_snapshot(&account);
    view.items = vec![
        blob_item(LOGIN, &login_case(&account), None),
        blob_item(MINIMAL, "blob_minimal_item_key_pbkdf2", None),
    ];
    let world = World::with_snapshot(account, &view, true);
    let expected = content("blob_login_item_key_pbkdf2");
    let uri = expected["uris"][0]["uri"].as_str().unwrap();
    for args in [
        vec![text(&expected, "name").to_lowercase()],
        vec![uri.to_owned()],
        vec![text(&expected, "name"), "--uri".to_owned(), uri.to_owned()],
        vec![
            text(&expected, "name"),
            "--username".to_owned(),
            text(&expected, "username"),
        ],
    ] {
        let mut all = vec!["item", "get"];
        all.extend(args.iter().map(String::as_str));
        assert_eq!(json_run(&world, &all)["id"], LOGIN, "{args:?}");
    }
    let listed = json_run(&world, &["item", "list", "--uri", uri]);
    assert_eq!(ids(&listed), [LOGIN]);
}

#[test]
fn a_blob_that_does_not_open_is_left_out_with_the_count_and_undecryptable_by_id() {
    let account = vectors::pbkdf2();
    let mut view = mixed(&account);
    view.items
        .push(blob_item(DAMAGED, "negative_blob_flipped_tag", None));
    let world = World::with_snapshot(account, &view, true);
    let out = world.run(&["item", "list", "--json"]);
    assert_eq!(out.status.code(), Some(0));
    assert!(!ids(&json_of(&out.stdout)).contains(&DAMAGED));
    assert_eq!(
        stderr_lines(&out),
        [r#"{"warning":{"message":"1 item could not be decrypted and was left out"}}"#]
    );
    let out = world.run(&["item", "get", DAMAGED, "--json"]);
    assert_ne!(out.status.code(), Some(0));
    assert!(
        String::from_utf8_lossy(&out.stderr).contains("could not be decrypted"),
        "{:?}",
        stderr_lines(&out)
    );
    // The values of a blob never reach stderr.
    let secret = plain(&world.account, "totp_secret");
    for line in stderr_lines(&out) {
        assert!(
            !line.contains(&secret) && !line.contains("S3cret"),
            "{line}"
        );
    }
}

#[test]
fn an_agent_without_the_capability_is_told_apart_before_any_request() {
    let account = vectors::pbkdf2();
    let home = StateHome::new();
    home.seed_vector_account(&account);
    home.seed_snapshot(&mixed(&account));
    let dir = scratch();
    let (agent, seen) = fake_agent_scripted(
        &dir,
        "unlocked",
        &["totp", "uri-match", "encrypt"],
        OnDecrypt::Value,
        OnTotp::Code,
    );
    let out = tyr_stdin(
        &dir.join("agent.sock"),
        home.path(),
        &["--no-prompt", "--json", "item", "list"],
        &[],
        b"",
    );
    assert_eq!(out.status.code(), Some(12), "{:?}", stderr_lines(&out));
    assert_error(&out, "agent_version_mismatch");
    agent.join().unwrap();
    assert_eq!(*seen.lock().unwrap(), ["status"]);
}
