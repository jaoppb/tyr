//! `tyr item edit` through the real binary, the real agent in process and the mock server of
//! `item_create`. The cached objects carry custom fields, history and keys `tyr` does not model,
//! so that the request can be compared with them byte for byte. Synthetic values only
//! (`TM-LEAK-7`).

use std::fs;
use std::process::Output;

use serde_json::{Value, json};
use tyr_vault::SnapshotStore;
use tyr_vault_domain::RawCipher;

use crate::auth_login::mock::Reply;
use crate::auth_login::vectors::{self, Account};
use crate::harness::{
    FOLDER_ID, FakePinentry, LONG_LOCK_WAIT, SHORT_LOCK_WAIT, assert_error, assert_valid,
    blob_case, checksum, error_of, example, fake_agent_scripted, json_of, opened, plain, sealed,
    stderr_lines, tyr_stdin,
};
use crate::item_create::{Post, Seed, USER_ID, World};

const ID: &str = "20000001-4f50-4a61-8b72-93a4b5c6d7e8";
const KEYLESS_ID: &str = "20000002-4f50-4a61-8b72-93a4b5c6d7e8";
const OTHER_ID: &str = "20000009-4f50-4a61-8b72-93a4b5c6d7e8";
const REVISION: &str = "2026-01-15T10:30:00.123456Z";
const NEW_PASSWORD: &str = "synthetic-new-password-81f";
const NAME: &str = "Synthetic Renamed Item 55";
const TOTP: &str = "JBSWY3DPEHPK3PXP";

fn accounts() -> [Account; 2] {
    [vectors::pbkdf2(), vectors::argon2id()]
}

/// The cipherstring of the item field `name`, under the item key.
fn field(account: &Account, name: &str) -> String {
    account
        .item_fields
        .iter()
        .find(|f| f.0 == name)
        .unwrap()
        .1
        .clone()
}

/// A cipher object with everything `tyr` does not edit, as the server's text. The custom fields
/// keep their own spacing, so that byte identity is visible.
pub fn keyed(account: &Account) -> String {
    let custom = format!(
        r#"[ {{"name": "{n}", "value": "{n}", "type": 1, "linkedId": null, "later": {{"x": 1.50}}}} ]"#,
        n = field(account, "notes")
    );
    format!(
        concat!(
            r#"{{"object":"cipherDetails","id":"{id}","type":1,"organizationId":null,"#,
            r#""folderId":"{folder}","favorite":true,"reprompt":1,"revisionDate":"{rev}","#,
            r#""creationDate":"2025-01-01T00:00:00Z","deletedDate":null,"laterTop":"later-value","#,
            r#""data":"{{}}","key":"{key}","name":"{name}","notes":"{notes}","fields":{custom},"#,
            r#""passwordHistory":[{{"password":"{notes}","lastUsedDate":"2025-05-05T00:00:00Z"}}],"#,
            r#""login":{{"username":"{user}","password":"{password}","totp":"{totp}","#,
            r#""passwordRevisionDate":"2025-05-05T00:00:00Z","autofillOnPageLoad":true,"#,
            r#""uri":"{uri}","laterLogin":[1,2],"#,
            r#""uris":[{{"uri":"{uri}","match":0,"uriChecksum":"{sum}"}}]}}}}"#
        ),
        id = ID,
        folder = FOLDER_ID,
        rev = REVISION,
        key = account.wrapped_item_key,
        name = field(account, "name"),
        notes = field(account, "notes"),
        custom = custom,
        user = field(account, "username"),
        password = field(account, "password"),
        totp = field(account, "totp_secret"),
        uri = field(account, "uri"),
        sum = sealed(account, &checksum(&plain(account, "uri"))),
    )
}

/// An item with no item key, no password, no folder and no login keys but a username: the values
/// are under the user key.
fn keyless(account: &Account) -> Value {
    json!({"id": KEYLESS_ID, "type": 1, "key": null, "revisionDate": REVISION,
           "name": account.folder_cipher, "notes": null,
           "login": {"username": account.folder_cipher}})
}

/// `object` with `change` applied.
pub fn with(object: &str, change: impl FnOnce(&mut Value)) -> String {
    let mut value: Value = serde_json::from_str(object).unwrap();
    change(&mut value);
    value.to_string()
}

/// A world whose cache holds exactly `ciphers`.
pub fn world_of(account: Account, ciphers: &[String], posts: Vec<Post>, seed: &Seed) -> World {
    let world = World::build(account, posts, true, seed);
    put(&world, ciphers);
    world
}

pub fn put(world: &World, ciphers: &[String]) {
    let mut store = world.home.store();
    let mut snapshot = store.load().unwrap().unwrap();
    snapshot.ciphers = ciphers.iter().cloned().map(RawCipher::new).collect();
    store.save(&snapshot).unwrap();
}

fn world(account: Account) -> World {
    let cipher = keyed(&account);
    world_of(account, &[cipher], vec![Post::Echo], &Seed::default())
}

/// `item edit --no-prompt --json <ID>` with `args`.
fn edit(world: &World, id: &str, args: &[&str], stdin: &str) -> Output {
    let mut all = vec!["--no-prompt", "--json", "item", "edit", id];
    all.extend_from_slice(args);
    world.run_with(&all, stdin, &[])
}

fn ok(out: &Output, id: &str, changed: bool) {
    assert_eq!(out.status.code(), Some(0), "{:?}", stderr_lines(out));
    let document = json_of(&out.stdout);
    assert_valid("item_edit", &document);
    assert_eq!(document, json!({"id": id, "changed": changed}));
}

/// The bodies of the updates sent for `id`.
fn sent(world: &World, id: &str) -> Vec<String> {
    world
        .requests(&format!("/api/ciphers/{id}"))
        .into_iter()
        .map(|request| {
            assert_eq!(request.method, "PUT");
            String::from_utf8(request.body).unwrap()
        })
        .collect()
}

fn one_body(world: &World, id: &str) -> (String, Value) {
    let bodies = sent(world, id);
    assert_eq!(bodies.len(), 1, "exactly one update");
    let value = serde_json::from_str(&bodies[0]).unwrap();
    (bodies[0].clone(), value)
}

fn assert_refused(world: &World, out: &Output, code: &str, exit: i32, before: &str) {
    assert_error(out, code);
    assert_eq!(out.status.code(), Some(exit), "{:?}", stderr_lines(out));
    world.assert_untouched(before);
}

fn is_type_2(value: &Value) -> bool {
    value.as_str().is_some_and(|text| text.starts_with("2."))
}

#[test]
fn renaming_keeps_everything_else_as_the_server_sent_it() {
    for account in accounts() {
        let world = world(account);
        let stored = keyed(&world.account);
        ok(&edit(&world, ID, &["--set-name", NAME], ""), ID, true);
        let (text, body) = one_body(&world, ID);
        let cached: Value = serde_json::from_str(&stored).unwrap();

        // The keys of the table of section 21.4, and no other.
        let mut keys: Vec<&str> = body
            .as_object()
            .unwrap()
            .keys()
            .map(String::as_str)
            .collect();
        keys.sort_unstable();
        assert_eq!(
            keys,
            [
                "encryptedFor",
                "favorite",
                "fields",
                "folderId",
                "key",
                "lastKnownRevisionDate",
                "login",
                "name",
                "notes",
                "organizationId",
                "passwordHistory",
                "reprompt",
                "type"
            ]
        );
        assert_eq!(body["lastKnownRevisionDate"], REVISION);
        assert_eq!(body["encryptedFor"], USER_ID);
        assert!(is_type_2(&body["name"]) && body["name"] != cached["name"]);
        for key in [
            "key",
            "notes",
            "favorite",
            "reprompt",
            "folderId",
            "fields",
            "passwordHistory",
        ] {
            assert_eq!(body[key], cached[key], "{key}");
        }
        let mut login = cached["login"].clone();
        login.as_object_mut().unwrap().remove("uri");
        assert_eq!(
            body["login"], login,
            "unknown login keys go back, uri does not"
        );
        // Byte for byte, spacing included.
        let start = stored.find(r#""fields":"#).unwrap() + r#""fields":"#.len();
        let end = stored.find(r#","passwordHistory""#).unwrap();
        assert!(text.contains(&stored[start..end]));
        assert_eq!(world.get(ID)["name"], NAME);
    }
}

#[test]
fn each_field_is_set_and_read_back() {
    for account in accounts() {
        let world = world(account);
        let notes = "synthetic line one\nsynthetic line two";
        let out = edit(
            &world,
            ID,
            &[
                "--set-username",
                "synthetic-user-2",
                "--add-uri",
                "https://two.example.test",
                "--password-stdin",
                "--totp-stdin",
                "--notes-stdin",
            ],
            &format!("{NEW_PASSWORD}\n {TOTP} \n{notes}\n"),
        );
        ok(&out, ID, true);
        let got = world.get(ID);
        assert_eq!(got["username"], "synthetic-user-2");
        assert_eq!(got["password"], NEW_PASSWORD);
        assert_eq!(got["notes"], notes);
        assert_eq!(got["has_totp"], true);
        let (_, body) = one_body(&world, ID);
        let cached: Value = serde_json::from_str(&keyed(&world.account)).unwrap();
        let uris = body["login"]["uris"].as_array().unwrap();
        assert_eq!(uris.len(), 2);
        assert_eq!(
            uris[0], cached["login"]["uris"][0],
            "a stored URI is not touched"
        );
        assert!(is_type_2(&uris[1]["uri"]) && uris[1]["match"].is_null());
        let sent = |value: &Value| {
            opened(
                &world.account,
                &world.account.wrapped_item_key,
                value.as_str().unwrap(),
            )
        };
        assert_eq!(sent(&uris[1]["uri"]), "https://two.example.test");
        assert_eq!(
            sent(&uris[1]["uriChecksum"]),
            checksum("https://two.example.test")
        );
        assert_eq!(body["key"], cached["key"], "the item key is not re-wrapped");
    }
}

#[test]
fn the_folder_is_moved_and_removed() {
    let account = vectors::pbkdf2();
    let cipher = keyed(&account);
    let seed = Seed {
        second_folder: true,
        ..Seed::default()
    };
    let other = "f0000003-4f50-4a61-8b72-93a4b5c6d7e8";
    let world = world_of(account, &[cipher], vec![Post::Echo], &seed);
    ok(&edit(&world, ID, &["--set-folder", other], ""), ID, true);
    ok(&edit(&world, ID, &["--clear-folder"], ""), ID, true);
    let bodies: Vec<Value> = sent(&world, ID)
        .iter()
        .map(|body| serde_json::from_str(body).unwrap())
        .collect();
    assert_eq!(bodies[0]["folderId"], other);
    assert!(bodies[1]["folderId"].is_null());
    // The second edit used the revision date of the answer to the first.
    assert_eq!(bodies[1]["lastKnownRevisionDate"], "2026-02-01T00:00:00Z");
}

#[test]
fn every_clear_sends_null_and_clear_uris_with_add_uri_replaces_the_list() {
    let world = world(vectors::pbkdf2());
    let out = edit(
        &world,
        ID,
        &[
            "--clear-username",
            "--clear-password",
            "--clear-totp",
            "--clear-notes",
            "--clear-uris",
        ],
        "",
    );
    ok(&out, ID, true);
    let (_, body) = one_body(&world, ID);
    for key in ["username", "password", "totp"] {
        assert!(body["login"][key].is_null(), "{key}");
    }
    assert!(body["notes"].is_null());
    assert_eq!(body["login"]["uris"], json!([]));
    let got = world.get(ID);
    assert!(got["password"].is_null() && got["username"].is_null() && got["notes"].is_null());

    let out = edit(
        &world,
        ID,
        &["--clear-uris", "--add-uri", "https://only.example.test"],
        "",
    );
    ok(&out, ID, true);
    assert_eq!(world.get(ID)["uris"].as_array().unwrap().len(), 1);
}

#[test]
fn a_password_change_moves_the_old_cipherstring_into_the_history() {
    let account = vectors::pbkdf2();
    let old = field(&account, "password");
    let entry = |n: usize| json!({"password": field(&account, "notes"), "lastUsedDate": format!("2025-0{n}-01T00:00:00Z")});
    let full = with(&keyed(&account), |v| {
        v["passwordHistory"] = (1..=5).map(entry).collect();
    });
    let history: Value = serde_json::from_str(&full).unwrap();
    let world = world_of(account, &[full], vec![Post::Echo], &Seed::default());
    let out = edit(
        &world,
        ID,
        &["--password-stdin"],
        &format!("{NEW_PASSWORD}\n"),
    );
    ok(&out, ID, true);
    let (_, body) = one_body(&world, ID);
    let list = body["passwordHistory"].as_array().unwrap();
    assert_eq!(list.len(), 5, "capped");
    assert_eq!(list[0]["password"], old, "newest first, byte for byte");
    assert_eq!(
        list[1..],
        history["passwordHistory"].as_array().unwrap()[..4]
    );
    let when = list[0]["lastUsedDate"].as_str().unwrap();
    assert!(when.ends_with('Z') && when > "2026-01-01", "{when}");
    assert_eq!(body["login"]["passwordRevisionDate"], when);
}

#[test]
fn a_password_equal_to_the_stored_one_changes_nothing() {
    let account = vectors::pbkdf2();
    let stored = plain(&account, "password");
    let world = world(account);
    let before = world.cache_text();
    let out = edit(&world, ID, &["--password-stdin"], &format!("{stored}\n"));
    ok(&out, ID, false);
    world.assert_untouched(&before);
    let human = world.run_with(
        &["--no-prompt", "item", "edit", ID, "--password-stdin"],
        &format!("{stored}\n"),
        &[],
    );
    assert_eq!(
        String::from_utf8(human.stdout).unwrap(),
        format!("unchanged {ID}\n")
    );

    // With another edit the request is sent, and the password, history and date are untouched.
    let out = edit(
        &world,
        ID,
        &["--password-stdin", "--set-name", NAME],
        &format!("{stored}\n"),
    );
    ok(&out, ID, true);
    let (_, body) = one_body(&world, ID);
    let cached: Value = serde_json::from_str(&keyed(&world.account)).unwrap();
    assert_eq!(body["passwordHistory"], cached["passwordHistory"]);
    for key in ["password", "passwordRevisionDate"] {
        assert_eq!(body["login"][key], cached["login"][key], "{key}");
    }
}

#[test]
fn a_keyless_item_stays_keyless_and_its_first_password_has_no_history() {
    for account in accounts() {
        let cipher = keyless(&account).to_string();
        let world = world_of(account, &[cipher], vec![Post::Echo], &Seed::default());
        let out = edit(
            &world,
            KEYLESS_ID,
            &["--password-stdin"],
            &format!("{NEW_PASSWORD}\n"),
        );
        ok(&out, KEYLESS_ID, true);
        let (_, body) = one_body(&world, KEYLESS_ID);
        assert!(body["key"].is_null());
        assert!(body.get("passwordHistory").is_none(), "nothing to remember");
        assert!(body["login"]["passwordRevisionDate"].is_string());
        // `item get` decrypts it under the user key.
        assert_eq!(world.get(KEYLESS_ID)["password"], NEW_PASSWORD);
    }
}

#[test]
fn clearing_a_password_that_is_not_there_sends_and_records_nothing() {
    let account = vectors::pbkdf2();
    let cipher = keyless(&account).to_string();
    let world = world_of(account, &[cipher], vec![Post::Echo], &Seed::default());
    ok(
        &edit(&world, KEYLESS_ID, &["--clear-password"], ""),
        KEYLESS_ID,
        true,
    );
    let (_, body) = one_body(&world, KEYLESS_ID);
    assert!(body.get("passwordHistory").is_none());
    assert!(body["login"].get("passwordRevisionDate").is_none());
}

#[test]
fn generate_and_a_totp_secret_the_agent_refuses() {
    let world = world(vectors::pbkdf2());
    let out = edit(&world, ID, &["--generate"], "");
    ok(&out, ID, true);
    let generated = world.get(ID)["password"].as_str().unwrap().to_owned();
    assert_eq!(generated.len(), 20);
    assert!(!String::from_utf8_lossy(&out.stdout).contains(&generated));

    let before = world.cache_text();
    let out = edit(
        &world,
        ID,
        &["--totp-stdin"],
        "otpauth://hotp/x?secret=JBSWY3DPEHPK3PXP\n",
    );
    assert_error(&out, "totp_unsupported");
    assert_eq!(out.status.code(), Some(15));
    assert_eq!(sent(&world, ID).len(), 1, "nothing more was sent");
    assert_eq!(world.cache_text(), before);
}

#[test]
fn a_secret_that_cannot_be_had_sends_nothing() {
    let world = world(vectors::pbkdf2());
    let before = world.cache_text();
    // A prompt flag with --no-prompt.
    for flag in ["--password", "--totp", "--notes"] {
        assert_refused(
            &world,
            &edit(&world, ID, &[flag], ""),
            "prompt_required",
            10,
            &before,
        );
    }
    // End of input before a wanted line.
    let out = edit(&world, ID, &["--password-stdin", "--totp-stdin"], "one\n");
    assert_refused(&world, &out, "prompt_required", 10, &before);
    // An empty secret.
    let out = edit(&world, ID, &["--password-stdin"], "\n");
    assert_refused(&world, &out, "usage", 2, &before);
}

#[test]
fn the_prompt_is_pinentry_and_a_cancel_is_130() {
    let world = world(vectors::pbkdf2());
    let before = world.cache_text();
    let pinentry = FakePinentry::new();
    pinentry.answer(1, "CANCEL");
    let config = pinentry.config_home();
    let env = [("XDG_CONFIG_HOME", config.as_str())];
    let out = world.run_with(&["--json", "item", "edit", ID, "--password"], "", &env);
    assert_refused(&world, &out, "cancelled", 130, &before);

    let pinentry = FakePinentry::new();
    pinentry.answer(1, NEW_PASSWORD);
    let config = pinentry.config_home();
    let env = [("XDG_CONFIG_HOME", config.as_str())];
    ok(
        &world.run_with(&["--json", "item", "edit", ID, "--password"], "", &env),
        ID,
        true,
    );
    assert_eq!(world.get(ID)["password"], NEW_PASSWORD);
}

/// The stored objects `tyr` does not edit, and the code each is refused with by ID.
fn refused(account: &Account) -> Vec<(&'static str, String)> {
    let base = keyed(account);
    vec![
        (
            "organization_item",
            with(&base, |v| v["organizationId"] = json!(OTHER_ID)),
        ),
        ("not_a_login", with(&base, |v| v["type"] = json!(2))),
        (
            "unreadable_format",
            with(&base, |v| v["data"] = json!(r#"{"format_version":1}"#)),
        ),
        (
            "item_trashed",
            with(&base, |v| v["deletedDate"] = json!("2026-01-20T00:00:00Z")),
        ),
        (
            "unsupported_encryption",
            with(&base, |v| {
                v["laterDeep"] =
                    json!([{"x": format!("0.{}|{}", "A".repeat(22) + "==", "B".repeat(24))}]);
            }),
        ),
    ]
}

#[test]
fn an_item_tyr_does_not_edit_is_refused_by_id_and_is_no_match_by_name() {
    let account = vectors::pbkdf2();
    let name = plain(&account, "name");
    for (code, cipher) in refused(&account) {
        let world = world_of(
            vectors::pbkdf2(),
            &[cipher],
            vec![Post::Echo],
            &Seed::default(),
        );
        let before = world.cache_text();
        // Before the prompt: the command asks nothing. And before the narrowing flags.
        let out = edit(&world, ID, &["--password-stdin"], "");
        assert_refused(&world, &out, code, 19, &before);
        let out = edit(
            &world,
            ID,
            &["--username", "nobody", "--set-name", NAME],
            "",
        );
        assert_refused(&world, &out, code, 19, &before);
        let out = edit(&world, &name, &["--set-name", NAME], "");
        assert_refused(&world, &out, "no_match", 8, &before);
        assert!(!stderr_lines(&out).join("\n").contains(&name));
    }
}

#[test]
fn an_item_is_selected_as_item_get_selects_it() {
    let account = vectors::pbkdf2();
    let name = plain(&account, "name");
    let username = plain(&account, "username");
    let first = keyed(&account);
    let second = with(&first, |v| {
        v["id"] = json!(OTHER_ID);
        v["folderId"] = Value::Null;
    });
    let world = world_of(
        account,
        &[first, second],
        vec![Post::Echo],
        &Seed::default(),
    );
    let before = world.cache_text();

    let out = edit(&world, &name, &["--set-name", NAME], "");
    assert_refused(&world, &out, "ambiguous_match", 9, &before);
    assert_eq!(
        error_of(&out)["error"]["candidates"]
            .as_array()
            .unwrap()
            .len(),
        2
    );
    let out = edit(&world, "no such item", &["--set-name", NAME], "");
    assert_refused(&world, &out, "no_match", 8, &before);
    let out = edit(
        &world,
        "30000000-4f50-4a61-8b72-93a4b5c6d7e8",
        &["--set-name", NAME],
        "",
    );
    assert_refused(&world, &out, "no_match", 8, &before);
    assert!(
        error_of(&out)["error"]["message"]
            .as_str()
            .unwrap()
            .contains("tyr vault sync")
    );
    let out = edit(
        &world,
        ID,
        &["--username", "nobody", "--set-name", NAME],
        "",
    );
    assert_refused(&world, &out, "no_match", 8, &before);
    for folder in ["no such folder", "30000000-4f50-4a61-8b72-93a4b5c6d7e8"] {
        let out = edit(
            &world,
            ID,
            &["--set-folder", folder, "--password-stdin"],
            "",
        );
        assert_refused(&world, &out, "no_match", 8, &before);
    }
    // Narrowed to the one in the folder.
    let out = edit(
        &world,
        &name,
        &[
            "--folder",
            FOLDER_ID,
            "--username",
            &username,
            "--set-name",
            NAME,
        ],
        "",
    );
    ok(&out, ID, true);
}

#[test]
fn the_document_sets_clears_and_replaces() {
    let world = world(vectors::pbkdf2());
    let document = json!({"name": NAME, "username": null, "password": NEW_PASSWORD,
        "totp": null, "uris": null,
        "add_uris": [{"uri": "https://doc.example.test", "match": "host"}]});
    let out = edit(&world, ID, &["--stdin-json"], &document.to_string());
    ok(&out, ID, true);
    let (_, body) = one_body(&world, ID);
    assert!(body["login"]["username"].is_null() && body["login"]["totp"].is_null());
    assert_eq!(body["login"]["uris"].as_array().unwrap().len(), 1);
    assert_eq!(body["login"]["uris"][0]["match"], 1);
    assert_eq!(world.get(ID)["password"], NEW_PASSWORD);

    for name in ["item-edit-set", "item-edit-clear", "item-edit-replace-uris"] {
        let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../../docs/architecture/cli-input-examples")
            .join(format!("{name}.json"));
        let mut document: Value = json_of(&fs::read(path).unwrap());
        // The example's folder is not in this cache.
        document.as_object_mut().unwrap().remove("folder");
        let out = edit(&world, ID, &["--stdin-json"], &document.to_string());
        assert_eq!(
            out.status.code(),
            Some(0),
            "{name}: {:?}",
            stderr_lines(&out)
        );
    }
}

#[test]
fn a_usage_error_sends_nothing() {
    let world = world(vectors::pbkdf2());
    let before = world.cache_text();
    let cases: [&[&str]; 10] = [
        &[],
        &["--set-name", ""],
        &["--add-uri", ""],
        &["--clear-username", "--set-username", "u"],
        &["--clear-password", "--generate"],
        &["--clear-totp", "--totp-stdin"],
        &["--clear-notes", "--notes"],
        &["--clear-folder", "--set-folder", "f"],
        &["--stdin-json", "--clear-uris"],
        &["--password", "--password-stdin"],
    ];
    for args in cases {
        assert_refused(&world, &edit(&world, ID, args, ""), "usage", 2, &before);
    }
    for document in [
        "{}",
        r#"{"name": null}"#,
        r#"{"uris": []}"#,
        r#"{"password": null, "generate": true}"#,
        r#"{"name": "a", "name": "b"}"#,
        r#"{"favorite": true}"#,
        r#"{"password": ""}"#,
    ] {
        let out = edit(&world, ID, &["--stdin-json"], document);
        assert_refused(&world, &out, "usage", 2, &before);
    }
}

#[test]
fn a_rejected_update_syncs_and_is_not_repeated_and_an_unknown_outcome_touches_nothing() {
    let account = vectors::pbkdf2();
    let reply = Reply::json(400, r#"{"message":"synthetic out of date"}"#);
    let world = world_of(
        account,
        &[keyed(&vectors::pbkdf2())],
        vec![Post::Fixed(reply)],
        &Seed::default(),
    );
    let out = edit(&world, ID, &["--set-name", NAME], "");
    assert_error(&out, "write_rejected");
    assert_eq!(out.status.code(), Some(20));
    assert_eq!(sent(&world, ID).len(), 1);
    assert_eq!(world.requests("/api/sync").len(), 1);

    let world = world_of(
        vectors::pbkdf2(),
        &[keyed(&vectors::pbkdf2())],
        vec![Post::Fixed(Reply::json(500, "{}"))],
        &Seed::default(),
    );
    let before = world.cache_text();
    let out = edit(&world, ID, &["--set-name", NAME], "");
    assert_error(&out, "outcome_unknown");
    assert_eq!(out.status.code(), Some(21));
    assert_eq!(sent(&world, ID).len(), 1);
    assert!(world.requests("/api/sync").is_empty());
    assert_eq!(world.cache_text(), before);
}

#[test]
fn an_agent_that_cannot_compare_is_exit_12_only_when_a_stored_password_is_replaced() {
    let account = vectors::pbkdf2();
    let world = world(account);
    let dir = crate::harness::scratch();
    let (_agent, seen) = fake_agent_scripted(
        &dir,
        "unlocked",
        &["encrypt"],
        crate::harness::OnDecrypt::Value,
        crate::harness::OnTotp::Close,
    );
    let out = tyr_stdin(
        &dir.join("agent.sock"),
        world.home.path(),
        &[
            "--no-prompt",
            "--json",
            "item",
            "edit",
            ID,
            "--password-stdin",
        ],
        &[],
        format!("{NEW_PASSWORD}\n").as_bytes(),
    );
    assert_error(&out, "agent_version_mismatch");
    assert!(!seen.lock().unwrap().iter().any(|kind| kind == "encrypt"));
    assert_eq!(sent(&world, ID), Vec::<String>::new());
}

/// `item edit` asking the password through the fake pinentry, on another thread.
fn prompting(world: &World, config: &str, args: &[&str]) -> std::thread::JoinHandle<Output> {
    let sock = world.agent.sock();
    let home = world.home.path().to_owned();
    let config = config.to_owned();
    let args: Vec<String> = ["--json", "item", "edit"]
        .into_iter()
        .chain(args.iter().copied())
        .chain(["--password"])
        .map(str::to_owned)
        .collect();
    std::thread::spawn(move || {
        let all: Vec<&str> = args.iter().map(String::as_str).collect();
        let mut env: Vec<(&str, &str)> = vec![("XDG_CONFIG_HOME", &config)];
        env.extend_from_slice(&LONG_LOCK_WAIT);
        tyr_stdin(&sock, &home, &all, &env, b"")
    })
}

/// Run an edit, do `meanwhile` while its password prompt is open, then type the password.
fn spanning(world: &World, args: &[&str], meanwhile: impl FnOnce()) -> Output {
    let pinentry = FakePinentry::new();
    let fifo = pinentry.answer_when_written(1);
    let run = prompting(world, &pinentry.config_home(), args);
    pinentry.wait_for_prompt(1);
    drop(
        world
            .home
            .store()
            .lock(std::time::Duration::from_millis(300))
            .expect("no lock is held while the prompt is open"),
    );
    meanwhile();
    let mut pipe = fs::OpenOptions::new().write(true).open(&fifo).unwrap();
    std::io::Write::write_all(&mut pipe, format!("{NEW_PASSWORD}\n").as_bytes()).unwrap();
    drop(pipe);
    run.join().unwrap()
}

#[test]
fn a_prompt_that_spans_another_login_sends_nothing() {
    let world = world(vectors::pbkdf2());
    let out = spanning(&world, &[ID], || {
        world
            .home
            .seed_vector_account_on(&vectors::argon2id(), &world.mock.http_url());
    });
    assert_error(&out, "not_logged_in");
    assert_eq!(sent(&world, ID), Vec::<String>::new());
}

#[test]
fn the_item_is_resolved_again_under_the_lock() {
    // Changed meanwhile: edited from its new object.
    let account = vectors::pbkdf2();
    let changed = with(&keyed(&account), |v| {
        v["revisionDate"] = json!("2026-03-03T00:00:00Z");
    });
    let world = world(account);
    let out = spanning(&world, &[ID], || {
        put(&world, std::slice::from_ref(&changed));
    });
    ok(&out, ID, true);
    assert_eq!(
        one_body(&world, ID).1["lastKnownRevisionDate"],
        "2026-03-03T00:00:00Z"
    );

    // Left the candidates meanwhile: no match.
    let account = vectors::pbkdf2();
    let name = plain(&account, "name");
    let world = self::world(account);
    let out = spanning(&world, &[&name], || put(&world, &[]));
    assert_error(&out, "no_match");
    assert_eq!(sent(&world, ID), Vec::<String>::new());
}

#[test]
fn a_held_lock_is_state_busy_and_typed_values_never_reach_the_output_or_the_log() {
    let world = world(vectors::pbkdf2());
    let held = world
        .home
        .store()
        .lock(std::time::Duration::from_millis(300))
        .unwrap();
    let out = world.run_with(
        &[
            "--no-prompt",
            "--json",
            "item",
            "edit",
            ID,
            "--set-name",
            NAME,
        ],
        "",
        &SHORT_LOCK_WAIT,
    );
    assert_error(&out, "state_busy");
    assert_eq!(sent(&world, ID), Vec::<String>::new());
    drop(held);

    let out = world.run_with(
        &[
            "--no-prompt",
            "item",
            "edit",
            ID,
            "--set-name",
            NAME,
            "--password-stdin",
        ],
        &format!("{NEW_PASSWORD}\n"),
        &[("TYR_LOG", "trace")],
    );
    assert_eq!(out.status.code(), Some(0), "{:?}", stderr_lines(&out));
    assert_eq!(
        String::from_utf8(out.stdout).unwrap(),
        format!("edited {ID}\n")
    );
    let log = String::from_utf8(out.stderr).unwrap();
    let (_, body) = one_body(&world, ID);
    for secret in [
        NAME,
        NEW_PASSWORD,
        body["name"].as_str().unwrap(),
        body["login"]["password"].as_str().unwrap(),
    ] {
        assert!(!log.contains(secret));
    }
    assert_eq!(example("item-edit")["changed"], true);
}

#[test]
fn an_item_is_selected_by_url_and_a_folder_by_name() {
    let account = vectors::pbkdf2();
    let url = plain(&account, "uri");
    let folder = account.folder_plain.clone();
    let world = world(account);
    let url = if url.contains("://") {
        url
    } else {
        format!("https://{url}")
    };
    let out = edit(&world, &url, &["--set-folder", &folder], "");
    ok(&out, ID, true);
    assert_eq!(one_body(&world, ID).1["folderId"], FOLDER_ID);
}

#[test]
fn a_folder_name_two_folders_have_is_ambiguous_and_sends_nothing() {
    let account = vectors::pbkdf2();
    let name = account.folder_plain.clone();
    let cipher = keyed(&account);
    let seed = Seed {
        second_folder: true,
        ..Seed::default()
    };
    let world = world_of(account, &[cipher], vec![Post::Echo], &seed);
    let before = world.cache_text();
    let out = edit(&world, ID, &["--set-folder", &name, "--password-stdin"], "");
    assert_refused(&world, &out, "ambiguous_match", 9, &before);
}

#[cfg(target_os = "linux")]
#[test]
fn item_edit_never_opens_the_picker_and_never_matches_fuzzily() {
    use crate::terminal::{MENU, PICKER_AND_FUZZY, config_home, tyr_on_terminal};

    let account = vectors::pbkdf2();
    let name = plain(&account, "name");
    let text: String = name.to_lowercase().chars().step_by(2).collect();
    let first = keyed(&account);
    let second = with(&first, |v| {
        v["id"] = json!(OTHER_ID);
        v["folderId"] = Value::Null;
    });
    let world = world_of(
        account,
        &[first, second],
        vec![Post::Echo],
        &Seed::default(),
    );
    let before = world.cache_text();
    let config = config_home(PICKER_AND_FUZZY);
    let run = |args: &[&str]| {
        tyr_on_terminal(&world.agent.sock(), world.home.path(), &config, args, b"\r")
    };
    // The control: the same terminal and configuration do open it for a read.
    let (_, screen) = run(&["item", "get", &name, "--field", "id"]);
    assert!(screen.contains(MENU));

    for (item, exit) in [(name.as_str(), 9), (text.as_str(), 8)] {
        let (out, screen) = run(&["item", "edit", item, "--set-name", NAME]);
        assert_eq!(out.status.code(), Some(exit), "{:?}", stderr_lines(&out));
        assert!(!screen.contains(MENU), "{screen:?}");
        world.assert_untouched(&before);
    }
}

/// A blob cipher `tyr` reads, as the server sends it, holding the blob of `case`.
fn blob_cipher(case: &str) -> String {
    let inputs = blob_case(case)["inputs"].clone();
    let data = json!({"format_version": 1, "wrapped_cek": inputs["wrapped_cek"],
                      "envelope": inputs["envelope"]});
    json!({"object": "cipherDetails", "id": ID, "type": 1, "organizationId": null,
           "deletedDate": null, "revisionDate": REVISION, "key": inputs["item_key"],
           "name": null, "notes": null, "login": null, "data": data.to_string()})
    .to_string()
}

/// `tyr` never writes a blob cipher (`bitwarden-contracts.md` section 22.5): every edit of one it
/// reads is refused before any prompt and any request, by ID, by name and by URL.
#[test]
fn an_edit_of_a_blob_item_is_read_only_and_sends_nothing() {
    let case = "blob_login_item_key_pbkdf2";
    let content = blob_case(case)["expected"]["content"].clone();
    let name = content["name"].as_str().unwrap().to_owned();
    let uri = content["uris"][0]["uri"].as_str().unwrap().to_owned();
    let world = world_of(
        vectors::pbkdf2(),
        &[blob_cipher(case)],
        vec![Post::Echo],
        &Seed::default(),
    );
    let before = world.cache_text();
    for (target, args) in [
        (ID, vec!["--set-name", NAME]),
        (ID, vec!["--password"]),
        (ID, vec!["--set-folder", FOLDER_ID]),
        (name.as_str(), vec!["--set-name", NAME]),
        (uri.as_str(), vec!["--set-name", NAME]),
    ] {
        let out = edit(&world, target, &args, "");
        assert_refused(&world, &out, "read_only_format", 19, &before);
        assert_eq!(error_of(&out), example("error-exit-19-read_only_format"));
    }
}

const SUMMED: &str = "https://summed.example.test";
const BARE: &str = "https://bare.example.test";
const WRONG: &str = "https://wrong.example.test";

/// `keyed` with these entries in `login.uris`.
fn with_uris(account: &Account, uris: &Value) -> String {
    with(&keyed(account), |cipher| {
        cipher["login"]["uris"] = uris.clone();
    })
}

/// An entry of `uri` with the checksum `of`, when there is one.
pub fn entry(account: &Account, uri: &str, of: Option<&str>) -> Value {
    let mut entry = json!({"uri": sealed(account, uri), "match": 3, "later": "kept"});
    if let Some(of) = of {
        entry["uriChecksum"] = json!(sealed(account, &checksum(of)));
    }
    entry
}

/// The three kinds of stored entry: a right checksum, none, a wrong one.
fn three(account: &Account) -> Value {
    json!([
        entry(account, SUMMED, Some(SUMMED)),
        entry(account, BARE, None),
        entry(account, WRONG, Some("https://other.example.test")),
    ])
}

fn world_with(account: Account, uris: &Value) -> World {
    let cipher = with_uris(&account, uris);
    world_of(account, &[cipher], vec![Post::Echo], &Seed::default())
}

#[test]
fn an_edit_adds_only_the_missing_checksum_and_warns_about_the_wrong_one() {
    for account in accounts() {
        let uris = three(&account);
        let world = world_with(account, &uris);
        let out = edit(&world, ID, &["--set-name", NAME], "");
        ok(&out, ID, true);
        let warnings = stderr_lines(&out);
        assert_eq!(warnings.len(), 1, "{warnings:?}");
        assert!(warnings[0].contains("left as stored: 1."), "{warnings:?}");

        let (text, body) = one_body(&world, ID);
        let sent = body["login"]["uris"].as_array().unwrap();
        // The right one and the wrong one go back as they were.
        for at in [0, 2] {
            assert!(text.contains(&uris[at].to_string()), "entry {at}");
        }
        let mut bare = sent[1].clone();
        let added = bare.as_object_mut().unwrap().remove("uriChecksum").unwrap();
        assert_eq!(bare, uris[1], "nothing else of the entry changes");
        let key = &world.account.wrapped_item_key;
        assert_eq!(
            opened(&world.account, key, added.as_str().unwrap()),
            checksum(BARE)
        );
    }
}

#[test]
fn the_same_password_is_still_sent_while_a_checksum_is_missing_and_not_after() {
    let account = vectors::pbkdf2();
    let current = plain(&account, "password");
    let uris = json!([entry(&account, BARE, None)]);
    let world = world_with(account, &uris);
    let stdin = format!("{current}\n");
    ok(&edit(&world, ID, &["--password-stdin"], &stdin), ID, true);
    let (_, body) = one_body(&world, ID);
    assert!(is_type_2(&body["login"]["uris"][0]["uriChecksum"]));
    // The password is the stored one: no history entry and no new date.
    let cached: Value = serde_json::from_str(&keyed(&world.account)).unwrap();
    assert_eq!(body["login"]["password"], cached["login"]["password"]);
    assert_eq!(body["passwordHistory"], cached["passwordHistory"]);
    ok(&edit(&world, ID, &["--password-stdin"], &stdin), ID, false);
    assert_eq!(sent(&world, ID).len(), 1, "nothing more was sent");
}

#[test]
fn a_uri_that_cannot_be_decrypted_is_left_and_warned_about_and_clear_uris_looks_at_none() {
    let account = vectors::pbkdf2();
    // A cipherstring under the user key in an item with its own key.
    let uris = json!([{"uri": account.folder_cipher, "match": null}]);
    let world = world_with(account, &uris);
    let out = edit(&world, ID, &["--set-name", NAME], "");
    ok(&out, ID, true);
    assert_eq!(stderr_lines(&out).len(), 1);
    let (text, _) = one_body(&world, ID);
    assert!(text.contains(&uris[0].to_string()));

    let out = edit(&world, ID, &["--clear-uris"], "");
    ok(&out, ID, true);
    assert_eq!(stderr_lines(&out), [] as [String; 0]);
}
