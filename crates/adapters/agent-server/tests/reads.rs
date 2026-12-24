//! `item-list`, `item-get`, `item-totp` and `folder-list` over a real socket, with a cache built
//! from the cipherstrings of `vectors.json`, an injected wall clock and tokio's paused clock for
//! the idle timer (`ipc-contract.md` sections 4.1, 6.12 to 6.16 and 8.4). Synthetic values only
//! (`TM-LEAK-7`).

mod common;

use std::time::Duration;

use base64ct::{Base64, Encoding};
use common::{Client, Running, b64, keyring_at, start_with, unlocked, vectors};
use serde_json::{Value, json};
use tokio::time::advance;
use tyr_cipherstring::CipherString;
use tyr_vault_domain::{Content, Fields, Folder, FolderId, ItemId, LoginItem, RevisionDate};
use vectors::totp;

const NOW: u64 = 1_700_000_000;
const TIMEOUT: u64 = 100;

fn field<'a>(account: &'a vectors::Account, name: &str) -> &'a str {
    &account
        .item_fields
        .iter()
        .find(|field| field.0 == name)
        .expect("the field")
        .1
}

fn plain_name(account: &vectors::Account) -> String {
    let field = account.item_fields.iter().find(|field| field.0 == "name");
    field.expect("the name").2.clone()
}

fn cipher(text: &str) -> CipherString {
    text.parse().unwrap()
}

fn id(n: usize) -> String {
    format!("{n:08x}-4f50-4a61-8b72-93a4b5c6d7e8")
}

fn date() -> RevisionDate {
    RevisionDate::parse("2026-01-15T10:30:00Z").unwrap()
}

/// Item `n` with the name of the vector under its item key, and `totp` as its secret.
fn keyed(account: &vectors::Account, n: usize, totp: Option<&str>) -> LoginItem {
    LoginItem {
        id: ItemId::parse(&id(n)).unwrap(),
        folder_id: None,
        revision_date: date(),
        item_key: Some(cipher(&account.wrapped_item_key)),
        content: Content::Fields(Fields {
            name: cipher(field(account, "name")),
            notes: None,
            username: None,
            password: None,
            totp: totp.map(cipher),
            uris: Vec::new(),
        }),
    }
}

/// Item `n` under the user key, named as the folder of the vector.
fn under_user_key(account: &vectors::Account, n: usize, totp: &str) -> LoginItem {
    let mut item = keyed(account, n, None);
    item.item_key = None;
    item.content = Content::Fields(Fields {
        name: cipher(&account.folder_cipher),
        notes: None,
        username: None,
        password: None,
        totp: Some(cipher(totp)),
        uris: Vec::new(),
    });
    item
}

fn cache(running: &Running, folders: Vec<Folder>, items: Vec<LoginItem>) {
    *running.vault.lock().unwrap() = Some((folders, items));
    running.probe.forget_state();
}

fn totp_of(n: usize) -> String {
    json!({"id": 7, "type": "item-totp", "selector": {"item": id(n), "default_match": 0}})
        .to_string()
}

const fn list() -> &'static str {
    r#"{"id": 13, "type": "item-list"}"#
}

fn code(answer: &Value) -> (String, u64, u64) {
    let ok = &answer["ok"];
    let code = Base64::decode_vec(ok["code"].as_str().unwrap()).unwrap();
    (
        String::from_utf8(code).unwrap(),
        ok["period"].as_u64().unwrap(),
        ok["remaining_secs"].as_u64().unwrap(),
    )
}

#[tokio::test]
async fn the_known_codes_come_back_for_item_key_and_user_key_secrets() {
    let account = vectors::pbkdf2();
    let running = start_with(keyring_at(900, Some(NOW))).await;
    let mut client = unlocked(&running, &account).await;
    cache(
        &running,
        Vec::new(),
        vec![
            keyed(&account, 1, Some(field(&account, "totp_secret"))),
            under_user_key(&account, 2, totp::PBKDF2_USER_KEY),
            keyed(&account, 3, Some(totp::PBKDF2_SHA256)),
            keyed(&account, 4, Some(totp::PBKDF2_SHA512)),
            keyed(&account, 5, Some(totp::PBKDF2_STEAM)),
        ],
    );
    for (n, expected, period, remaining) in [
        (1, "324550", 30, 10),
        (2, "324550", 30, 10),
        (3, "71205722", 60, 40),
        (4, "4045688", 30, 10),
        (5, "2KM2P", 30, 10),
    ] {
        let answer = client.ask(&totp_of(n)).await;
        assert_eq!(
            code(&answer),
            (expected.to_owned(), period, remaining),
            "{n}"
        );
    }
    drop(client);
    running.finish().await;
}

#[tokio::test]
async fn each_failure_of_a_code_has_its_code_and_detail() {
    let account = vectors::pbkdf2();
    let running = start_with(keyring_at(900, Some(NOW))).await;
    let mut client = unlocked(&running, &account).await;
    cache(
        &running,
        Vec::new(),
        vec![
            keyed(&account, 1, None),
            keyed(&account, 2, Some(totp::PBKDF2_HOTP)),
            // A secret of the user key under the item key does not decrypt.
            keyed(&account, 3, Some(totp::PBKDF2_USER_KEY)),
        ],
    );
    for (n, code, detail) in [
        (1, "field_absent", Value::Null),
        (2, "totp_unsupported", Value::Null),
        (3, "internal", json!("item_undecryptable")),
        (9, "no_match", Value::Null),
    ] {
        let answer = client.ask(&totp_of(n)).await;
        assert_eq!(answer["error"]["code"], code, "{answer}");
        assert_eq!(answer["error"]["detail"], detail, "{answer}");
        assert_eq!(
            answer["error"]["skipped"],
            json!({"items": 0, "folders": 0, "uris": 0})
        );
    }
    drop(client);
    running.finish().await;

    let running = start_with(keyring_at(900, None)).await;
    let mut client = unlocked(&running, &account).await;
    cache(
        &running,
        Vec::new(),
        vec![keyed(&account, 1, Some(field(&account, "totp_secret")))],
    );
    assert_eq!(client.ask(&totp_of(1)).await["error"]["code"], "internal");
    drop(client);
    running.finish().await;
}

#[tokio::test]
async fn the_cache_is_checked_before_the_key_and_the_key_also_with_nothing_to_decrypt() {
    let account = vectors::pbkdf2();
    let running = start_with(keyring_at(900, Some(NOW))).await;
    let mut client = Client::greeted(&running.sock).await;
    let folders = r#"{"id": 1, "type": "folder-list"}"#;
    assert_eq!(client.ask(folders).await["error"]["code"], "not_logged_in");
    running.seed(
        &account,
        common::kdf_params(account.kdf),
        &account.protected_key,
    );
    assert_eq!(client.ask(folders).await["error"]["code"], "not_synced");
    cache(&running, Vec::new(), Vec::new());
    let locked = client.ask(folders).await;
    assert_eq!(locked["error"]["code"], "locked");
    // The stamp the unlock needs comes with the refusal.
    assert_eq!(
        locked["error"]["stamp"].as_str(),
        client.stamp().await.as_deref()
    );
    drop(client);
    running.finish().await;
}

/// Let the watcher and the connection tasks run after the clock moved.
async fn pass(secs: u64) {
    advance(Duration::from_secs(secs)).await;
    for _ in 0..10 {
        tokio::task::yield_now().await;
    }
}

fn folder(account: &vectors::Account) -> Folder {
    Folder {
        id: FolderId::parse(&id(0xf)).unwrap(),
        name: cipher(&account.folder_cipher),
        revision_date: date(),
    }
}

#[tokio::test(start_paused = true)]
async fn every_read_answered_ok_restarts_the_timer_and_a_refused_one_does_not() {
    let account = vectors::pbkdf2();
    for request in [
        list().to_owned(),
        r#"{"id": 1, "type": "folder-list"}"#.to_owned(),
        totp_of(1),
        json!({"id": 1, "type": "item-get", "view": "field", "field": "id",
            "selector": {"item": id(1), "default_match": 0}})
        .to_string(),
    ] {
        let running = start_with(keyring_at(TIMEOUT, Some(NOW))).await;
        let mut client = unlocked(&running, &account).await;
        cache(
            &running,
            vec![folder(&account)],
            vec![keyed(&account, 1, Some(field(&account, "totp_secret")))],
        );
        pass(60).await;
        assert!(client.ask(&request).await["ok"].is_object(), "{request}");
        pass(60).await; // t = 120: past the first deadline
        assert!(running.probe.holds_key(), "{request}");
        pass(10).await; // t = 130
        let refused = client.ask(&totp_of(9)).await;
        assert_eq!(refused["error"]["code"], "no_match");
        pass(29).await; // t = 159
        assert!(running.probe.holds_key(), "{request}");
        pass(1).await; // t = 160 = 60 + 100
        assert!(!running.probe.holds_key(), "{request}");
        drop(client);
        running.finish().await;
    }
}

#[tokio::test]
async fn a_list_larger_than_one_line_comes_in_lines_with_every_item() {
    const ITEMS: usize = 12_000;
    let account = vectors::pbkdf2();
    let running = start_with(keyring_at(900, Some(NOW))).await;
    let mut client = unlocked(&running, &account).await;
    let items = (1..=ITEMS).map(|n| keyed(&account, n, None)).collect();
    cache(&running, Vec::new(), items);
    client.send(list()).await;
    let name = b64(&plain_name(&account));
    let mut ids = Vec::new();
    let mut lines = 0;
    loop {
        let answer = client.next().await.expect("a line");
        assert_eq!(answer["id"], 13);
        let ok = &answer["ok"];
        for item in ok["items"].as_array().unwrap() {
            assert_eq!(item["name"].as_str(), Some(name.as_str()));
            ids.push(item["id"].as_str().unwrap().to_owned());
        }
        lines += 1;
        let last = ok["final"].as_bool().unwrap();
        assert_eq!(ok.get("skipped").is_some(), last);
        if last {
            break;
        }
    }
    assert!(lines > 1, "{lines}");
    assert_eq!(ids, (1..=ITEMS).map(id).collect::<Vec<_>>());
    // The connection goes on.
    assert_eq!(client.status().await, "unlocked");
    drop(client);
    running.finish().await;
}

#[tokio::test]
async fn several_matches_are_candidates_only_when_the_picker_can_open() {
    let account = vectors::pbkdf2();
    let running = start_with(keyring_at(900, Some(NOW))).await;
    let mut client = unlocked(&running, &account).await;
    cache(
        &running,
        Vec::new(),
        vec![keyed(&account, 1, None), keyed(&account, 2, None)],
    );
    let name = plain_name(&account);
    let get = |candidates: bool| {
        json!({"id": 14, "type": "item-get", "view": "human", "candidates": candidates,
            "selector": {"item": name, "default_match": 0}})
        .to_string()
    };
    let refused = client.ask(&get(false)).await;
    assert_eq!(refused["error"]["code"], "ambiguous_match");
    assert_eq!(refused["error"]["candidates"], json!([id(1), id(2)]));
    let offered = client.ask(&get(true)).await;
    assert_eq!(offered["ok"]["outcome"], "candidates");
    assert_eq!(offered["ok"]["exact"], 2);
    assert_eq!(offered["ok"]["candidates"].as_array().unwrap().len(), 2);
    let chosen = json!({"id": 15, "type": "item-get", "view": "field", "field": "id",
        "selector": {"id": id(2), "default_match": 0}});
    let chosen = client.ask(&chosen.to_string()).await;
    assert_eq!(chosen["ok"]["value"].as_str(), Some(b64(&id(2)).as_str()));
    drop(client);
    running.finish().await;
}
