//! `open-blob`, and a blob as the source of `totp` and of a `match-uri` group, over a real socket
//! with the `blob_cases` of `vectors.json` (`ipc-contract.md` sections 6.7, 6.8 and 6.10).
//! Synthetic values only (`TM-LEAK-7`).

mod common;

use std::time::Duration;

use common::{Client, b64, keyring_at, keyring_with, start_with, unlocked, vectors};
use serde_json::{Value, json};
use tokio::io::AsyncBufReadExt;
use tokio::time::advance;

const NOW: u64 = 1_700_000_000;

const VECTORS: &str =
    include_str!("../../../../docs/architecture/bitwarden-contracts/vectors.json");

fn case(name: &str) -> Value {
    let file: Value = serde_json::from_str(VECTORS).unwrap();
    file["blob_cases"]
        .as_array()
        .unwrap()
        .iter()
        .find(|case| case["name"] == name)
        .unwrap_or_else(|| panic!("no case {name}"))
        .clone()
}

fn blob(name: &str) -> Value {
    let inputs = case(name)["inputs"].clone();
    json!({"wrapped_cek": inputs["wrapped_cek"], "envelope": inputs["envelope"]})
}

fn item(name: &str, parts: &[&str]) -> Value {
    let mut item = json!({"item_key": case(name)["inputs"]["item_key"], "blob": blob(name)});
    for part in parts {
        item[*part] = true.into();
    }
    item
}

fn open_line(items: &[Value]) -> String {
    json!({"id": 11, "type": "open-blob", "items": items}).to_string()
}

/// The raw answer line, as the bytes the agent wrote.
async fn raw(client: &mut Client, line: &str) -> String {
    client.send(line).await;
    let mut answer = String::new();
    client.reader.read_line(&mut answer).await.unwrap();
    answer
}

#[tokio::test]
async fn a_blob_answers_what_it_is_asked_and_never_the_secret() {
    let account = vectors::pbkdf2();
    let running = start_with(keyring_at(900, Some(NOW))).await;
    let mut client = unlocked(&running, &account).await;
    let name = "blob_login_item_key_pbkdf2";
    let held = case(name)["expected"]["content"].clone();
    let text = |key: &str| b64(held[key].as_str().unwrap());

    let line = open_line(&[
        item(name, &[]),
        item(name, &["password", "uris", "notes"]),
        item(
            "blob_minimal_item_key_pbkdf2",
            &["password", "uris", "notes"],
        ),
    ]);
    let full = raw(&mut client, &line).await;
    let answer: Value = serde_json::from_str(&full).unwrap();
    let items = &answer["ok"]["items"];
    assert_eq!(
        items[0],
        json!({"name": text("name"), "username": text("username"),
               "has_password": true, "has_totp": true})
    );
    let uris: Vec<Value> = held["uris"]
        .as_array()
        .unwrap()
        .iter()
        .map(|uri| json!({"uri": b64(uri["uri"].as_str().unwrap()), "match": uri["match"]}))
        .collect();
    assert_eq!(
        items[1],
        json!({"name": text("name"), "username": text("username"), "has_password": true,
               "has_totp": true, "password": text("password"), "uris": uris,
               "notes": text("notes")})
    );
    assert_eq!(
        items[2],
        json!({"name": b64("pbk Blob Minimal"), "has_password": false, "has_totp": false,
               "uris": []})
    );

    // The seed is in no answer, of any request that reads the blob.
    let seed = held["totp"].as_str().unwrap();
    let code = raw(
        &mut client,
        &json!({"id": 7, "type": "totp", "item_key": case(name)["inputs"]["item_key"],
                "blob": blob(name)})
        .to_string(),
    )
    .await;
    assert_eq!(
        serde_json::from_str::<Value>(&code).unwrap()["ok"]["code"],
        "324550"
    );
    let matched = raw(
        &mut client,
        &match_line(name, "https://blob-pbk.example.invalid"),
    )
    .await;
    for line in [full, code, matched] {
        assert!(!line.contains(seed) && !line.contains(&b64(seed)), "{line}");
    }
    drop(client);
    running.finish().await;
}

fn match_line(name: &str, target: &str) -> String {
    json!({"id": 8, "type": "match-uri", "target": target, "default_match": 0, "groups": [
        {"item_key": case(name)["inputs"]["item_key"], "blob": blob(name)}]})
    .to_string()
}

#[tokio::test]
async fn a_blob_matches_by_its_own_uris_and_a_failed_one_is_one_unchecked() {
    let running = start_with(keyring_at(900, Some(NOW))).await;
    let mut client = unlocked(&running, &vectors::pbkdf2()).await;
    let name = "blob_login_item_key_pbkdf2";
    for (target, matched) in [
        ("https://blob-pbk.example.invalid/login", true),
        ("https://exact-pbk.example.invalid/a?b=1", true),
        ("https://other.test", false),
    ] {
        let answer = client.ask(&match_line(name, target)).await;
        assert_eq!(
            answer["ok"]["groups"],
            json!([{"matched": matched, "unchecked": 0}]),
            "{target}"
        );
    }
    let answer = client
        .ask(&match_line(
            "negative_blob_flipped_tag",
            "https://other.test",
        ))
        .await;
    assert_eq!(
        answer["ok"]["groups"],
        json!([{"matched": false, "unchecked": 1}])
    );
    drop(client);
    running.finish().await;
}

#[tokio::test]
async fn a_failed_blob_fails_alone_with_a_fixed_error() {
    let running = start_with(keyring_at(900, Some(NOW))).await;
    let mut client = unlocked(&running, &vectors::pbkdf2()).await;
    let answer = client
        .ask(&open_line(&[
            item("negative_blob_flipped_tag", &[]),
            item("negative_blob_non_login", &[]),
            item("negative_blob_wrong_wrapping_key", &[]),
            item("blob_minimal_item_key_pbkdf2", &[]),
        ]))
        .await;
    let items = &answer["ok"]["items"];
    for (at, code, message) in [
        (0, "invalid_request", "the blob could not be authenticated"),
        (1, "unsupported", "unsupported blob"),
        (2, "invalid_request", "wrapped key: MAC mismatch"),
    ] {
        assert_eq!(
            items[at],
            json!({"error": {"code": code, "message": message}})
        );
    }
    assert_eq!(items[3]["has_password"], false);

    // A blob with no secret has no code.
    let line = json!({"id": 7, "type": "totp",
        "item_key": case("blob_minimal_item_key_pbkdf2")["inputs"]["item_key"],
        "blob": blob("blob_minimal_item_key_pbkdf2")});
    assert_eq!(
        client.ask(&line.to_string()).await["error"],
        json!({"code": "invalid_request", "message": "the item has no TOTP secret"})
    );
    drop(client);
    running.finish().await;
}

#[tokio::test]
async fn a_locked_agent_answers_locked_and_the_capability_is_listed() {
    let running = start_with(keyring_at(900, Some(NOW))).await;
    let mut client = Client::greeted(&running.sock).await;
    let hello = client.ask(common::HELLO).await;
    assert!(
        hello["ok"]["capabilities"]
            .as_array()
            .unwrap()
            .contains(&json!("blob"))
    );
    let answer = client
        .ask(&open_line(&[item("blob_minimal_item_key_pbkdf2", &[])]))
        .await;
    assert_eq!(answer["error"]["code"], "locked");
    drop(client);
    running.finish().await;
}

#[tokio::test(start_paused = true)]
async fn only_an_opened_blob_restarts_the_idle_timer() {
    let running = start_with(keyring_with(100)).await;
    let mut client = unlocked(&running, &vectors::pbkdf2()).await;
    let pass = |secs| async move {
        advance(Duration::from_secs(secs)).await;
        for _ in 0..10 {
            tokio::task::yield_now().await;
        }
    };
    pass(60).await;
    let opened = client
        .ask(&open_line(&[item("blob_minimal_item_key_pbkdf2", &[])]))
        .await;
    assert!(opened["ok"].is_object());
    pass(60).await;
    assert!(running.probe.holds_key(), "the deadline moved");
    let failed = client
        .ask(&open_line(&[item("negative_blob_flipped_tag", &[])]))
        .await;
    assert!(failed["ok"].is_object());
    pass(40).await;
    assert!(!running.probe.holds_key(), "a failed blob does not move it");
    drop(client);
    running.finish().await;
}
