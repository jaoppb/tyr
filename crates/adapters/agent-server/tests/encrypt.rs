//! `encrypt` over a real socket with the vectors of `bitwarden-contracts/vectors.json` and a
//! scripted random source: one test per row of `ipc-contract.md` section 6.9. Synthetic values
//! only (`TM-LEAK-7`).

mod common;

use std::time::Duration;

use common::{
    Client, b64, decrypt_line, encrypt_line, keyring_drawing, keyring_with, start_with, unlocked,
    vectors,
};
use serde_json::{Value, json};
use tokio::io::AsyncWriteExt;
use tokio::time::advance;
use tyr_ipc::MAX_LINE_BYTES;
use vectors::{Account, ScriptedRandom};

fn code(answer: &Value) -> &str {
    answer["error"]["code"]
        .as_str()
        .unwrap_or_else(|| panic!("no error in {answer}"))
}

fn iv(byte: u8) -> Vec<u8> {
    vec![byte; 16]
}

fn user_group(account: &Account) -> Value {
    let items: Vec<Value> = account
        .encrypt_user
        .iter()
        .map(|vector| json!({"value": b64(&String::from_utf8(vector.plaintext.clone()).unwrap())}))
        .collect();
    json!([{"items": items}])
}

fn ivs(vectors: &[vectors::EncryptVector]) -> Vec<Vec<u8>> {
    vectors.iter().map(|vector| vector.iv.clone()).collect()
}

fn ciphers(group: &Value) -> Vec<&str> {
    group["results"]
        .as_array()
        .expect("results")
        .iter()
        .map(|result| result["cipher"].as_str().expect("a cipher"))
        .collect()
}

#[tokio::test]
async fn hello_lists_encrypt_and_the_protocol_stays_1() {
    let running = start_with(keyring_with(900)).await;
    let mut client = Client::connect(&running.sock).await;
    let hello = client.ask(common::HELLO).await;
    assert_eq!(hello["ok"]["protocol"], 1);
    assert_eq!(
        hello["ok"]["capabilities"],
        json!(["totp", "uri-match", "encrypt", "encrypt-compare", "blob"])
    );
    drop(client);
    running.finish().await;
}

#[tokio::test]
async fn the_vectors_come_back_for_both_accounts_and_a_new_key_is_returned_wrapped() {
    for account in [vectors::pbkdf2(), vectors::argon2id()] {
        let mut draws = ivs(&account.encrypt_user);
        draws.extend([
            account.wrap.item_key.clone(),
            account.wrap.iv.clone(),
            iv(0x41),
        ]);
        let random = ScriptedRandom::new(draws);
        let running = start_with(keyring_drawing(900, random)).await;
        let mut client = unlocked(&running, &account).await;

        let answer = client.ask(&encrypt_line(&user_group(&account))).await;
        assert_eq!(answer["id"], 9);
        let groups = answer["ok"]["groups"].as_array().expect("groups");
        let expected: Vec<&str> = account
            .encrypt_user
            .iter()
            .map(|vector| vector.cipherstring.as_str())
            .collect();
        assert_eq!(ciphers(&groups[0]), expected, "{}", account.suffix);
        assert!(groups[0].get("item_key").is_none(), "no key was made");

        let fresh = client
            .ask(&encrypt_line(
                &json!([{"new_item_key": true, "items": [{"value": b64("first")}]}]),
            ))
            .await;
        let group = &fresh["ok"]["groups"][0];
        assert_eq!(group["item_key"], account.wrap.cipherstring.as_str());
        // The value decrypts under the returned wrapped key through `decrypt`.
        let wrapped = group["item_key"].as_str().unwrap();
        let cipher = group["results"][0]["cipher"].as_str().unwrap();
        let back = client
            .ask(&decrypt_line(
                &json!([{"item_key": wrapped, "items": [cipher]}]),
            ))
            .await;
        assert_eq!(
            common::result_value(&back["ok"]["groups"][0]["results"][0]),
            Ok("first".to_owned())
        );
        drop(client);
        running.finish().await;
    }
}

#[tokio::test]
async fn a_supplied_item_key_encrypts_the_item_vectors() {
    let account = vectors::pbkdf2();
    let random = ScriptedRandom::new(ivs(&account.encrypt_item));
    let running = start_with(keyring_drawing(900, random)).await;
    let mut client = unlocked(&running, &account).await;
    let items: Vec<Value> = account
        .encrypt_item
        .iter()
        .map(|vector| json!({"value": b64(&String::from_utf8(vector.plaintext.clone()).unwrap())}))
        .collect();
    let answer = client
        .ask(&encrypt_line(
            &json!([{"item_key": account.wrapped_item_key, "items": items}]),
        ))
        .await;
    let group = &answer["ok"]["groups"][0];
    assert!(
        group.get("item_key").is_none(),
        "a supplied key is not returned"
    );
    let expected: Vec<&str> = account
        .encrypt_item
        .iter()
        .map(|vector| vector.cipherstring.as_str())
        .collect();
    assert_eq!(ciphers(group), expected);
    drop(client);
    running.finish().await;
}

#[tokio::test]
async fn an_empty_batch_empty_groups_and_an_empty_value_are_valid() {
    let account = vectors::pbkdf2();
    let random = ScriptedRandom::new(vec![iv(1)]);
    let running = start_with(keyring_drawing(900, random)).await;
    let mut client = unlocked(&running, &account).await;
    assert_eq!(
        client.ask(&encrypt_line(&json!([]))).await["ok"],
        json!({"groups": []})
    );
    assert_eq!(
        client.ask(&encrypt_line(&json!([{"items": []}]))).await["ok"],
        json!({"groups": [{"results": []}]})
    );
    let empty = client
        .ask(&encrypt_line(&json!([{"items": [{"value": ""}]}])))
        .await;
    assert!(empty["ok"]["groups"][0]["results"][0]["cipher"].is_string());
    drop(client);
    running.finish().await;
}

#[tokio::test]
async fn encrypt_is_locked_before_unlock() {
    let running = start_with(keyring_drawing(900, ScriptedRandom::new(vec![]))).await;
    let mut client = Client::greeted(&running.sock).await;
    let answer = client.ask(&encrypt_line(&json!([]))).await;
    assert_eq!(code(&answer), "locked");
    assert_eq!(answer["id"], 9);
    drop(client);
    running.finish().await;
}

#[tokio::test(start_paused = true)]
async fn encrypt_is_locked_after_the_idle_deadline() {
    let account = vectors::pbkdf2();
    let running = start_with(keyring_drawing(100, ScriptedRandom::new(vec![]))).await;
    let mut client = unlocked(&running, &account).await;
    advance(Duration::from_secs(100)).await;
    for _ in 0..10 {
        tokio::task::yield_now().await;
    }
    assert_eq!(code(&client.ask(&encrypt_line(&json!([]))).await), "locked");
    drop(client);
    running.finish().await;
}

#[tokio::test]
async fn every_invalid_shape_is_invalid_request_and_the_connection_stays_open() {
    let account = vectors::pbkdf2();
    let running = start_with(keyring_drawing(900, ScriptedRandom::new(vec![]))).await;
    let mut client = unlocked(&running, &account).await;
    let value = b64("x");
    let key = account.wrapped_item_key.as_str();
    let lines = [
        json!({"id": 9, "type": "encrypt"}),
        json!({"id": 9, "type": "encrypt", "groups": {}}),
        json!({"id": 9, "type": "encrypt", "groups": ["x"]}),
        json!({"id": 9, "type": "encrypt", "groups": [{"item_key": 1, "items": []}]}),
        json!({"id": 9, "type": "encrypt", "groups": [{"new_item_key": "yes", "items": []}]}),
        json!({"id": 9, "type": "encrypt", "groups": [{"new_item_key": null, "items": []}]}),
        json!({"id": 9, "type": "encrypt", "groups": [{"new_item_key": true, "item_key": key, "items": []}]}),
        json!({"id": 9, "type": "encrypt", "groups": [{}]}),
        json!({"id": 9, "type": "encrypt", "groups": [{"items": {}}]}),
        json!({"id": 9, "type": "encrypt", "groups": [{"items": ["x"]}]}),
        json!({"id": 9, "type": "encrypt", "groups": [{"items": [{}]}]}),
        json!({"id": 9, "type": "encrypt", "groups": [{"items": [{"value": 5}]}]}),
        json!({"id": 9, "type": "encrypt", "groups": [{"items": [{"value": "not base64!"}]}]}),
        json!({"id": 9, "type": "encrypt", "groups": [{"items": [{"value": "YQ"}]}]}),
        json!({"id": 9, "type": "encrypt", "groups": [{"items": [{"value": value, "kind": "other"}]}]}),
        json!({"id": 9, "type": "encrypt", "groups": [{"items": [{"value": value, "kind": null}]}]}),
        json!({"id": 9, "type": "encrypt", "groups": [{"items": [{"value": value, "kind": 1}]}]}),
    ];
    for line in lines {
        let answer = client.ask(&line.to_string()).await;
        assert_eq!(code(&answer), "invalid_request", "{line}");
        assert_eq!(answer["id"], 9, "{line}");
        assert!(answer["ok"].is_null(), "{line}");
    }
    assert_eq!(
        client.status().await,
        "unlocked",
        "the connection stayed open"
    );
    drop(client);
    running.finish().await;
}

#[tokio::test]
async fn a_refused_totp_entry_fails_alone_and_the_group_and_its_key_are_answered() {
    let account = vectors::pbkdf2();
    let random = ScriptedRandom::new(vec![
        account.wrap.item_key.clone(),
        account.wrap.iv.clone(),
        iv(7),
    ]);
    let running = start_with(keyring_drawing(900, random)).await;
    let mut client = unlocked(&running, &account).await;
    let answer = client
        .ask(&encrypt_line(&json!([{"new_item_key": true, "items": [
            {"value": b64("seed")},
            {"value": b64("otpauth://hotp/x?secret=JBSWY3DPEHPK3PXP"), "kind": "totp"},
        ]}])))
        .await;
    let group = &answer["ok"]["groups"][0];
    assert!(group["item_key"].is_string());
    assert!(group["results"][0]["cipher"].is_string());
    assert_eq!(
        group["results"][1],
        json!({"error": {"code": "unsupported", "message": "unsupported TOTP secret"}})
    );
    assert!(group["results"][1].get("cipher").is_none());
    drop(client);
    running.finish().await;
}

#[tokio::test]
async fn a_failed_item_key_fails_every_result_of_its_group_with_a_prefix_only() {
    let account = vectors::pbkdf2();
    let random = ScriptedRandom::new(vec![iv(5)]);
    let running = start_with(keyring_drawing(900, random)).await;
    let mut client = unlocked(&running, &account).await;
    let answer = client
        .ask(&encrypt_line(&json!([
            {"item_key": "2.bad", "items": [{"value": b64("a")}, {"value": b64("b")}]},
            {"item_key": account.user_negatives[3].cipherstring, "items": [{"value": b64("a")}]},
            {"items": [{"value": b64("c")}]},
        ])))
        .await;
    let groups = &answer["ok"]["groups"];
    for result in groups[0]["results"].as_array().unwrap() {
        assert_eq!(
            result["error"],
            json!({"code": "invalid_request", "message": "item key: malformed cipherstring"})
        );
    }
    assert_eq!(
        groups[1]["results"][0]["error"],
        json!({"code": "unsupported", "message": "item key: unsupported cipherstring type"})
    );
    assert!(groups[2]["results"][0]["cipher"].is_string());
    drop(client);
    running.finish().await;
}

#[tokio::test]
async fn a_random_failure_is_internal_with_nothing_returned_and_the_connection_stays_open() {
    let account = vectors::pbkdf2();
    let random = ScriptedRandom::failing_at(vec![iv(1)], 1);
    let running = start_with(keyring_drawing(900, random)).await;
    let mut client = unlocked(&running, &account).await;
    let answer = client
        .ask(&encrypt_line(
            &json!([{"items": [{"value": b64("a")}, {"value": b64("b")}]}]),
        ))
        .await;
    assert_eq!(code(&answer), "internal");
    assert_eq!(answer["id"], 9);
    assert!(answer["ok"].is_null(), "no groups, no partial results");
    assert_eq!(client.status().await, "unlocked");
    drop(client);
    running.finish().await;
}

#[tokio::test]
async fn no_source_at_all_is_internal() {
    let account = vectors::pbkdf2();
    let running = start_with(keyring_with(900)).await;
    let mut client = unlocked(&running, &account).await;
    let answer = client
        .ask(&encrypt_line(&json!([{"items": [{"value": b64("a")}]}])))
        .await;
    assert_eq!(code(&answer), "internal");
    drop(client);
    running.finish().await;
}

#[tokio::test]
async fn a_request_line_over_one_mib_is_too_large_with_a_null_id_then_closed() {
    let account = vectors::pbkdf2();
    let running = start_with(keyring_drawing(900, ScriptedRandom::new(vec![]))).await;
    let mut client = unlocked(&running, &account).await;
    client
        .writer
        .write_all(
            format!(
                r#"{{"id": 9, "type": "encrypt", "groups": [{{"items": [{{"value": "{}"#,
                "A".repeat(MAX_LINE_BYTES)
            )
            .as_bytes(),
        )
        .await
        .unwrap();
    let answer = client.next().await.expect("too_large answer");
    assert_eq!(code(&answer), "too_large");
    assert!(answer["id"].is_null());
    assert!(client.next().await.is_none(), "the connection is closed");
    running.finish().await;
}

#[tokio::test]
async fn an_answer_over_one_mib_from_a_smaller_request_is_too_large_with_the_id_echoed() {
    let account = vectors::pbkdf2();
    let count = 20_000;
    let random = ScriptedRandom::new(vec![iv(3); count]);
    let running = start_with(keyring_drawing(900, random)).await;
    let mut client = unlocked(&running, &account).await;
    let items = vec![json!({"value": ""}); count];
    let line = encrypt_line(&json!([{"items": items}]));
    assert!(line.len() < MAX_LINE_BYTES, "the request fits");
    let answer = client.ask(&line).await;
    assert_eq!(code(&answer), "too_large");
    assert_eq!(answer["id"], 9, "the id is echoed");
    assert!(answer["ok"].is_null(), "no partial result");
    assert!(client.next().await.is_none(), "the connection is closed");
    running.finish().await;
}

const TIMEOUT: u64 = 100;

async fn pass(secs: u64) {
    advance(Duration::from_secs(secs)).await;
    for _ in 0..10 {
        tokio::task::yield_now().await;
    }
}

/// The deadline moves exactly when the request is one that restarts the timer: ask at t = 60,
/// then the key must still be held at t = 120 (restarted) or gone at t = 100 (not restarted).
async fn restarts(draws: Vec<Vec<u8>>, groups: Value) -> bool {
    let account = vectors::pbkdf2();
    let random = ScriptedRandom::new(draws);
    let running = start_with(keyring_drawing(TIMEOUT, random)).await;
    let mut client = unlocked(&running, &account).await;
    pass(60).await;
    client.ask(&encrypt_line(&groups)).await;
    pass(40).await; // t = 100: the first deadline
    let held = running.probe.holds_key();
    drop(client);
    running.finish().await;
    held
}

#[tokio::test(start_paused = true)]
async fn the_idle_timer_restarts_after_an_ok_that_encrypted_a_value() {
    assert!(restarts(vec![iv(1)], json!([{"items": [{"value": b64("a")}]}])).await);
}

#[tokio::test(start_paused = true)]
async fn the_idle_timer_does_not_restart_when_no_value_was_encrypted() {
    let account = vectors::pbkdf2();
    // An empty batch, and empty groups.
    assert!(!restarts(vec![], json!([])).await);
    assert!(!restarts(vec![], json!([{"items": []}])).await);
    // Every entry refused.
    assert!(
        !restarts(
            vec![],
            json!([{"items": [{"value": b64("otpauth://hotp/x"), "kind": "totp"}]}])
        )
        .await
    );
    // A new key and no value: the wrapped key comes back, the timer does not move.
    assert!(
        !restarts(
            vec![account.wrap.item_key.clone(), account.wrap.iv.clone()],
            json!([{"new_item_key": true, "items": []}])
        )
        .await
    );
    // Only a failed item key.
    assert!(
        !restarts(
            vec![],
            json!([{"item_key": "2.bad", "items": [{"value": b64("a")}]}])
        )
        .await
    );
}

#[tokio::test(start_paused = true)]
async fn the_idle_timer_does_not_restart_after_a_request_level_failure_or_an_oversized_answer() {
    // A random failure.
    let account = vectors::pbkdf2();
    let running = start_with(keyring_drawing(
        TIMEOUT,
        ScriptedRandom::failing_at(vec![], 0),
    ))
    .await;
    let mut client = unlocked(&running, &account).await;
    pass(60).await;
    let failed = client
        .ask(&encrypt_line(&json!([{"items": [{"value": b64("a")}]}])))
        .await;
    assert_eq!(code(&failed), "internal");
    pass(40).await;
    assert!(!running.probe.holds_key());
    drop(client);
    running.finish().await;

    // An answer over the limit: the values were encrypted but the answer was not sent.
    let count = 20_000;
    let running = start_with(keyring_drawing(
        TIMEOUT,
        ScriptedRandom::new(vec![iv(3); count]),
    ))
    .await;
    let mut client = unlocked(&running, &account).await;
    pass(60).await;
    let answer = client
        .ask(&encrypt_line(
            &json!([{"items": vec![json!({"value": ""}); count]}]),
        ))
        .await;
    assert_eq!(code(&answer), "too_large");
    pass(40).await;
    assert!(!running.probe.holds_key());
    drop(client);
    running.finish().await;
}

#[tokio::test(start_paused = true)]
async fn the_idle_timer_does_not_restart_after_locked() {
    let running = start_with(keyring_drawing(TIMEOUT, ScriptedRandom::new(vec![]))).await;
    let mut client = Client::greeted(&running.sock).await;
    let answer = client.ask(&encrypt_line(&json!([]))).await;
    assert_eq!(code(&answer), "locked");
    assert!(!running.probe.holds_key());
    drop(client);
    running.finish().await;
}

/// No log call takes a request or an answer field (`TM-LEAK-1`): the handler and its answer
/// builder contain no `tracing` call at all.
#[test]
fn the_handler_logs_nothing() {
    let source = include_str!("../src/connection.rs");
    let start = source.find("fn encrypt_answer").expect("encrypt_answer");
    let end = source[start..]
        .find("/// Answer one request")
        .expect("answer")
        + start;
    let handler = &source[start..end];
    assert!(handler.contains("fn do_encrypt"));
    for call in [
        "tracing::",
        "trace!",
        "debug!",
        "info!",
        "warn!",
        "error!",
        "println!",
        "dbg!",
    ] {
        assert!(
            !handler.contains(call),
            "the encrypt handler contains {call}"
        );
    }
}

/// `same_as` (`encrypt-compare`): the answer says whether it holds the value; a stored value that
/// does not decrypt is not the same; no plaintext of it crosses back.
#[tokio::test]
async fn same_as_is_answered_with_same_and_nothing_else() {
    let account = vectors::pbkdf2();
    let random = ScriptedRandom::new(vec![iv(1), iv(2), iv(3)]);
    let running = start_with(keyring_drawing(900, random)).await;
    let mut client = unlocked(&running, &account).await;
    let old = &account.encrypt_user[0];
    let value = b64(&String::from_utf8(old.plaintext.clone()).unwrap());
    let other = &account.encrypt_item[0].cipherstring;
    let answer = client
        .ask(&encrypt_line(&json!([{"items": [
            {"value": value, "same_as": old.cipherstring},
            {"value": b64("new"), "same_as": old.cipherstring},
            {"value": value, "same_as": other},
        ]}])))
        .await;
    let results = answer["ok"]["groups"][0]["results"].as_array().unwrap();
    let same: Vec<&Value> = results.iter().map(|result| &result["same"]).collect();
    assert_eq!(same, [true, false, false]);
    assert!(results.iter().all(|r| r.as_object().unwrap().len() == 2));
    drop(client);
    running.finish().await;
}

#[tokio::test]
async fn a_same_as_that_cannot_be_used_is_invalid_request_and_the_connection_stays_open() {
    let account = vectors::pbkdf2();
    let running = start_with(keyring_drawing(900, ScriptedRandom::new(vec![]))).await;
    let mut client = unlocked(&running, &account).await;
    let cipher = account.encrypt_user[0].cipherstring.as_str();
    let value = b64("x");
    for groups in [
        json!([{"items": [{"value": value, "same_as": "a note"}]}]),
        json!([{"items": [{"value": value, "same_as": "0.aXY=|Y3Q="}]}]),
        json!([{"items": [{"value": value, "same_as": null}]}]),
        json!([{"new_item_key": true, "items": [{"value": value, "same_as": cipher}]}]),
    ] {
        let answer = client.ask(&encrypt_line(&groups)).await;
        assert_eq!(code(&answer), "invalid_request", "{groups}");
    }
    assert!(client.ask(&encrypt_line(&json!([]))).await["ok"].is_object());
    drop(client);
    running.finish().await;
}
