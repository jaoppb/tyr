//! `match-uri` over a real socket with the vectors of `bitwarden-contracts/vectors.json`
//! (`ipc-contract.md` section 6.8). The URI of the item vector is
//! `https://alpha-pbk.example.invalid/login`. Synthetic values only (`TM-LEAK-7`).

mod common;

use common::{Client, keyring_at, start_with, unlocked, vectors};
use serde_json::{Value, json};

const NOW: u64 = 1_700_000_000;
const STORED: &str = "https://alpha-pbk.example.invalid/login";

fn uri_cipher(account: &vectors::Account) -> &str {
    &account
        .item_fields
        .iter()
        .find(|field| field.0 == "uri")
        .expect("the uri field")
        .1
}

fn line(target: &str, default_match: i64, groups: &Value) -> String {
    json!({"id": 8, "type": "match-uri", "target": target, "default_match": default_match,
           "groups": groups})
    .to_string()
}

fn one(account: &vectors::Account, rule: Value) -> Value {
    json!([{"item_key": account.wrapped_item_key, "uris": [{"uri": uri_cipher(account), "match": rule}]}])
}

fn answers(answer: &Value) -> Vec<(bool, u64)> {
    answer["ok"]["groups"]
        .as_array()
        .unwrap_or_else(|| panic!("no groups in {answer}"))
        .iter()
        .map(|g| {
            (
                g["matched"].as_bool().unwrap(),
                g["unchecked"].as_u64().unwrap(),
            )
        })
        .collect()
}

#[tokio::test]
async fn each_rule_decides_for_a_uri_decrypted_under_its_item_key() {
    let account = vectors::pbkdf2();
    let running = start_with(keyring_at(900, Some(NOW))).await;
    let mut client = unlocked(&running, &account).await;
    let sibling = "https://other.example.invalid/x";
    for (rule, target, expected) in [
        // null: the default rule of the request, here base domain
        (Value::Null, sibling, true),
        (json!(0), sibling, true),
        (json!(0), "https://example.org/", false),
        (json!(1), sibling, false),
        (json!(1), "https://alpha-pbk.example.invalid/other", true),
        (json!(2), "https://alpha-pbk.example.invalid/login/x", true),
        (json!(2), sibling, false),
        (json!(3), STORED, true),
        (json!(3), "https://alpha-pbk.example.invalid/login/", false),
        (json!(4), STORED, true),
        (json!(4), "https://unrelated.test/", false),
        (json!(5), STORED, false),
        // a number outside 0 to 5 has no rule
        (json!(9), STORED, false),
        (json!(300), STORED, false),
    ] {
        let answer = client
            .ask(&line(target, 0, &one(&account, rule.clone())))
            .await;
        assert_eq!(answer["id"], 8);
        assert_eq!(answers(&answer), [(expected, 0)], "{rule} {target}");
    }
    drop(client);
    running.finish().await;
}

#[tokio::test]
async fn a_uri_without_a_rule_takes_the_default_rule_of_the_request() {
    let account = vectors::pbkdf2();
    let running = start_with(keyring_at(900, Some(NOW))).await;
    let mut client = unlocked(&running, &account).await;
    let sibling = "https://other.example.invalid/x";
    for (default_match, expected) in [(0, true), (1, false), (2, false), (3, false), (5, false)] {
        let groups = one(&account, Value::Null);
        let answer = client.ask(&line(sibling, default_match, &groups)).await;
        assert_eq!(answers(&answer), [(expected, 0)], "{default_match}");
    }
    // An item without the field `match` at all is the same as `null`.
    let groups = json!([{"item_key": account.wrapped_item_key,
                         "uris": [{"uri": uri_cipher(&account)}]}]);
    let answer = client.ask(&line(sibling, 0, &groups)).await;
    assert_eq!(answers(&answer), [(true, 0)]);
    drop(client);
    running.finish().await;
}

#[tokio::test]
async fn damaged_uris_are_counted_and_the_others_of_the_item_are_still_checked() {
    let account = vectors::pbkdf2();
    let running = start_with(keyring_at(900, Some(NOW))).await;
    let mut client = unlocked(&running, &account).await;
    let groups = json!([
        {"item_key": account.wrapped_item_key, "uris": [
            {"uri": "not-a-cipherstring", "match": null},
            {"uri": uri_cipher(&account), "match": 3}]},
        // Under the user key this cipherstring (made with the item key) fails its MAC.
        {"uris": [{"uri": uri_cipher(&account), "match": 3}]},
        {"item_key": "2.AAAAAAAAAAAAAAAAAAAAAA==|AAAAAAAAAAAAAAAAAAAAAA==|AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
         "uris": [{"uri": uri_cipher(&account), "match": 3}, {"uri": "x", "match": 3}]},
        {"uris": []}
    ]);
    let answer = client.ask(&line(STORED, 0, &groups)).await;
    assert_eq!(
        answers(&answer),
        [(true, 1), (false, 1), (false, 2), (false, 0)]
    );
    drop(client);
    running.finish().await;
}

#[tokio::test]
async fn the_answers_follow_the_order_of_the_groups_and_an_empty_batch_is_valid() {
    let account = vectors::pbkdf2();
    let running = start_with(keyring_at(900, Some(NOW))).await;
    let mut client = unlocked(&running, &account).await;
    let hit = json!({"item_key": account.wrapped_item_key,
                     "uris": [{"uri": uri_cipher(&account), "match": 3}]});
    let miss = json!({"item_key": account.wrapped_item_key,
                      "uris": [{"uri": uri_cipher(&account), "match": 5}]});
    let groups = json!([miss.clone(), hit.clone(), miss, hit]);
    let answer = client.ask(&line(STORED, 0, &groups)).await;
    assert_eq!(
        answers(&answer),
        [(false, 0), (true, 0), (false, 0), (true, 0)]
    );
    let answer = client.ask(&line(STORED, 0, &json!([]))).await;
    assert_eq!(answer, json!({"id": 8, "ok": {"groups": []}}));
    drop(client);
    running.finish().await;
}

#[tokio::test]
async fn a_locked_agent_answers_locked() {
    let running = start_with(keyring_at(900, Some(NOW))).await;
    let mut client = Client::greeted(&running.sock).await;
    let answer = client.ask(&line(STORED, 0, &json!([]))).await;
    assert_eq!(answer["error"]["code"], "locked");
    assert_eq!(answer["id"], 8);
    drop(client);
    running.finish().await;
}

#[tokio::test]
async fn a_malformed_request_is_invalid_with_the_id() {
    let running = start_with(keyring_at(900, Some(NOW))).await;
    let mut client = Client::greeted(&running.sock).await;
    for text in [
        r#"{"id": 8, "type": "match-uri"}"#,
        r#"{"id": 8, "type": "match-uri", "default_match": 0, "groups": []}"#,
        r#"{"id": 8, "type": "match-uri", "target": 5, "default_match": 0, "groups": []}"#,
        r#"{"id": 8, "type": "match-uri", "target": "x", "groups": []}"#,
        // 4 (regular expression) is not a default; nor is a number outside the rules
        r#"{"id": 8, "type": "match-uri", "target": "x", "default_match": 4, "groups": []}"#,
        r#"{"id": 8, "type": "match-uri", "target": "x", "default_match": 6, "groups": []}"#,
        r#"{"id": 8, "type": "match-uri", "target": "x", "default_match": -1, "groups": []}"#,
        r#"{"id": 8, "type": "match-uri", "target": "x", "default_match": "0", "groups": []}"#,
        r#"{"id": 8, "type": "match-uri", "target": "x", "default_match": 0}"#,
        r#"{"id": 8, "type": "match-uri", "target": "x", "default_match": 0, "groups": [5]}"#,
        r#"{"id": 8, "type": "match-uri", "target": "x", "default_match": 0, "groups": [{}]}"#,
        r#"{"id": 8, "type": "match-uri", "target": "x", "default_match": 0, "groups": [{"uris": [{"match": 3}]}]}"#,
        r#"{"id": 8, "type": "match-uri", "target": "x", "default_match": 0, "groups": [{"uris": [{"uri": "a", "match": "3"}]}]}"#,
        r#"{"id": 8, "type": "match-uri", "target": "x", "default_match": 0, "groups": [{"item_key": 5, "uris": []}]}"#,
    ] {
        let answer = client.ask(text).await;
        assert_eq!(answer["error"]["code"], "invalid_request", "{text}");
        assert_eq!(answer["id"], 8, "{text}");
    }
    drop(client);
    running.finish().await;
}

#[tokio::test]
async fn neither_the_target_nor_a_uri_is_in_the_answer() {
    let account = vectors::pbkdf2();
    let running = start_with(keyring_at(900, Some(NOW))).await;
    let mut client = unlocked(&running, &account).await;
    let answer = client.ask(&line(STORED, 0, &one(&account, json!(3)))).await;
    let text = answer.to_string();
    assert!(!text.contains("example.invalid"));
    assert_eq!(
        answer,
        json!({"id": 8, "ok": {"groups": [{"matched": true, "unchecked": 0}]}})
    );
    drop(client);
    running.finish().await;
}
