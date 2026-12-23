//! `totp` over a real socket with the vectors of `bitwarden-contracts/vectors.json`, the secrets
//! of `keyring/app/tests/support`, and an injected wall clock. Every error of
//! `ipc-contract.md` section 6.7. Synthetic values only (`TM-LEAK-7`).

mod common;

use common::{Client, keyring_at, start_with, totp_line, unlocked, vectors};
use serde_json::{Value, json};
use tokio::io::AsyncWriteExt;
use vectors::totp;

const NOW: u64 = 1_700_000_000;

fn totp_secret(account: &vectors::Account) -> &str {
    &account
        .item_fields
        .iter()
        .find(|field| field.0 == "totp_secret")
        .expect("the totp field")
        .1
}

fn field<'a>(account: &'a vectors::Account, name: &str) -> &'a str {
    &account
        .item_fields
        .iter()
        .find(|field| field.0 == name)
        .expect("the field")
        .1
}

fn error(answer: &Value) -> (&str, &str) {
    (
        answer["error"]["code"]
            .as_str()
            .unwrap_or_else(|| panic!("no error in {answer}")),
        answer["error"]["message"].as_str().expect("a message"),
    )
}

#[tokio::test]
async fn the_known_codes_come_back_for_item_key_and_user_key_secrets() {
    let pbkdf2 = vectors::pbkdf2();
    let running = start_with(keyring_at(900, Some(NOW))).await;
    let mut client = unlocked(&running, &pbkdf2).await;
    let item_key = Some(pbkdf2.wrapped_item_key.as_str());
    for (item_key, secret, expected) in [
        (
            item_key,
            totp_secret(&pbkdf2),
            json!({"code": "324550", "period": 30, "remaining_secs": 10}),
        ),
        (
            None,
            totp::PBKDF2_USER_KEY,
            json!({"code": "324550", "period": 30, "remaining_secs": 10}),
        ),
        (
            item_key,
            totp::PBKDF2_SHA256,
            json!({"code": "71205722", "period": 60, "remaining_secs": 40}),
        ),
        (
            item_key,
            totp::PBKDF2_SHA512,
            json!({"code": "4045688", "period": 30, "remaining_secs": 10}),
        ),
        (
            item_key,
            totp::PBKDF2_STEAM,
            json!({"code": "2KM2P", "period": 30, "remaining_secs": 10}),
        ),
    ] {
        let answer = client.ask(&totp_line(item_key, secret)).await;
        assert_eq!(answer, json!({"id": 7, "ok": expected}), "{secret}");
    }
    drop(client);
    running.finish().await;

    let argon2id = vectors::argon2id();
    let running = start_with(keyring_at(900, Some(NOW))).await;
    let mut client = unlocked(&running, &argon2id).await;
    let key = Some(argon2id.wrapped_item_key.as_str());
    let leading_zero = client.ask(&totp_line(key, totp_secret(&argon2id))).await;
    assert_eq!(
        leading_zero["ok"],
        json!({"code": "017492", "period": 30, "remaining_secs": 10})
    );
    let steam = client.ask(&totp_line(key, totp::ARGON2ID_STEAM)).await;
    assert_eq!(steam["ok"]["code"], "D9HRB");
    let user = client.ask(&totp_line(None, totp::ARGON2ID_USER_KEY)).await;
    assert_eq!(user["ok"]["code"], "017492");
    drop(client);
    running.finish().await;
}

#[tokio::test]
async fn the_item_key_may_be_absent_from_the_request() {
    let account = vectors::pbkdf2();
    let running = start_with(keyring_at(900, Some(NOW))).await;
    let mut client = unlocked(&running, &account).await;
    let line = json!({"id": 7, "type": "totp", "secret": totp::PBKDF2_USER_KEY}).to_string();
    assert_eq!(client.ask(&line).await["ok"]["code"], "324550");
    drop(client);
    running.finish().await;
}

#[tokio::test]
async fn a_locked_agent_answers_locked() {
    let running = start_with(keyring_at(900, Some(NOW))).await;
    let mut client = Client::greeted(&running.sock).await;
    let answer = client.ask(&totp_line(None, totp::PBKDF2_USER_KEY)).await;
    assert_eq!(error(&answer), ("locked", "the agent is locked"));
    assert_eq!(answer["id"], 7);
    drop(client);
    running.finish().await;
}

#[tokio::test]
async fn a_missing_or_non_string_secret_is_an_invalid_request() {
    let running = start_with(keyring_at(900, Some(NOW))).await;
    let mut client = Client::greeted(&running.sock).await;
    for line in [
        r#"{"id": 7, "type": "totp"}"#,
        r#"{"id": 7, "type": "totp", "item_key": null}"#,
        r#"{"id": 7, "type": "totp", "secret": null}"#,
        r#"{"id": 7, "type": "totp", "secret": 5}"#,
        r#"{"id": 7, "type": "totp", "item_key": 5, "secret": "2.a|b|c"}"#,
    ] {
        let answer = client.ask(line).await;
        assert_eq!(error(&answer).0, "invalid_request", "{line}");
        assert_eq!(answer["id"], 7);
    }
    drop(client);
    running.finish().await;
}

#[tokio::test]
async fn every_error_has_its_code_and_its_fixed_message() {
    let account = vectors::pbkdf2();
    let running = start_with(keyring_at(900, Some(NOW))).await;
    let mut client = unlocked(&running, &account).await;
    let key = Some(account.wrapped_item_key.as_str());
    let bad_key = Some("2.bad");
    let mac = &account.item_negatives[0];
    let cases = [
        (key, "garbage", "invalid_request", "malformed cipherstring"),
        (
            key,
            "0.a|b|c",
            "unsupported",
            "unsupported cipherstring type",
        ),
        (key, "99.a|b|c", "unsupported", "unknown cipherstring type"),
        (
            key,
            mac.cipherstring.as_str(),
            "invalid_request",
            "MAC mismatch",
        ),
        (
            None,
            totp_secret(&account),
            "invalid_request",
            "MAC mismatch",
        ),
        (
            bad_key,
            totp_secret(&account),
            "invalid_request",
            "item key: malformed cipherstring",
        ),
        (
            Some(account.under_user_key_rejected.as_str()),
            totp_secret(&account),
            "invalid_request",
            "item key: MAC mismatch",
        ),
        (
            key,
            field(&account, "password"),
            "unsupported",
            "unsupported TOTP secret",
        ),
        (
            key,
            totp::PBKDF2_HOTP,
            "unsupported",
            "unsupported TOTP secret",
        ),
    ];
    for (item_key, secret, code, message) in cases {
        let answer = client.ask(&totp_line(item_key, secret)).await;
        assert_eq!(error(&answer), (code, message), "{secret}");
    }
    drop(client);
    running.finish().await;
}

#[tokio::test]
async fn a_clock_before_the_epoch_is_internal() {
    let account = vectors::pbkdf2();
    let running = start_with(keyring_at(900, None)).await;
    let mut client = unlocked(&running, &account).await;
    let answer = client
        .ask(&totp_line(
            Some(&account.wrapped_item_key),
            totp_secret(&account),
        ))
        .await;
    assert_eq!(error(&answer).0, "internal");
    // No seed and no code in any message.
    assert!(!answer.to_string().contains("JBSWY"));
    drop(client);
    running.finish().await;
}

#[tokio::test]
async fn a_line_over_the_limit_is_too_large() {
    let running = start_with(keyring_at(900, Some(NOW))).await;
    let mut client = Client::greeted(&running.sock).await;
    let big = "x".repeat(tyr_ipc::MAX_LINE_BYTES);
    client
        .writer
        .write_all(b"{\"id\":7,\"type\":\"totp\",\"secret\":\"")
        .await
        .unwrap();
    client.writer.write_all(big.as_bytes()).await.unwrap();
    let answer = client.next().await.expect("an answer");
    assert_eq!(error(&answer).0, "too_large");
    assert!(client.next().await.is_none(), "the connection is closed");
    running.finish().await;
}

#[tokio::test]
async fn totp_after_a_relock_is_locked() {
    let account = vectors::pbkdf2();
    let running = start_with(keyring_at(900, Some(NOW))).await;
    let mut client = unlocked(&running, &account).await;
    assert_eq!(
        client.ask(r#"{"id": 4, "type": "lock"}"#).await["ok"],
        json!({})
    );
    let answer = client.ask(&totp_line(None, totp::PBKDF2_USER_KEY)).await;
    assert_eq!(error(&answer).0, "locked");
    // And a fresh unlock works again.
    let answer = client
        .try_unlock(&running, &account, &account.password)
        .await;
    assert_eq!(answer["ok"], json!({}));
    assert_eq!(
        client.ask(&totp_line(None, totp::PBKDF2_USER_KEY)).await["ok"]["code"],
        "324550"
    );
    drop(client);
    running.finish().await;
}
