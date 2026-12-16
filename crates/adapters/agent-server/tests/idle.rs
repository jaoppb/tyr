//! The idle timer of `ipc-contract.md` section 8 on tokio's paused clock: nothing here sleeps.
//! The key is observed through the state probe where no request may be involved.

mod common;

use std::time::Duration;

use common::{decrypt_line, hash_line, keyring_with, start_with, unlocked, vectors};
use serde_json::json;
use tokio::time::advance;

const TIMEOUT: u64 = 100;

/// Let the watcher and the connection tasks run after the clock moved.
async fn settle() {
    for _ in 0..10 {
        tokio::task::yield_now().await;
    }
}

async fn pass(secs: u64) {
    advance(Duration::from_secs(secs)).await;
    settle().await;
}

fn folder(account: &vectors::Account) -> String {
    decrypt_line(&json!([{"items": [account.folder_cipher]}]))
}

#[tokio::test(start_paused = true)]
async fn unlocked_just_before_the_deadline_and_locked_at_it_with_no_request() {
    let account = vectors::pbkdf2();
    let running = start_with(keyring_with(TIMEOUT)).await;
    let client = unlocked(&running, &account).await;
    pass(TIMEOUT - 1).await;
    assert!(running.probe.holds_key(), "one second before the deadline");
    pass(1).await;
    assert!(
        !running.probe.holds_key(),
        "locked at the deadline, no request sent"
    );
    drop(client);
    running.finish().await;
}

#[tokio::test(start_paused = true)]
async fn a_decrypt_that_decrypted_something_moves_the_deadline() {
    let account = vectors::pbkdf2();
    let running = start_with(keyring_with(TIMEOUT)).await;
    let mut client = unlocked(&running, &account).await;
    pass(60).await;
    let answer = client.ask(&folder(&account)).await;
    assert!(answer["ok"].is_object());
    pass(60).await; // t = 120: past the first deadline
    assert!(running.probe.holds_key());
    assert_eq!(client.status().await, "unlocked");
    pass(39).await; // t = 159
    assert!(running.probe.holds_key());
    pass(1).await; // t = 160 = 60 + 100
    assert!(!running.probe.holds_key());
    drop(client);
    running.finish().await;
}

#[tokio::test(start_paused = true)]
async fn requests_that_must_not_restart_the_timer_do_not() {
    let account = vectors::pbkdf2();
    let running = start_with(keyring_with(TIMEOUT)).await;
    let mut client = unlocked(&running, &account).await;
    pass(40).await;
    assert!(client.ask(common::HELLO).await["ok"].is_object());
    assert_eq!(client.status().await, "unlocked");
    let hash = client.ask(&hash_line(&account)).await;
    assert_eq!(hash["ok"]["hash"], account.hash_base64);
    let empty = client.ask(&decrypt_line(&json!([]))).await;
    assert_eq!(empty["ok"], json!({"groups": []}));
    let empty_group = client.ask(&decrypt_line(&json!([{"items": []}]))).await;
    assert!(empty_group["ok"].is_object());
    let failed = client
        .ask(&decrypt_line(&json!([{"items": ["garbage", "2.a|b|c"]}])))
        .await;
    assert_eq!(
        failed["ok"]["groups"][0]["results"]
            .as_array()
            .unwrap()
            .len(),
        2
    );
    pass(59).await; // t = 99
    assert!(running.probe.holds_key());
    pass(1).await; // t = 100: the deadline of the unlock, untouched by all of the above
    assert!(!running.probe.holds_key());
    drop(client);
    running.finish().await;
}

#[tokio::test(start_paused = true)]
async fn after_the_timeout_requests_see_a_locked_agent() {
    let account = vectors::pbkdf2();
    let running = start_with(keyring_with(TIMEOUT)).await;
    let mut client = unlocked(&running, &account).await;
    pass(TIMEOUT).await;
    assert_eq!(client.status().await, "locked");
    let answer = client.ask(&folder(&account)).await;
    assert_eq!(answer["error"]["code"], "locked");
    drop(client);
    running.finish().await;
}

#[tokio::test(start_paused = true)]
async fn a_re_unlock_restarts_the_timer_and_lock_stops_it() {
    let account = vectors::pbkdf2();
    let running = start_with(keyring_with(TIMEOUT)).await;
    let mut client = unlocked(&running, &account).await;
    pass(60).await;
    let again = client.ask(&common::unlock_line(&account)).await;
    assert_eq!(again["ok"], json!({}));
    pass(60).await;
    assert!(
        running.probe.holds_key(),
        "the re-unlock moved the deadline"
    );
    assert_eq!(
        client.ask(r#"{"id": 4, "type": "lock"}"#).await["ok"],
        json!({})
    );
    assert!(!running.probe.holds_key());
    pass(TIMEOUT).await;
    assert!(!running.probe.holds_key());
    drop(client);
    running.finish().await;
}

#[tokio::test(start_paused = true)]
async fn shutdown_locks_the_keyring() {
    let account = vectors::pbkdf2();
    let running = start_with(keyring_with(TIMEOUT)).await;
    let client = unlocked(&running, &account).await;
    assert!(running.probe.holds_key());
    drop(client);
    running.finish().await; // asserts that the key is gone
}

fn totp(account: &vectors::Account, secret: &str) -> String {
    common::totp_line(Some(&account.wrapped_item_key), secret)
}

fn totp_secret(account: &vectors::Account) -> &str {
    &account
        .item_fields
        .iter()
        .find(|field| field.0 == "totp_secret")
        .expect("the totp field")
        .1
}

#[tokio::test(start_paused = true)]
async fn a_totp_that_computed_a_code_moves_the_deadline() {
    let account = vectors::pbkdf2();
    let running = start_with(common::keyring_at(TIMEOUT, Some(1_700_000_000))).await;
    let mut client = unlocked(&running, &account).await;
    pass(60).await;
    let answer = client.ask(&totp(&account, totp_secret(&account))).await;
    assert_eq!(answer["ok"]["code"], "324550");
    pass(60).await; // t = 120: past the first deadline
    assert!(running.probe.holds_key());
    pass(39).await; // t = 159
    assert!(running.probe.holds_key());
    pass(1).await; // t = 160 = 60 + 100
    assert!(!running.probe.holds_key());
    drop(client);
    running.finish().await;
}

#[tokio::test(start_paused = true)]
async fn a_totp_that_failed_does_not_move_the_deadline() {
    let account = vectors::pbkdf2();
    let running = start_with(common::keyring_at(TIMEOUT, Some(1_700_000_000))).await;
    let mut client = unlocked(&running, &account).await;
    pass(60).await;
    for secret in ["garbage", common::vectors::totp::PBKDF2_HOTP, "2.a|b|c"] {
        let answer = client.ask(&totp(&account, secret)).await;
        assert!(answer["error"].is_object(), "{secret}");
    }
    let missing = client.ask(r#"{"id": 7, "type": "totp"}"#).await;
    assert_eq!(missing["error"]["code"], "invalid_request");
    pass(39).await; // t = 99
    assert!(running.probe.holds_key());
    pass(1).await; // t = 100: the deadline of the unlock, untouched by the failures
    assert!(!running.probe.holds_key());
    drop(client);
    running.finish().await;
}

#[tokio::test(start_paused = true)]
async fn a_totp_with_no_readable_clock_does_not_move_the_deadline() {
    let account = vectors::pbkdf2();
    let running = start_with(common::keyring_at(TIMEOUT, None)).await;
    let mut client = unlocked(&running, &account).await;
    pass(60).await;
    let answer = client.ask(&totp(&account, totp_secret(&account))).await;
    assert_eq!(answer["error"]["code"], "internal");
    pass(40).await;
    assert!(!running.probe.holds_key());
    drop(client);
    running.finish().await;
}
