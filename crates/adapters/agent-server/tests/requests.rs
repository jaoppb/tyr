//! `unlock` and `lock` over a real socket with the vectors of
//! `bitwarden-contracts/vectors.json`, both accounts at their full KDF parameters, and the
//! negative cases. Synthetic values only (`TM-LEAK-7`).

mod common;

use common::{Client, FOLDERS, cache_folder, start, unlock_line, unlocked, vectors};
use serde_json::{Value, json};
use tokio::io::AsyncWriteExt;
use tyr_identity_domain::KdfParams;
use tyr_ipc::MAX_LINE_BYTES;

fn code(answer: &Value) -> &str {
    answer["error"]["code"]
        .as_str()
        .unwrap_or_else(|| panic!("no error in {answer}"))
}

#[tokio::test]
async fn unlock_then_status_is_unlocked_for_both_accounts() {
    for account in [vectors::pbkdf2(), vectors::argon2id()] {
        let running = start().await;
        let mut client = unlocked(&running, &account).await;
        assert_eq!(client.status().await, "unlocked", "{}", account.suffix);
        assert!(running.probe.holds_key());
        drop(client);
        running.finish().await;
    }
}

#[tokio::test]
async fn a_wrong_password_is_refused_and_changes_nothing() {
    let account = vectors::pbkdf2();
    let running = start().await;
    let mut client = Client::greeted(&running.sock).await;
    let answer = client
        .try_unlock(&running, &account, "not the password")
        .await;
    assert_eq!(code(&answer), "wrong_password");
    assert_eq!(answer["id"], 3);
    assert_eq!(client.status().await, "locked");
    drop(client);
    running.finish().await;
}

/// The protected key and the KDF of the session are what the agent derives with: a key of another
/// account does not verify, and parameters out of bounds are refused before any derivation.
#[tokio::test]
async fn the_key_and_the_kdf_of_the_session_are_checked() {
    let account = vectors::pbkdf2();
    let running = start().await;
    let mut client = Client::greeted(&running.sock).await;
    for (kdf, key, expected) in [
        (
            common::kdf_params(account.kdf),
            vectors::argon2id().protected_key,
            "wrong_password",
        ),
        (
            common::kdf_params(account.kdf),
            vectors::SHORT_PROTECTED_KEY.to_owned(),
            "internal",
        ),
        (
            KdfParams::Pbkdf2 { iterations: 4_999 },
            account.protected_key.clone(),
            "unsupported",
        ),
        (
            KdfParams::Argon2id {
                iterations: 3,
                memory_mib: 2_049,
                parallelism: 2,
            },
            account.protected_key.clone(),
            "unsupported",
        ),
    ] {
        running.seed(&account, kdf, &key);
        let stamp = client.stamp().await;
        let answer = client
            .ask(&unlock_line(&account.password, stamp.as_deref()))
            .await;
        assert_eq!(code(&answer), expected, "{kdf:?}");
        assert!(!running.probe.holds_key());
    }
    drop(client);
    running.finish().await;
}

/// `ipc-contract.md` section 6.9: the stamp is checked before the password is tried.
#[tokio::test]
async fn a_stale_or_missing_stamp_or_no_session_hands_nothing_over() {
    let account = vectors::pbkdf2();
    let running = start().await;
    let mut client = Client::greeted(&running.sock).await;
    let answer = client.ask(&unlock_line(&account.password, None)).await;
    assert_eq!(code(&answer), "not_logged_in");
    assert_eq!(answer["error"].get("detail"), None);

    running.seed(
        &account,
        common::kdf_params(account.kdf),
        &account.protected_key,
    );
    assert!(client.stamp().await.is_some());
    for stamp in [None, Some("c3RhbGU")] {
        let answer = client.ask(&unlock_line("not the password", stamp)).await;
        assert_eq!(code(&answer), "not_logged_in", "{stamp:?}");
        assert_eq!(answer["error"]["detail"], "account_changed");
    }
    assert_eq!(client.status().await, "locked");
    drop(client);
    running.finish().await;
}

#[tokio::test]
async fn invalid_unlock_requests_are_refused() {
    let running = start().await;
    let mut client = Client::greeted(&running.sock).await;
    for line in [
        r#"{"id":3,"type":"unlock","stamp":"s"}"#,
        r#"{"id":3,"type":"unlock","password":"not base64!","stamp":"s"}"#,
        r#"{"id":3,"type":"unlock","password":"YQ","stamp":"s"}"#,
        r#"{"id":3,"type":"unlock","password":7,"stamp":"s"}"#,
    ] {
        let answer = client.ask(line).await;
        assert_eq!(code(&answer), "invalid_request", "{line}");
        assert_eq!(answer["id"], 3, "the id is echoed");
    }
    drop(client);
    running.finish().await;
}

#[tokio::test]
async fn lock_drops_the_key_and_a_second_lock_succeeds() {
    let account = vectors::pbkdf2();
    let running = start().await;
    let mut client = unlocked(&running, &account).await;
    let lock = r#"{"id": 4, "type": "lock"}"#;
    assert_eq!(client.ask(lock).await, json!({"id": 4, "ok": {}}));
    assert!(!running.probe.holds_key());
    assert_eq!(client.status().await, "locked");
    assert_eq!(client.ask(lock).await, json!({"id": 4, "ok": {}}));
    cache_folder(&running, &account);
    let answer = client.ask(FOLDERS).await;
    assert_eq!(code(&answer), "locked");
    drop(client);
    running.finish().await;
}

#[tokio::test]
async fn a_request_line_over_one_mib_is_answered_too_large_then_closed() {
    let account = vectors::pbkdf2();
    let running = start().await;
    let mut client = unlocked(&running, &account).await;
    client
        .writer
        .write_all(
            format!(
                r#"{{"id": 7, "type": "folder-list", "x": "{}"#,
                "a".repeat(MAX_LINE_BYTES)
            )
            .as_bytes(),
        )
        .await
        .unwrap();
    let answer = client.next().await.expect("too_large answer");
    assert_eq!(code(&answer), "too_large");
    assert!(client.next().await.is_none(), "the connection is closed");
    running.finish().await;
}

#[tokio::test]
async fn a_second_unlock_waits_its_turn_and_both_succeed() {
    let account = vectors::argon2id();
    let running = start().await;
    let mut a = Client::greeted(&running.sock).await;
    let mut b = Client::greeted(&running.sock).await;
    running.seed(
        &account,
        common::kdf_params(account.kdf),
        &account.protected_key,
    );
    let stamp = a.stamp().await;
    let line = unlock_line(&account.password, stamp.as_deref());
    a.send(&line).await;
    b.send(&line).await;
    assert_eq!(a.next().await.unwrap()["ok"], json!({}));
    assert_eq!(b.next().await.unwrap()["ok"], json!({}));
    drop((a, b));
    running.finish().await;
}

#[tokio::test]
async fn pipelined_requests_in_one_write_are_all_answered_in_order() {
    let running = start().await;
    let mut client = Client::greeted(&running.sock).await;
    let burst = format!(
        "{}\n{}\n{}\n",
        r#"{"id": 20, "type": "status"}"#,
        r#"{"id": 21, "type": "lock"}"#,
        r#"{"id": 6, "type": "folder-list"}"#,
    );
    client.writer.write_all(burst.as_bytes()).await.unwrap();
    assert_eq!(client.next().await.unwrap()["id"], 20);
    assert_eq!(client.next().await.unwrap()["id"], 21);
    let last = client.next().await.unwrap();
    assert_eq!(last["id"], 6);
    assert_eq!(code(&last), "not_logged_in");
    drop(client);
    running.finish().await;
}

/// D9 of #44, `TM-SOCK-10`: the key-service requests of protocol 1 are gone.
#[tokio::test]
async fn the_requests_of_protocol_1_are_unsupported() {
    let account = vectors::pbkdf2();
    let running = start().await;
    let mut client = unlocked(&running, &account).await;
    for name in [
        "decrypt",
        "encrypt",
        "encrypt-compare",
        "match-uri",
        "open-blob",
        "totp",
        "password-hash",
    ] {
        let line = json!({"id": 8, "type": name, "groups": [], "items": []}).to_string();
        let answer = client.ask(&line).await;
        assert_eq!(code(&answer), "unsupported", "{name}");
    }
    drop(client);
    running.finish().await;
}
