//! `unlock`, `lock` and `decrypt` over a real socket with the vectors of
//! `bitwarden-contracts/vectors.json`, both accounts at their full KDF parameters, and the
//! negative cases. Synthetic values only (`TM-LEAK-7`).

mod common;

use common::{Client, decrypt_line, result_value, start, unlock_line, unlocked, vectors};
use serde_json::{Value, json};
use tokio::io::AsyncWriteExt;
use tyr_identity_domain::KdfParams;
use tyr_ipc::MAX_LINE_BYTES;

fn code(answer: &Value) -> &str {
    answer["error"]["code"]
        .as_str()
        .unwrap_or_else(|| panic!("no error in {answer}"))
}

fn class_code(class: &str) -> (&'static str, &'static str) {
    match class {
        "mac_mismatch" => ("invalid_request", "MAC mismatch"),
        "unsupported_type" => ("unsupported", "unsupported cipherstring type"),
        "unknown_type" => ("unsupported", "unknown cipherstring type"),
        "malformed" => ("invalid_request", "malformed cipherstring"),
        other => panic!("unknown class {other}"),
    }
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
async fn decrypt_matches_the_vectors_for_both_accounts() {
    for account in [vectors::pbkdf2(), vectors::argon2id()] {
        let running = start().await;
        let mut client = unlocked(&running, &account).await;

        let folder = client
            .ask(&decrypt_line(&json!([{"items": [account.folder_cipher]}])))
            .await;
        assert_eq!(folder["id"], 6);
        let results = &folder["ok"]["groups"][0]["results"];
        assert_eq!(result_value(&results[0]), Ok(account.folder_plain.clone()));

        let ciphers: Vec<&String> = account.item_fields.iter().map(|f| &f.1).collect();
        let fields = client
            .ask(&decrypt_line(&json!([
                {"item_key": account.wrapped_item_key, "items": ciphers}])))
            .await;
        let results = fields["ok"]["groups"][0]["results"].as_array().unwrap();
        assert_eq!(results.len(), account.item_fields.len());
        for ((name, _, plain), result) in account.item_fields.iter().zip(results) {
            assert_eq!(result_value(result), Ok(plain.clone()), "{name}");
        }

        // An item-key field sent without its item key fails the MAC.
        let wrong = client
            .ask(&decrypt_line(
                &json!([{"items": [account.under_user_key_rejected]}]),
            ))
            .await;
        let error = &wrong["ok"]["groups"][0]["results"][0]["error"];
        assert_eq!(error["code"], "invalid_request");
        assert_eq!(error["message"], "MAC mismatch");

        // Several groups, in order, each with its own key.
        let both = client
            .ask(&decrypt_line(&json!([
                {"item_key": null, "items": [account.folder_cipher]},
                {"item_key": account.wrapped_item_key, "items": [account.item_fields[0].1]},
                {"items": []}])))
            .await;
        let groups = both["ok"]["groups"].as_array().unwrap();
        assert_eq!(groups.len(), 3);
        assert_eq!(
            result_value(&groups[0]["results"][0]),
            Ok(account.folder_plain.clone())
        );
        assert_eq!(
            result_value(&groups[1]["results"][0]),
            Ok(account.item_fields[0].2.clone())
        );
        assert_eq!(groups[2]["results"], json!([]));
        drop(client);
        running.finish().await;
    }
}

#[tokio::test]
async fn every_negative_vector_is_refused_with_its_code() {
    for account in [vectors::pbkdf2(), vectors::argon2id()] {
        let running = start().await;
        let mut client = unlocked(&running, &account).await;
        for negative in &account.user_negatives {
            let answer = client
                .ask(&decrypt_line(&json!([{"items": [negative.cipherstring]}])))
                .await;
            let error = &answer["ok"]["groups"][0]["results"][0]["error"];
            let (expected, message) = class_code(&negative.class);
            assert_eq!(error["code"], expected, "{}", negative.name);
            assert_eq!(error["message"], message, "{}", negative.name);
        }
        for negative in &account.item_negatives {
            let answer = client
                .ask(&decrypt_line(&json!([
                    {"item_key": account.wrapped_item_key, "items": [negative.cipherstring]}])))
                .await;
            let error = &answer["ok"]["groups"][0]["results"][0]["error"];
            let (expected, message) = class_code(&negative.class);
            assert_eq!(error["code"], expected, "{}", negative.name);
            assert_eq!(error["message"], message, "{}", negative.name);
        }
        drop(client);
        running.finish().await;
    }
}

#[tokio::test]
async fn a_bad_item_key_fails_its_group_with_a_prefixed_message_and_no_other() {
    let account = vectors::pbkdf2();
    let running = start().await;
    let mut client = unlocked(&running, &account).await;
    let answer = client
        .ask(&decrypt_line(&json!([
            {"item_key": "2.bad", "items": [account.folder_cipher, "x"]},
            {"item_key": account.under_user_key_rejected, "items": [account.folder_cipher]},
            {"items": [account.folder_cipher]}])))
        .await;
    let groups = answer["ok"]["groups"].as_array().unwrap();
    for result in groups[0]["results"].as_array().unwrap() {
        assert_eq!(result["error"]["code"], "invalid_request");
        assert_eq!(
            result["error"]["message"],
            "item key: malformed cipherstring"
        );
    }
    assert_eq!(groups[0]["results"].as_array().unwrap().len(), 2);
    assert_eq!(
        groups[1]["results"][0]["error"]["message"],
        "item key: MAC mismatch"
    );
    assert_eq!(
        result_value(&groups[2]["results"][0]),
        Ok(account.folder_plain)
    );
    drop(client);
    running.finish().await;
}

#[tokio::test]
async fn decrypt_while_locked_fails_as_a_whole_and_an_empty_batch_is_valid_unlocked() {
    let account = vectors::pbkdf2();
    let running = start().await;
    let mut client = Client::greeted(&running.sock).await;
    let locked = client.ask(&decrypt_line(&json!([]))).await;
    assert_eq!(code(&locked), "locked");
    let answer = client
        .try_unlock(&running, &account, &account.password)
        .await;
    assert_eq!(answer["ok"], json!({}));
    let empty = client.ask(&decrypt_line(&json!([]))).await;
    assert_eq!(empty["ok"], json!({"groups": []}));
    let bad = client
        .ask(&json!({"id": 6, "type": "decrypt", "groups": [{"items": [1]}]}).to_string())
        .await;
    assert_eq!(code(&bad), "invalid_request");
    let bad = client
        .ask(&json!({"id": 6, "type": "decrypt"}).to_string())
        .await;
    assert_eq!(code(&bad), "invalid_request");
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
    let answer = client
        .ask(&decrypt_line(&json!([{"items": [account.folder_cipher]}])))
        .await;
    assert_eq!(code(&answer), "locked");
    drop(client);
    running.finish().await;
}

#[tokio::test]
async fn re_unlock_replaces_the_key_and_a_failed_one_keeps_it() {
    let (first, second) = (vectors::pbkdf2(), vectors::argon2id());
    let running = start().await;
    let mut client = unlocked(&running, &first).await;

    // A failed re-unlock still decrypts the first account's vector.
    let failed = client
        .try_unlock(&running, &second, "not the password")
        .await;
    assert_eq!(code(&failed), "wrong_password");
    let kept = client
        .ask(&decrypt_line(&json!([{"items": [first.folder_cipher]}])))
        .await;
    assert_eq!(
        result_value(&kept["ok"]["groups"][0]["results"][0]),
        Ok(first.folder_plain.clone())
    );

    // A good one replaces it.
    let replaced = client.try_unlock(&running, &second, &second.password).await;
    assert_eq!(replaced["ok"], json!({}));
    let old = client
        .ask(&decrypt_line(&json!([{"items": [first.folder_cipher]}])))
        .await;
    assert_eq!(
        old["ok"]["groups"][0]["results"][0]["error"]["message"],
        "MAC mismatch"
    );
    let new = client
        .ask(&decrypt_line(&json!([{"items": [second.folder_cipher]}])))
        .await;
    assert_eq!(
        result_value(&new["ok"]["groups"][0]["results"][0]),
        Ok(second.folder_plain)
    );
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
                r#"{{"id": 7, "type": "decrypt", "groups": [{{"items": ["{}"#,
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
async fn an_answer_over_one_mib_is_too_large_with_the_id_and_the_connection_closes() {
    let account = vectors::pbkdf2();
    let running = start().await;
    let mut client = unlocked(&running, &account).await;
    // 200,000 junk items fit in the request line (4 bytes each) and answer with about 17 MiB.
    let items = vec!["x"; 200_000];
    let line = decrypt_line(&json!([{"items": items}]));
    assert!(line.len() < MAX_LINE_BYTES);
    let answer = client.ask(&line).await;
    assert_eq!(code(&answer), "too_large");
    assert_eq!(answer["id"], 6, "the id is echoed");
    assert!(answer["ok"].is_null(), "no partial results");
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
        decrypt_line(&json!([])),
    );
    client.writer.write_all(burst.as_bytes()).await.unwrap();
    assert_eq!(client.next().await.unwrap()["id"], 20);
    assert_eq!(client.next().await.unwrap()["id"], 21);
    let last = client.next().await.unwrap();
    assert_eq!(last["id"], 6);
    assert_eq!(code(&last), "locked");
    drop(client);
    running.finish().await;
}
