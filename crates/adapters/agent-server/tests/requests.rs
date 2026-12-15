//! `unlock`, `lock`, `password-hash` and `decrypt` over a real socket with the vectors of
//! `bitwarden-contracts/vectors.json`, both accounts at their full KDF parameters, and the
//! negative cases. Synthetic values only (`TM-LEAK-7`).

mod common;

use common::{
    Account, Client, decrypt_line, hash_line, kdf_json, result_value, start, unlock_line,
    unlock_with, unlocked, vectors,
};
use serde_json::{Value, json};
use tokio::io::AsyncWriteExt;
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
async fn the_email_is_trimmed_and_lowercased_by_the_agent() {
    let account = vectors::argon2id();
    let running = start().await;
    let mut client = Client::greeted(&running.sock).await;
    let messy = json!({"id": 3, "type": "unlock", "password": common::b64(&account.password),
        "kdf": kdf_json(account.kdf), "email": format!("  {}  ", account.email.to_uppercase()),
        "protected_key": account.protected_key})
    .to_string();
    assert_eq!(client.ask(&messy).await, json!({"id": 3, "ok": {}}));
    assert_eq!(client.status().await, "unlocked");
    drop(client);
    running.finish().await;
}

#[tokio::test]
async fn a_wrong_password_is_refused_and_changes_nothing() {
    let account = vectors::pbkdf2();
    let running = start().await;
    let mut client = Client::greeted(&running.sock).await;
    let answer = client
        .ask(&unlock_with(
            &account,
            "not the password",
            &account.protected_key,
        ))
        .await;
    assert_eq!(code(&answer), "wrong_password");
    assert_eq!(answer["id"], 3);
    assert_eq!(client.status().await, "locked");
    drop(client);
    running.finish().await;
}

#[tokio::test]
async fn the_protected_key_negatives_map_to_their_codes() {
    let account = vectors::argon2id();
    let running = start().await;
    let mut client = Client::greeted(&running.sock).await;
    for negative in &account.user_negatives {
        let answer = client
            .ask(&unlock_with(
                &account,
                &account.password,
                &negative.cipherstring,
            ))
            .await;
        let expected = match negative.class.as_str() {
            "mac_mismatch" => "wrong_password",
            "unsupported_type" | "unknown_type" => "unsupported",
            "malformed" => "invalid_request",
            other => panic!("{other}"),
        };
        assert_eq!(code(&answer), expected, "{}", negative.name);
    }
    assert_eq!(client.status().await, "locked");
    drop(client);
    running.finish().await;
}

fn unlock_with_kdf(account: &Account, kdf: &Value) -> String {
    json!({"id": 4, "type": "unlock", "password": common::b64(&account.password), "kdf": kdf,
        "email": account.email, "protected_key": account.protected_key})
    .to_string()
}

#[tokio::test]
async fn every_kdf_parameter_is_refused_one_outside_its_bounds() {
    let account = vectors::pbkdf2();
    let running = start().await;
    let mut client = Client::greeted(&running.sock).await;
    let pbkdf2 = |iterations: u32| json!({"kind": "pbkdf2", "params": {"iterations": iterations}});
    let argon = |iterations: u32, memory_mib: u32, parallelism: u32| {
        json!({"kind": "argon2id", "params": {
            "iterations": iterations, "memory_mib": memory_mib, "parallelism": parallelism}})
    };
    let outside = [
        (pbkdf2(4_999), "PBKDF2 iterations"),
        (pbkdf2(10_000_001), "PBKDF2 iterations"),
        (argon(1, 32, 2), "Argon2id iterations"),
        (argon(21, 32, 2), "Argon2id iterations"),
        (argon(3, 15, 2), "Argon2id memory (MiB)"),
        (argon(3, 2_049, 2), "Argon2id memory (MiB)"),
        (argon(3, 32, 0), "Argon2id parallelism"),
        (argon(3, 32, 33), "Argon2id parallelism"),
    ];
    for (kdf, parameter) in outside {
        let answer = client.ask(&unlock_with_kdf(&account, &kdf)).await;
        assert_eq!(code(&answer), "unsupported", "{kdf}");
        let message = answer["error"]["message"].as_str().unwrap();
        assert!(message.contains(parameter), "{message}");
        // The same bounds apply to password-hash.
        let hash = json!({"id": 5, "type": "password-hash", "password": common::b64("x"),
            "kdf": kdf, "email": "a@b.c"})
        .to_string();
        assert_eq!(code(&client.ask(&hash).await), "unsupported", "{kdf}");
    }
    assert_eq!(client.status().await, "locked");
    drop(client);
    running.finish().await;
}

#[tokio::test]
async fn an_out_of_range_kdf_is_reported_before_a_malformed_key() {
    let account = vectors::pbkdf2();
    let running = start().await;
    let mut client = Client::greeted(&running.sock).await;
    let line = json!({"id": 4, "type": "unlock", "password": common::b64("x"),
        "kdf": {"kind": "pbkdf2", "params": {"iterations": 4999}},
        "email": account.email, "protected_key": "garbage"})
    .to_string();
    let answer = client.ask(&line).await;
    assert_eq!(code(&answer), "unsupported");
    drop(client);
    running.finish().await;
}

#[tokio::test]
async fn invalid_unlock_requests_are_refused() {
    let account = vectors::pbkdf2();
    let running = start().await;
    let mut client = Client::greeted(&running.sock).await;
    let good = |field: &str, value: Value| -> String {
        let mut line = serde_json::from_str::<Value>(&unlock_line(&account)).unwrap();
        if value.is_null() {
            line.as_object_mut().unwrap().remove(field);
        } else {
            line[field] = value;
        }
        line.to_string()
    };
    let cases = [
        good("password", Value::Null),
        good("kdf", Value::Null),
        good("email", Value::Null),
        good("protected_key", Value::Null),
        good("password", json!("not base64!")),
        good("password", json!("YQ")),
        good("password", json!(7)),
        good("email", json!(7)),
        good("kdf", json!({"kind": "pbkdf2"})),
        good(
            "kdf",
            json!({"kind": "pbkdf2", "params": {"iterations": 5_000_000_000_u64}}),
        ),
        good(
            "kdf",
            json!({"kind": "pbkdf2", "params": {"iterations": 5000.5}}),
        ),
        good(
            "kdf",
            json!({"kind": "pbkdf2", "params": {"iterations": -5000}}),
        ),
        good(
            "kdf",
            json!({"kind": "pbkdf2", "params": {"iterations": "5000"}}),
        ),
        good(
            "kdf",
            json!({"kind": "argon2id", "params": {"iterations": 3}}),
        ),
        good("protected_key", json!("not a cipherstring")),
        good("protected_key", json!(5)),
    ];
    for line in cases {
        let answer = client.ask(&line).await;
        assert_eq!(code(&answer), "invalid_request", "{line}");
        assert_eq!(answer["id"], 3, "the id is echoed");
    }
    assert_eq!(client.status().await, "locked");
    drop(client);
    running.finish().await;
}

#[tokio::test]
async fn a_protected_key_that_verifies_but_is_not_64_bytes_is_invalid_and_the_agent_stays_locked() {
    let account = vectors::pbkdf2();
    let running = start().await;
    let mut client = Client::greeted(&running.sock).await;
    let answer = client
        .ask(&unlock_with(
            &account,
            &account.password,
            vectors::SHORT_PROTECTED_KEY,
        ))
        .await;
    assert_eq!(code(&answer), "invalid_request");
    assert_eq!(answer["error"]["message"], "the protected key is invalid");
    assert_eq!(client.status().await, "locked");
    assert!(!running.probe.holds_key());
    drop(client);
    running.finish().await;
}

#[tokio::test]
async fn an_unknown_kdf_kind_is_unsupported() {
    let account = vectors::pbkdf2();
    let running = start().await;
    let mut client = Client::greeted(&running.sock).await;
    let answer = client
        .ask(&unlock_with_kdf(
            &account,
            &json!({"kind": "scrypt", "params": {"n": 1}}),
        ))
        .await;
    assert_eq!(code(&answer), "unsupported");
    drop(client);
    running.finish().await;
}

#[tokio::test]
async fn password_hash_matches_the_vector_works_locked_and_does_not_unlock() {
    for account in [vectors::pbkdf2(), vectors::argon2id()] {
        let running = start().await;
        let mut client = Client::greeted(&running.sock).await;
        let answer = client.ask(&hash_line(&account)).await;
        assert_eq!(
            answer["ok"]["hash"], account.hash_base64,
            "{}",
            account.suffix
        );
        assert_eq!(answer["id"], 5);
        assert_eq!(client.status().await, "locked");
        drop(client);
        running.finish().await;
    }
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
    assert_eq!(client.ask(&unlock_line(&account)).await["ok"], json!({}));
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
        .ask(&unlock_with(
            &second,
            "not the password",
            &second.protected_key,
        ))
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
    assert_eq!(client.ask(&unlock_line(&second)).await["ok"], json!({}));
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
    a.send(&unlock_line(&account)).await;
    b.send(&hash_line(&account)).await;
    assert_eq!(a.next().await.unwrap()["ok"], json!({}));
    assert_eq!(b.next().await.unwrap()["ok"]["hash"], account.hash_base64);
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
