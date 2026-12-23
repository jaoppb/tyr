//! The client against a scripted fake agent on a real socket. Timeouts run on tokio's paused
//! clock: nothing here sleeps.

use std::fs;
use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicU32, Ordering};
use std::time::Duration;

use base64ct::{Base64, Encoding};
use serde_json::{Value, json};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::UnixListener;
use tokio::net::unix::{OwnedReadHalf, OwnedWriteHalf};
use tokio::task::JoinHandle;
use tokio::time::Instant;
use tyr_agent_client::{
    Agent, ConnectError, DecryptGroup, EncryptGroupRef, EncryptItemRef, ItemAnswer, KDF_TIMEOUT,
    LOCAL_TIMEOUT, LockState, NETWORK_TIMEOUT, RequestError, SecretBytes, SignInFields, SignInOk,
    TIMEOUT, Unavailable,
};
use tyr_ipc::{ErrorCode, MAX_LINE_BYTES};

fn scratch() -> PathBuf {
    static N: AtomicU32 = AtomicU32::new(0);
    let dir = std::env::temp_dir().join(format!(
        "tyr-cli-{}-{}",
        std::process::id(),
        N.fetch_add(1, Ordering::Relaxed)
    ));
    fs::DirBuilder::new().mode(0o700).create(&dir).unwrap();
    // The umask is process-wide and another test may be binding; set the mode explicitly.
    fs::set_permissions(&dir, fs::Permissions::from_mode(0o700)).unwrap();
    dir
}

struct Conn {
    reader: BufReader<OwnedReadHalf>,
    writer: OwnedWriteHalf,
}

impl Conn {
    /// The next request line, or `None` when the client hung up.
    async fn request(&mut self) -> Option<Value> {
        let mut line = String::new();
        if self.reader.read_line(&mut line).await.unwrap() == 0 {
            return None;
        }
        assert!(
            line.len() <= MAX_LINE_BYTES,
            "a request line over the limit"
        );
        Some(serde_json::from_str(&line).unwrap())
    }

    async fn send(&mut self, value: &Value) {
        let mut line = value.to_string();
        line.push('\n');
        self.writer.write_all(line.as_bytes()).await.unwrap();
    }

    /// Read the `hello` and answer it.
    async fn hello(&mut self, protocol: u32) {
        self.hello_with(protocol, &[]).await;
    }

    /// Read the `hello` and answer it, announcing `capabilities`.
    async fn hello_with(&mut self, protocol: u32, capabilities: &[&str]) {
        let request = self.request().await.expect("hello");
        assert_eq!(request["type"], "hello");
        self.send(&json!({"id": request["id"], "ok": {
            "protocol": protocol, "build": "0.0.0", "capabilities": capabilities}}))
            .await;
    }
}

/// A fake agent: accepts one connection and runs `script` on it.
fn fake<F, Fut>(dir: &Path, script: F) -> JoinHandle<()>
where
    F: FnOnce(Conn) -> Fut + Send + 'static,
    Fut: std::future::Future<Output = ()> + Send,
{
    let listener = UnixListener::bind(dir.join("agent.sock")).unwrap();
    tokio::spawn(async move {
        let (stream, _) = listener.accept().await.unwrap();
        let (read, writer) = stream.into_split();
        script(Conn {
            reader: BufReader::new(read),
            writer,
        })
        .await;
    })
}

async fn connect(dir: &Path) -> Agent {
    Agent::connect(&dir.join("agent.sock")).await.unwrap()
}

fn password(text: &str) -> SecretBytes {
    SecretBytes::new(text.as_bytes().to_vec())
}

#[tokio::test]
async fn reports_the_status_of_a_healthy_agent() {
    let dir = scratch();
    let agent = fake(&dir, |mut conn| async move {
        conn.hello(2).await;
        let request = conn.request().await.unwrap();
        assert_eq!(request["type"], "status");
        conn.send(&json!({"id": request["id"], "ok": {
            "logged_in": false, "stamp": null, "state": "locked", "idle_timeout_secs": 900,
            "last_sync": null,
            "background_sync": {"state": "off", "last_success": null, "last_failure": null},
            "notifications": "off"}}))
            .await;
    });
    let status = connect(&dir).await.status().await.unwrap();
    assert_eq!(status.state, LockState::Locked);
    assert_eq!(status.idle_timeout_secs, 900);
    agent.await.unwrap();
    fs::remove_dir_all(dir).unwrap();
}

#[tokio::test]
async fn a_missing_socket_file_is_unavailable() {
    let dir = scratch();
    let error = Agent::connect(&dir.join("agent.sock")).await.err().unwrap();
    assert!(
        matches!(error, ConnectError::Unavailable(Unavailable::NoAgent)),
        "{error}"
    );
    fs::remove_dir(dir).unwrap();
}

#[tokio::test]
async fn a_missing_directory_is_unavailable() {
    let dir = scratch();
    let error = Agent::connect(&dir.join("none").join("agent.sock"))
        .await
        .err()
        .unwrap();
    assert!(
        matches!(error, ConnectError::Unavailable(Unavailable::NoAgent)),
        "{error}"
    );
    fs::remove_dir(dir).unwrap();
}

#[tokio::test]
async fn a_dead_socket_file_is_unavailable() {
    let dir = scratch();
    drop(std::os::unix::net::UnixListener::bind(dir.join("agent.sock")).unwrap());
    let error = Agent::connect(&dir.join("agent.sock")).await.err().unwrap();
    assert!(
        matches!(error, ConnectError::Unavailable(Unavailable::NoAgent)),
        "{error}"
    );
    fs::remove_dir_all(dir).unwrap();
}

#[tokio::test]
async fn another_protocol_is_a_version_mismatch() {
    let dir = scratch();
    let agent = fake(&dir, |mut conn| async move { conn.hello(1).await });
    let error = Agent::connect(&dir.join("agent.sock")).await.err().unwrap();
    assert!(
        matches!(error, ConnectError::VersionMismatch { agent_protocol: 1 }),
        "{error}"
    );
    agent.await.unwrap();
    fs::remove_dir_all(dir).unwrap();
}

#[tokio::test(start_paused = true)]
async fn a_silent_agent_times_out_at_hello() {
    let dir = scratch();
    let agent = fake(&dir, |mut conn| async move {
        let _ = conn.request().await;
        tokio::time::sleep(Duration::from_secs(3600)).await;
    });
    let started = Instant::now();
    let error = Agent::connect(&dir.join("agent.sock")).await.err().unwrap();
    assert!(
        matches!(error, ConnectError::Unavailable(Unavailable::Timeout)),
        "{error}"
    );
    assert_eq!(started.elapsed(), TIMEOUT);
    agent.abort();
    fs::remove_dir_all(dir).unwrap();
}

#[tokio::test]
async fn a_closed_connection_is_unavailable() {
    let dir = scratch();
    let agent = fake(&dir, |mut conn| async move {
        let _ = conn.request().await;
    });
    let error = Agent::connect(&dir.join("agent.sock")).await.err().unwrap();
    assert!(
        matches!(error, ConnectError::Unavailable(Unavailable::Closed)),
        "{error}"
    );
    agent.await.unwrap();
    fs::remove_dir_all(dir).unwrap();
}

#[tokio::test]
async fn an_unsafe_directory_is_never_connected_to() {
    let dir = scratch();
    let agent = fake(&dir, |mut conn| async move { conn.hello(2).await });
    fs::set_permissions(&dir, fs::Permissions::from_mode(0o755)).unwrap();
    let error = Agent::connect(&dir.join("agent.sock")).await.err().unwrap();
    assert!(
        matches!(
            error,
            ConnectError::Unavailable(Unavailable::UnsafeLocation(_))
        ),
        "{error}"
    );
    agent.abort();
    fs::set_permissions(&dir, fs::Permissions::from_mode(0o700)).unwrap();
    fs::remove_dir_all(dir).unwrap();
}

#[tokio::test]
async fn unlock_sends_the_contract_fields_and_reports_the_agent_errors() {
    let dir = scratch();
    let agent = fake(&dir, |mut conn| async move {
        conn.hello(2).await;
        let request = conn.request().await.unwrap();
        assert_eq!(request["type"], "unlock");
        assert_eq!(
            request["password"],
            Base64::encode_string(b"example-password")
        );
        assert_eq!(request["stamp"], "c3RhbXA");
        conn.send(&json!({"id": request["id"], "ok": {}})).await;
        let request = conn.request().await.unwrap();
        conn.send(&json!({"id": request["id"], "error": {
            "code": "wrong_password", "message": "the master password is wrong"}}))
            .await;
        // A refused request does not break the handle.
        let request = conn.request().await.unwrap();
        assert_eq!(request["type"], "lock");
        conn.send(&json!({"id": request["id"], "ok": {}})).await;
    });
    let mut client = connect(&dir).await;
    let secret = password("example-password");
    client.unlock(&secret, Some("c3RhbXA")).await.unwrap();
    let error = client.unlock(&secret, Some("c3RhbXA")).await.unwrap_err();
    assert!(
        matches!(
            error,
            RequestError::Agent {
                code: ErrorCode::WrongPassword,
                ..
            }
        ),
        "{error}"
    );
    client.lock().await.unwrap();
    agent.await.unwrap();
    fs::remove_dir_all(dir).unwrap();
}

#[tokio::test]
async fn every_agent_error_code_is_reported_with_its_message() {
    let dir = scratch();
    let codes = [
        ("locked", ErrorCode::Locked),
        ("wrong_password", ErrorCode::WrongPassword),
        ("invalid_request", ErrorCode::InvalidRequest),
        ("unsupported", ErrorCode::Unsupported),
        ("too_large", ErrorCode::TooLarge),
        ("internal", ErrorCode::Internal),
    ];
    let agent = fake(&dir, move |mut conn| async move {
        conn.hello(2).await;
        for (code, _) in codes {
            let request = conn.request().await.unwrap();
            conn.send(&json!({"id": request["id"], "error": {"code": code, "message": "m"}}))
                .await;
        }
    });
    let mut client = connect(&dir).await;
    for (_, expected) in codes {
        let error = client.status().await.unwrap_err();
        let RequestError::Agent { code, message, .. } = error else {
            panic!("not an agent error")
        };
        assert_eq!(code, expected);
        assert_eq!(message, "m");
    }
    agent.await.unwrap();
    fs::remove_dir_all(dir).unwrap();
}

#[tokio::test]
async fn a_wrong_id_or_a_malformed_answer_is_a_protocol_error_and_breaks_the_handle() {
    for answer in [
        json!({"id": 99, "ok": {"state": "locked", "idle_timeout_secs": 1}}),
        json!({"id": null, "ok": {"state": "locked", "idle_timeout_secs": 1}}),
        json!({"id": 2, "ok": {"state": "dancing", "idle_timeout_secs": 1}}),
        json!({"id": 2, "ok": {}, "error": {"code": "internal", "message": "m"}}),
    ] {
        let dir = scratch();
        let agent = fake(&dir, move |mut conn| async move {
            conn.hello(2).await;
            let _ = conn.request().await;
            conn.send(&answer).await;
            let _ = conn.request().await;
        });
        let mut client = connect(&dir).await;
        let error = client.status().await.unwrap_err();
        assert!(matches!(error, RequestError::Protocol(_)), "{error}");
        let after = client.status().await.unwrap_err();
        assert!(matches!(after, RequestError::Closed), "{after}");
        drop(client);
        agent.await.unwrap();
        fs::remove_dir_all(dir).unwrap();
    }
}

#[tokio::test]
async fn a_closed_connection_mid_session_is_closed() {
    let dir = scratch();
    let agent = fake(&dir, |mut conn| async move {
        conn.hello(2).await;
        let _ = conn.request().await;
    });
    let mut client = connect(&dir).await;
    let error = client.lock().await.unwrap_err();
    assert!(matches!(error, RequestError::Closed), "{error}");
    agent.await.unwrap();
    fs::remove_dir_all(dir).unwrap();
}

#[tokio::test(start_paused = true)]
async fn a_request_times_out_after_two_seconds_and_the_handle_is_then_closed() {
    let dir = scratch();
    let agent = fake(&dir, |mut conn| async move {
        conn.hello(2).await;
        let _ = conn.request().await;
        tokio::time::sleep(Duration::from_secs(3600)).await;
    });
    let mut client = connect(&dir).await;
    let started = Instant::now();
    let error = client.status().await.unwrap_err();
    assert!(matches!(error, RequestError::Timeout), "{error}");
    assert_eq!(started.elapsed(), TIMEOUT);
    let after = client.lock().await.unwrap_err();
    assert!(matches!(after, RequestError::Closed), "{after}");
    agent.abort();
    fs::remove_dir_all(dir).unwrap();
}

#[tokio::test(start_paused = true)]
async fn each_class_of_request_has_its_time_bound() {
    for (class, limit) in [
        ("quick", TIMEOUT),
        ("local", LOCAL_TIMEOUT),
        ("kdf", KDF_TIMEOUT),
        ("network", NETWORK_TIMEOUT),
    ] {
        let dir = scratch();
        let agent = fake(&dir, |mut conn| async move {
            conn.hello(2).await;
            let _ = conn.request().await;
            tokio::time::sleep(Duration::from_secs(3600)).await;
        });
        let mut client = connect(&dir).await;
        let started = Instant::now();
        let error = match class {
            "quick" => client.account().await.err(),
            "local" => client.sign_out().await.err(),
            "kdf" => client.unlock(&password("pw"), None).await.err(),
            _ => client.sync().await.err(),
        }
        .unwrap();
        assert!(matches!(error, RequestError::Timeout), "{error}");
        assert_eq!(started.elapsed(), limit, "{class}");
        agent.abort();
        fs::remove_dir_all(dir).unwrap();
    }
}

#[tokio::test]
async fn a_sign_in_carries_the_fields_and_a_check_carries_no_secret() {
    let dir = scratch();
    let agent = fake(&dir, |mut conn| async move {
        conn.hello(2).await;
        let check = conn.request().await.unwrap();
        assert_eq!(check["type"], "sign-in");
        assert_eq!(check["check"], true);
        assert!(check.get("password").is_none() && check.get("totp_code").is_none());
        conn.send(
            &json!({"id": check["id"], "error": {"code": "usage", "detail":
            "email_required", "message": "m"}}),
        )
        .await;
        let request = conn.request().await.unwrap();
        assert_eq!(request["server"], "https://vault.example.test");
        assert_eq!(request["email"], Value::Null);
        assert_eq!(request["password"], Base64::encode_string(b"pw"));
        assert_eq!(request["totp_code"], Base64::encode_string(b"123456"));
        conn.send(&json!({"id": request["id"], "ok": {"outcome": "two_factor_required"}}))
            .await;
    });
    let mut client = connect(&dir).await;
    let fields = SignInFields {
        server: Some("https://vault.example.test".to_owned()),
        ..SignInFields::default()
    };
    let error = client.check_sign_in(&fields).await.unwrap_err();
    assert!(
        matches!(&error, RequestError::Agent { detail: Some(detail), .. } if detail == "email_required"),
        "{error}"
    );
    let answer = client
        .sign_in(&fields, &password("pw"), Some(&password("123456")))
        .await
        .unwrap();
    assert_eq!(answer, SignInOk::TwoFactorRequired);
    agent.await.unwrap();
    fs::remove_dir_all(dir).unwrap();
}
fn big_group(key: Option<&str>, items: usize, len: usize, tag: &str) -> DecryptGroup {
    DecryptGroup {
        item_key: key.map(str::to_owned),
        items: (0..items).map(|n| format!("{tag}{n:0len$}")).collect(),
    }
}

/// A fake agent that answers every `decrypt` with the first 11 bytes of each item as the value (a
/// real plaintext is never longer than its cipherstring) and records the shape of each request.
type Shape = Vec<(Option<String>, usize)>;

fn echo_agent(dir: &Path) -> JoinHandle<Vec<Shape>> {
    let listener = UnixListener::bind(dir.join("agent.sock")).unwrap();
    tokio::spawn(async move {
        let (stream, _) = listener.accept().await.unwrap();
        let (read, writer) = stream.into_split();
        let mut conn = Conn {
            reader: BufReader::new(read),
            writer,
        };
        conn.hello(2).await;
        let mut shapes = Vec::new();
        while let Some(request) = conn.request().await {
            assert_eq!(request["type"], "decrypt");
            let mut shape = Vec::new();
            let groups: Vec<Value> = request["groups"]
                .as_array()
                .unwrap()
                .iter()
                .map(|group| {
                    let items = group["items"].as_array().unwrap();
                    shape.push((group["item_key"].as_str().map(str::to_owned), items.len()));
                    json!({"results": items.iter().map(|item| json!({
                        "value": Base64::encode_string(&item.as_str().unwrap().as_bytes()[..11])}))
                        .collect::<Vec<_>>()})
                })
                .collect();
            shapes.push(shape);
            conn.send(&json!({"id": request["id"], "ok": {"groups": groups}}))
                .await;
        }
        shapes
    })
}

fn texts(results: &[Vec<ItemAnswer>]) -> Vec<Vec<String>> {
    results
        .iter()
        .map(|group| {
            group
                .iter()
                .map(|item| match item {
                    ItemAnswer::Value(value) => {
                        String::from_utf8(value.expose_bytes().to_vec()).unwrap()
                    }
                    ItemAnswer::Error(_) => panic!("an error result"),
                })
                .collect()
        })
        .collect()
}

#[tokio::test]
async fn a_batch_over_one_mib_is_split_in_order_repeating_the_item_key() {
    let dir = scratch();
    let agent = echo_agent(&dir);
    let mut client = connect(&dir).await;
    let groups = vec![
        big_group(None, 3, 20, "a"),
        big_group(Some("2.key|key|key"), 25_000, 100, "b"),
        DecryptGroup {
            item_key: None,
            items: vec![],
        },
        big_group(None, 2, 20, "c"),
    ];
    let results = client.decrypt(&groups).await.unwrap();
    let expected: Vec<Vec<String>> = groups
        .iter()
        .map(|g| g.items.iter().map(|item| item[..11].to_owned()).collect())
        .collect();
    assert_eq!(texts(&results), expected);
    drop(client);
    let shapes = agent.await.unwrap();
    assert!(shapes.len() >= 3, "{} requests", shapes.len());
    let keyed: Vec<&(Option<String>, usize)> = shapes
        .iter()
        .flatten()
        .filter(|(key, _)| key.is_some())
        .collect();
    assert!(keyed.len() >= 3, "the big group was cut");
    assert!(
        keyed
            .iter()
            .all(|(key, _)| key.as_deref() == Some("2.key|key|key"))
    );
    assert_eq!(keyed.iter().map(|(_, n)| n).sum::<usize>(), 25_000);
    fs::remove_dir_all(dir).unwrap();
}

#[tokio::test]
async fn a_small_batch_is_one_request_and_an_empty_one_is_too() {
    let dir = scratch();
    let agent = echo_agent(&dir);
    let mut client = connect(&dir).await;
    let groups = vec![
        big_group(None, 2, 10, "a"),
        big_group(Some("k"), 1, 10, "b"),
    ];
    let results = client.decrypt(&groups).await.unwrap();
    assert_eq!(
        texts(&results).iter().map(Vec::len).collect::<Vec<_>>(),
        [2, 1]
    );
    assert!(client.decrypt(&[]).await.unwrap().is_empty());
    drop(client);
    let shapes = agent.await.unwrap();
    assert_eq!(shapes.len(), 2);
    assert_eq!(shapes[0].len(), 2);
    assert_eq!(shapes[1].len(), 0);
    fs::remove_dir_all(dir).unwrap();
}

#[tokio::test]
async fn one_cipherstring_that_cannot_fit_is_oversized_and_nothing_is_sent() {
    let dir = scratch();
    let agent = echo_agent(&dir);
    let mut client = connect(&dir).await;
    let groups = vec![
        big_group(None, 1, 10, "a"),
        DecryptGroup {
            item_key: None,
            items: vec!["z".repeat(MAX_LINE_BYTES)],
        },
    ];
    let error = client.decrypt(&groups).await.unwrap_err();
    assert!(matches!(error, RequestError::Oversized), "{error}");
    // The handle still works: nothing was sent, nothing is broken.
    assert!(client.decrypt(&groups[..1]).await.is_ok());
    drop(client);
    let shapes = agent.await.unwrap();
    assert_eq!(shapes.len(), 1, "only the second call reached the agent");
    fs::remove_dir_all(dir).unwrap();
}

#[tokio::test]
async fn a_request_level_failure_of_any_chunk_fails_the_whole_call() {
    let dir = scratch();
    let agent = fake(&dir, |mut conn| async move {
        conn.hello(2).await;
        let request = conn.request().await.unwrap();
        let items = request["groups"][0]["items"].as_array().unwrap().len();
        conn.send(&json!({"id": request["id"], "ok": {"groups": [
            {"results": vec![json!({"value": "YQ=="}); items]}]}}))
            .await;
        let request = conn.request().await.unwrap();
        conn.send(&json!({"id": request["id"], "error": {"code": "locked", "message": "m"}}))
            .await;
    });
    let mut client = connect(&dir).await;
    let groups = vec![big_group(None, 25_000, 100, "a")];
    let error = client.decrypt(&groups).await.unwrap_err();
    assert!(
        matches!(
            error,
            RequestError::Agent {
                code: ErrorCode::Locked,
                ..
            }
        ),
        "{error}"
    );
    agent.await.unwrap();
    fs::remove_dir_all(dir).unwrap();
}

#[tokio::test]
async fn an_answer_with_the_wrong_shape_is_a_protocol_error() {
    let dir = scratch();
    let agent = fake(&dir, |mut conn| async move {
        conn.hello(2).await;
        let request = conn.request().await.unwrap();
        conn.send(&json!({"id": request["id"], "ok": {"groups": [
            {"results": [{"value": "YQ=="}]}]}}))
            .await;
    });
    let mut client = connect(&dir).await;
    let groups = vec![big_group(None, 2, 10, "a")];
    let error = client.decrypt(&groups).await.unwrap_err();
    assert!(matches!(error, RequestError::Protocol(_)), "{error}");
    agent.await.unwrap();
    fs::remove_dir_all(dir).unwrap();
}

fn encrypt_group<'a>(
    new_item_key: bool,
    values: &'a [&'a [u8]],
    totp: bool,
) -> EncryptGroupRef<'a> {
    EncryptGroupRef {
        item_key: None,
        new_item_key,
        items: values
            .iter()
            .map(|value| EncryptItemRef {
                value,
                totp,
                same_as: None,
            })
            .collect(),
    }
}

const CIPHER: &str = "2.EBESExQVFhcYGRobHB0eHw==|gBGT7DO0pbcs2JKuccNFYw==|a5b5AKuiDlouNZDYeBcFljErmcAzroWSIv/rL0kB9CA=";

#[tokio::test]
async fn encrypt_sends_the_values_as_base64_and_reads_the_answer() {
    let dir = scratch();
    let agent = fake(&dir, |mut conn| async move {
        conn.hello(2).await;
        let request = conn.request().await.unwrap();
        assert_eq!(request["type"], "encrypt");
        assert_eq!(
            request["groups"],
            json!([{"new_item_key": true, "items": [
                {"value": "YQ=="}, {"value": "Yg==", "kind": "totp"}]}])
        );
        conn.send(&json!({"id": request["id"], "ok": {"groups": [{
            "item_key": CIPHER,
            "results": [{"cipher": CIPHER},
                {"error": {"code": "unsupported", "message": "unsupported TOTP secret"}}]}]}}))
            .await;
    });
    let mut agent_handle = connect(&dir).await;
    let group = EncryptGroupRef {
        item_key: None,
        new_item_key: true,
        items: vec![
            EncryptItemRef {
                value: b"a",
                totp: false,
                same_as: None,
            },
            EncryptItemRef {
                value: b"b",
                totp: true,
                same_as: None,
            },
        ],
    };
    let answer = agent_handle.encrypt(&[group]).await.unwrap();
    assert_eq!(answer.groups[0].item_key.as_deref(), Some(CIPHER));
    assert_eq!(answer.groups[0].results.len(), 2);
    agent.await.unwrap();
    fs::remove_dir_all(dir).unwrap();
}

#[tokio::test]
async fn a_request_level_unsupported_answer_is_an_agent_error() {
    let dir = scratch();
    let agent = fake(&dir, |mut conn| async move {
        conn.hello(2).await;
        let request = conn.request().await.unwrap();
        conn.send(&json!({"id": request["id"], "error": {
            "code": "unsupported", "message": "this request is not implemented"}}))
            .await;
    });
    let mut handle = connect(&dir).await;
    let error = handle.encrypt(&[]).await.unwrap_err();
    assert!(
        matches!(
            error,
            RequestError::Agent {
                code: ErrorCode::Unsupported,
                ..
            }
        ),
        "{error}"
    );
    agent.await.unwrap();
    fs::remove_dir_all(dir).unwrap();
}

#[tokio::test]
async fn an_answer_of_the_wrong_shape_is_a_protocol_error() {
    for answer in [
        // Too few groups.
        json!({"groups": []}),
        // Too few results.
        json!({"groups": [{"results": []}]}),
        // A key that was not asked for.
        json!({"groups": [{"item_key": CIPHER, "results": [{"cipher": CIPHER}]}]}),
        // A result that is both a cipher and an error.
        json!({"groups": [{"results": [{"cipher": CIPHER, "error": {"code": "internal", "message": "m"}}]}]}),
    ] {
        let dir = scratch();
        let agent = fake(&dir, move |mut conn| async move {
            conn.hello(2).await;
            let request = conn.request().await.unwrap();
            conn.send(&json!({"id": request["id"], "ok": answer})).await;
        });
        let mut handle = connect(&dir).await;
        let values: [&[u8]; 1] = [b"a"];
        let error = handle
            .encrypt(&[encrypt_group(false, &values, false)])
            .await
            .unwrap_err();
        assert!(matches!(error, RequestError::Protocol(_)), "{error}");
        agent.await.unwrap();
        fs::remove_dir_all(dir).unwrap();
    }
}

#[tokio::test]
async fn a_batch_over_one_mib_by_request_or_by_answer_writes_nothing() {
    let big = vec![b'x'; 800_000];
    let small: Vec<&[u8]> = vec![b""; 20_000];
    for (label, groups) in [
        // 800,000 bytes are 1,066,668 base64 characters.
        (
            "request",
            vec![encrypt_group(false, &[big.as_slice()], false)],
        ),
        // 20,000 empty values: a 260 KB request that answers with 2 MB.
        ("answer", vec![encrypt_group(false, &small, false)]),
    ] {
        let dir = scratch();
        let agent = fake(&dir, |mut conn| async move {
            conn.hello(2).await;
            assert!(conn.request().await.is_none(), "nothing was written");
        });
        let mut handle = connect(&dir).await;
        let error = handle.encrypt(&groups).await.unwrap_err();
        assert!(matches!(error, RequestError::Oversized), "{label}: {error}");
        drop(handle);
        agent.await.unwrap();
        fs::remove_dir_all(dir).unwrap();
    }
}

fn comparing(value: &'static [u8]) -> EncryptGroupRef<'static> {
    EncryptGroupRef {
        item_key: None,
        new_item_key: false,
        items: vec![EncryptItemRef {
            value,
            totp: false,
            same_as: Some(CIPHER),
        }],
    }
}

/// `same_as` never reaches an agent that would ignore it.
#[tokio::test]
async fn same_as_is_sent_and_an_answer_without_same_is_a_protocol_error() {
    for (result, good) in [
        (json!({"cipher": CIPHER, "same": true}), true),
        (json!({"cipher": CIPHER}), false),
    ] {
        let dir = scratch();
        let agent = fake(&dir, |mut conn| async move {
            conn.hello(2).await;
            let request = conn.request().await.unwrap();
            assert_eq!(request["groups"][0]["items"][0]["same_as"], CIPHER);
            conn.send(&json!({"id": request["id"],
                "ok": {"groups": [{"results": [result]}]}}))
                .await;
        });
        let mut handle = connect(&dir).await;
        let answer = handle.encrypt(&[comparing(b"a")]).await;
        assert_eq!(answer.is_ok(), good);
        agent.await.unwrap();
        fs::remove_dir_all(dir).unwrap();
    }
}

/// P8 of #192: once per command, only for the network class, and the request goes on.
#[tokio::test(start_paused = true)]
async fn a_slow_server_is_told_once_and_the_request_still_answers() {
    let dir = scratch();
    let agent = fake(&dir, |mut conn| async move {
        conn.hello(2).await;
        for delay in [1, 8, 8] {
            let request = conn.request().await.unwrap();
            tokio::time::sleep(Duration::from_secs(delay)).await;
            conn.send(
                &json!({"id": request["id"], "ok": {"items": 0, "folders": 0,
                "synced_at": "2026-01-15T10:30:00Z", "skipped": 0, "unreadable": 0}}),
            )
            .await;
        }
    });
    let mut client = connect(&dir).await;
    let told = Arc::new(AtomicU32::new(0));
    let count = Arc::clone(&told);
    client.on_slow(Duration::from_secs(2), move || {
        count.fetch_add(1, Ordering::SeqCst);
    });
    client.sync().await.unwrap();
    assert_eq!(told.load(Ordering::SeqCst), 0, "answered in time");
    client.sync().await.unwrap();
    client.sync().await.unwrap();
    assert_eq!(told.load(Ordering::SeqCst), 1, "once");
    agent.await.unwrap();
    fs::remove_dir_all(dir).unwrap();
}
