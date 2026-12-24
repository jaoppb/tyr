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
    Agent, CacheState, ConnectError, FolderCreateBody, KDF_TIMEOUT, LOCAL_TIMEOUT, LockState,
    NETWORK_TIMEOUT, RequestError, SecretBytes, Secrets, SignInFields, SignInOk, TIMEOUT,
    Unavailable, WriteBody, WriteRequest,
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

fn create_folder(check: bool) -> WriteRequest {
    WriteRequest {
        check,
        stamp: (!check).then(|| "stamp".to_owned()),
        body: WriteBody::FolderCreate(FolderCreateBody {
            name: "example-folder".to_owned(),
        }),
        secrets: Secrets::default(),
    }
}

/// `ipc-contract.md` section 8.2: a write that was sent and got no answer may have been applied,
/// which a check never is.
#[tokio::test]
async fn a_write_whose_answer_never_comes_is_unconfirmed_and_a_check_is_closed() {
    for check in [false, true] {
        let dir = scratch();
        let agent = fake(&dir, |mut conn| async move {
            conn.hello(2).await;
            let _ = conn.request().await;
        });
        let mut client = connect(&dir).await;
        let request = create_folder(check);
        if check {
            let error = client.check_write(&request).await.unwrap_err();
            assert!(matches!(error, RequestError::Closed), "{error}");
        } else {
            let error = client.write(&request).await.unwrap_err();
            assert!(matches!(error, RequestError::Unconfirmed), "{error}");
        }
        agent.await.unwrap();
        fs::remove_dir_all(dir).unwrap();
    }
}

#[tokio::test(start_paused = true)]
async fn a_write_waits_for_the_network_bound_and_then_is_unconfirmed() {
    let dir = scratch();
    let agent = fake(&dir, |mut conn| async move {
        conn.hello(2).await;
        let _ = conn.request().await;
        tokio::time::sleep(Duration::from_secs(3600)).await;
    });
    let mut client = connect(&dir).await;
    let started = Instant::now();
    let error = client.write(&create_folder(false)).await.unwrap_err();
    assert!(matches!(error, RequestError::Unconfirmed), "{error}");
    assert_eq!(started.elapsed(), NETWORK_TIMEOUT);
    agent.abort();
    fs::remove_dir_all(dir).unwrap();
}

#[tokio::test]
async fn a_write_answer_is_read_with_its_cache_state() {
    let dir = scratch();
    let agent = fake(&dir, |mut conn| async move {
        conn.hello(2).await;
        let request = conn.request().await.unwrap();
        assert_eq!(request["type"], "folder-create");
        assert_eq!(request["stamp"], "stamp");
        assert_eq!(request["name"], "example-folder");
        let answer = json!({"id": request["id"], "ok": {"id": null, "cache": "stale"}});
        conn.send(&answer).await;
    });
    let mut client = connect(&dir).await;
    let written = client.write(&create_folder(false)).await.unwrap();
    assert_eq!((written.id, written.cache), (None, CacheState::Stale));
    agent.await.unwrap();
    fs::remove_dir_all(dir).unwrap();
}
