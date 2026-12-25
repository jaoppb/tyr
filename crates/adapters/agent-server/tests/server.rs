//! The agent server over a real socket, driven by a raw NDJSON client built on the socket only.

mod common;

use std::fs;
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::Path;

use common::{Client, HELLO, keyring, scratch, start};
use serde_json::{Value, json};
use tokio::io::AsyncWriteExt;
use tokio::sync::oneshot;
use tyr_agent_server::Timings;
use tyr_agent_server::{StartError, bind};
use tyr_ipc::MAX_LINE_BYTES;

#[tokio::test]
async fn hello_then_status() {
    let running = start().await;
    let mut client = Client::connect(&running.sock).await;
    let hello = client.ask(HELLO).await;
    assert_eq!(
        hello,
        json!({"id": 1, "ok": {"protocol": 2, "build": env!("CARGO_PKG_VERSION"), "capabilities": []}})
    );
    let status = client.ask(r#"{"id": "s", "type": "status"}"#).await;
    assert_eq!(
        status,
        json!({"id": "s", "ok": {"logged_in": false, "stamp": null, "state": "locked",
            "idle_timeout_secs": 900, "last_sync": null,
            "background_sync": {"state": "off", "last_success": null, "last_failure": null},
            "notifications": "off"}})
    );
    drop(client);
    running.finish().await;
}

#[tokio::test]
async fn status_before_hello_is_invalid() {
    let running = start().await;
    let mut client = Client::connect(&running.sock).await;
    let answer = client.ask(r#"{"id": 2, "type": "status"}"#).await;
    assert_eq!(answer["error"]["code"], "invalid_request");
    assert_eq!(answer["id"], 2);
    drop(client);
    running.finish().await;
}

#[tokio::test]
async fn a_malformed_line_leaves_the_connection_usable() {
    let running = start().await;
    let mut client = Client::connect(&running.sock).await;
    let answer = client.ask("this is not json").await;
    assert_eq!(answer["error"]["code"], "invalid_request");
    assert_eq!(answer["id"], Value::Null);
    let answer = client.ask(HELLO).await;
    assert!(answer["ok"].is_object());
    drop(client);
    running.finish().await;
}

#[tokio::test]
async fn a_line_over_one_mib_is_answered_then_closed() {
    let running = start().await;
    let mut client = Client::connect(&running.sock).await;
    client
        .writer
        .write_all(&vec![b'a'; MAX_LINE_BYTES + 1])
        .await
        .unwrap();
    let answer = client.next().await.expect("too_large answer");
    assert_eq!(answer["error"]["code"], "too_large");
    assert_eq!(answer["id"], Value::Null);
    assert!(client.next().await.is_none(), "the connection is closed");
    running.finish().await;
}

#[tokio::test]
async fn hello_with_another_protocol_is_answered_then_closed() {
    let running = start().await;
    let mut client = Client::connect(&running.sock).await;
    let answer = client
        .ask(r#"{"id": 1, "type": "hello", "protocol": 1}"#)
        .await;
    // The agent answers with its own version, then closes.
    assert_eq!(answer["ok"]["protocol"], 2);
    assert!(client.next().await.is_none(), "the connection is closed");
    running.finish().await;
}

#[tokio::test]
async fn a_second_hello_is_answered_again() {
    let running = start().await;
    let mut client = Client::connect(&running.sock).await;
    client.ask(HELLO).await;
    assert!(client.ask(HELLO).await["ok"].is_object());
    drop(client);
    running.finish().await;
}

#[tokio::test]
async fn an_unknown_request_is_unsupported_and_the_connection_stays_open() {
    let running = start().await;
    let mut client = Client::connect(&running.sock).await;
    client.ask(HELLO).await;
    let answer = client.ask(r#"{"id": 9, "type": "no-such-type"}"#).await;
    assert_eq!(answer["error"]["code"], "unsupported");
    assert!(client.ask(r#"{"id": 10, "type": "status"}"#).await["ok"].is_object());
    drop(client);
    running.finish().await;
}

#[tokio::test]
async fn requests_before_hello_are_invalid() {
    let running = start().await;
    let mut client = Client::connect(&running.sock).await;
    for kind in ["unlock", "lock", "password-hash", "decrypt"] {
        let answer = client
            .ask(&format!(r#"{{"id": 9, "type": "{kind}"}}"#))
            .await;
        assert_eq!(answer["error"]["code"], "invalid_request", "{kind}");
    }
    drop(client);
    running.finish().await;
}

#[tokio::test]
async fn two_connections_are_served_at_once() {
    let running = start().await;
    let mut a = Client::connect(&running.sock).await;
    let mut b = Client::connect(&running.sock).await;
    a.send(HELLO).await;
    b.send(HELLO).await;
    assert!(b.next().await.unwrap()["ok"].is_object());
    assert!(a.next().await.unwrap()["ok"].is_object());
    drop((a, b));
    running.finish().await;
}

#[tokio::test]
async fn the_socket_is_0600_in_a_0700_directory() {
    let running = start().await;
    let mode = |p: &Path| fs::symlink_metadata(p).unwrap().mode() & 0o7777;
    assert_eq!(mode(&running.sock), 0o600);
    assert_eq!(mode(&running.dir), 0o700);
    running.finish().await;
}

#[tokio::test]
async fn a_missing_directory_is_created_with_mode_0700() {
    let base = scratch();
    let sock = base.join("tyr").join("agent.sock");
    let server = bind(
        &sock,
        keyring(),
        common::backend::Nothing(std::sync::Arc::default(), std::sync::Arc::default()),
        Timings::off(),
    )
    .await
    .unwrap();
    assert_eq!(
        fs::metadata(base.join("tyr")).unwrap().mode() & 0o7777,
        0o700
    );
    let (stop, rx) = oneshot::channel::<()>();
    let task = tokio::spawn(server.serve(async {
        let _ = rx.await;
    }));
    let _ = stop.send(());
    task.await.unwrap();
    fs::remove_dir(base.join("tyr")).unwrap();
    fs::remove_dir(base).unwrap();
}

#[tokio::test]
async fn a_directory_with_a_looser_mode_is_refused() {
    let dir = scratch();
    fs::set_permissions(&dir, fs::Permissions::from_mode(0o755)).unwrap();
    let result = bind(
        &dir.join("agent.sock"),
        keyring(),
        common::backend::Nothing(std::sync::Arc::default(), std::sync::Arc::default()),
        Timings::off(),
    )
    .await;
    assert!(matches!(result, Err(StartError::Unsafe(_))));
    fs::remove_dir(dir).unwrap();
}

#[tokio::test]
async fn a_stale_socket_file_is_replaced() {
    let dir = scratch();
    let sock = dir.join("agent.sock");
    drop(std::os::unix::net::UnixListener::bind(&sock).unwrap());
    assert!(sock.exists(), "the dead socket file is left behind");
    let server = bind(
        &sock,
        keyring(),
        common::backend::Nothing(std::sync::Arc::default(), std::sync::Arc::default()),
        Timings::off(),
    )
    .await
    .unwrap();
    drop(server);
    fs::remove_file(&sock).unwrap();
    fs::remove_dir(dir).unwrap();
}

#[tokio::test]
async fn a_file_that_is_not_a_socket_is_refused() {
    let dir = scratch();
    let sock = dir.join("agent.sock");
    fs::write(&sock, b"").unwrap();
    assert!(matches!(
        bind(
            &sock,
            keyring(),
            common::backend::Nothing(std::sync::Arc::default(), std::sync::Arc::default()),
            Timings::off()
        )
        .await,
        Err(StartError::Unsafe(_))
    ));
    fs::remove_file(sock).unwrap();
    fs::remove_dir(dir).unwrap();
}

#[tokio::test]
async fn a_second_server_on_a_live_socket_refuses() {
    let running = start().await;
    let second = bind(
        &running.sock,
        keyring(),
        common::backend::Nothing(std::sync::Arc::default(), std::sync::Arc::default()),
        Timings::off(),
    )
    .await;
    assert!(matches!(second, Err(StartError::AlreadyRunning(_))));
    running.finish().await;
}
