//! The agent server over a real socket, driven by a raw NDJSON client built on the socket only.

mod common;

use common::{Client, HELLO, start};
use serde_json::{Value, json};
use tokio::io::AsyncWriteExt;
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
