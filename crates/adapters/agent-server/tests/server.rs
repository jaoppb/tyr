//! The agent server over a real socket, driven by a raw NDJSON client built on `tyr-ipc` only.

use std::fs;
use std::os::unix::fs::{DirBuilderExt, MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU32, Ordering};
use std::time::Duration;

use serde_json::{Value, json};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::UnixStream;
use tokio::net::unix::{OwnedReadHalf, OwnedWriteHalf};
use tokio::sync::oneshot;
use tokio::task::JoinHandle;
use tyr_agent_server::{StartError, bind};
use tyr_ipc::MAX_LINE_BYTES;
use tyr_keyring::Keyring;
use tyr_keyring_domain::IdleTimeout;

fn scratch() -> PathBuf {
    static N: AtomicU32 = AtomicU32::new(0);
    let dir = std::env::temp_dir().join(format!(
        "tyr-srv-{}-{}",
        std::process::id(),
        N.fetch_add(1, Ordering::Relaxed)
    ));
    fs::DirBuilder::new().mode(0o700).create(&dir).unwrap();
    // The umask is process-wide and another test may be binding; set the mode explicitly.
    fs::set_permissions(&dir, fs::Permissions::from_mode(0o700)).unwrap();
    dir
}

fn keyring() -> Keyring {
    Keyring::locked(IdleTimeout::new(Duration::from_secs(900)).unwrap())
}

struct Running {
    dir: PathBuf,
    sock: PathBuf,
    stop: oneshot::Sender<()>,
    task: JoinHandle<()>,
}

async fn start() -> Running {
    let dir = scratch();
    let sock = dir.join("agent.sock");
    let server = bind(&sock, keyring()).await.unwrap();
    let (stop, rx) = oneshot::channel::<()>();
    let task = tokio::spawn(server.serve(async {
        let _ = rx.await;
    }));
    Running {
        dir,
        sock,
        stop,
        task,
    }
}

impl Running {
    async fn finish(self) {
        let _ = self.stop.send(());
        self.task.await.unwrap();
        assert!(
            !self.sock.exists(),
            "the socket file is removed on shutdown"
        );
        fs::remove_dir(&self.dir).unwrap();
    }
}

struct Client {
    reader: BufReader<OwnedReadHalf>,
    writer: OwnedWriteHalf,
}

impl Client {
    async fn connect(path: &Path) -> Self {
        let (r, writer) = UnixStream::connect(path).await.unwrap().into_split();
        Self {
            reader: BufReader::new(r),
            writer,
        }
    }

    async fn send(&mut self, line: &str) {
        self.writer.write_all(line.as_bytes()).await.unwrap();
        self.writer.write_all(b"\n").await.unwrap();
    }

    /// The next response as JSON, or `None` when the server closed the connection.
    async fn next(&mut self) -> Option<Value> {
        let mut line = String::new();
        match self.reader.read_line(&mut line).await.unwrap() {
            0 => None,
            _ => Some(serde_json::from_str(&line).unwrap()),
        }
    }

    async fn ask(&mut self, line: &str) -> Value {
        self.send(line).await;
        self.next().await.expect("an answer")
    }
}

const HELLO: &str = r#"{"id": 1, "type": "hello", "protocol": 1}"#;

#[tokio::test]
async fn hello_then_status() {
    let running = start().await;
    let mut client = Client::connect(&running.sock).await;
    let hello = client.ask(HELLO).await;
    assert_eq!(
        hello,
        json!({"id": 1, "ok": {"protocol": 1, "build": "0.0.0", "capabilities": []}})
    );
    let status = client.ask(r#"{"id": "s", "type": "status"}"#).await;
    assert_eq!(
        status,
        json!({"id": "s", "ok": {"state": "locked", "idle_timeout_secs": 900}})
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
        .ask(r#"{"id": 1, "type": "hello", "protocol": 2}"#)
        .await;
    assert_eq!(answer["ok"]["protocol"], 1);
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
async fn unimplemented_requests_are_unsupported_and_the_connection_stays_open() {
    let running = start().await;
    let mut client = Client::connect(&running.sock).await;
    client.ask(HELLO).await;
    for kind in ["unlock", "lock", "password-hash", "decrypt", "no-such-type"] {
        let answer = client
            .ask(&format!(r#"{{"id": 9, "type": "{kind}"}}"#))
            .await;
        assert_eq!(answer["error"]["code"], "unsupported", "{kind}");
    }
    assert!(client.ask(r#"{"id": 10, "type": "status"}"#).await["ok"].is_object());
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
    let server = bind(&sock, keyring()).await.unwrap();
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
    let result = bind(&dir.join("agent.sock"), keyring()).await;
    assert!(matches!(result, Err(StartError::Unsafe(_))));
    fs::remove_dir(dir).unwrap();
}

#[tokio::test]
async fn a_stale_socket_file_is_replaced() {
    let dir = scratch();
    let sock = dir.join("agent.sock");
    drop(std::os::unix::net::UnixListener::bind(&sock).unwrap());
    assert!(sock.exists(), "the dead socket file is left behind");
    let server = bind(&sock, keyring()).await.unwrap();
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
        bind(&sock, keyring()).await,
        Err(StartError::Unsafe(_))
    ));
    fs::remove_file(sock).unwrap();
    fs::remove_dir(dir).unwrap();
}

#[tokio::test]
async fn a_second_server_on_a_live_socket_refuses() {
    let running = start().await;
    let second = bind(&running.sock, keyring()).await;
    assert!(matches!(second, Err(StartError::AlreadyRunning(_))));
    running.finish().await;
}
