//! Shared by the server tests: a scratch socket directory, a running server and a raw NDJSON
//! client built on nothing but the socket.

#![allow(dead_code, reason = "each test file uses a different part")]

#[path = "../../../../keyring/app/tests/support/mod.rs"]
pub mod vectors;

// arch-lint: allow(allow-dep) reason="test-only edges"
pub mod backend;

use std::fs;
use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicU32, Ordering};
use std::time::Duration;

use base64ct::{Base64, Encoding};
use serde_json::{Value, json};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::UnixStream;
use tokio::net::unix::{OwnedReadHalf, OwnedWriteHalf};
use tokio::sync::oneshot;
use tokio::task::JoinHandle;
use tyr_agent_server::{StateProbe, TokioClock, bind};
use tyr_keyring::{Keyring, WallClock};
use tyr_keyring_domain::IdleTimeout;
pub use vectors::{Account, Kdf};

pub fn scratch() -> PathBuf {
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

pub fn keyring_with(secs: u64) -> Keyring {
    Keyring::new(
        IdleTimeout::new(Duration::from_secs(secs)).unwrap(),
        Arc::new(TokioClock),
    )
}

/// A wall clock that reads a fixed time, or none (a clock before the epoch).
pub struct FixedWall(std::sync::Mutex<Option<u64>>);

impl FixedWall {
    pub fn at(unix: Option<u64>) -> Arc<Self> {
        Arc::new(Self(std::sync::Mutex::new(unix)))
    }
}

impl WallClock for FixedWall {
    fn unix_secs(&self) -> Option<u64> {
        *self.0.lock().unwrap()
    }
}

/// A keyring whose wall clock stands at `unix`.
pub fn keyring_at(secs: u64, unix: Option<u64>) -> Keyring {
    keyring_with(secs).with_wall_clock(FixedWall::at(unix))
}

/// A keyring that draws its random bytes from `random`.
pub fn keyring_drawing(secs: u64, random: Arc<vectors::ScriptedRandom>) -> Keyring {
    keyring_with(secs).with_random_source(random)
}

pub fn keyring() -> Keyring {
    keyring_with(15 * 60)
}

pub struct Running {
    pub dir: PathBuf,
    pub sock: PathBuf,
    pub probe: StateProbe,
    stop: oneshot::Sender<()>,
    task: JoinHandle<()>,
}

pub async fn start() -> Running {
    start_with(keyring()).await
}

pub async fn start_with(keyring: Keyring) -> Running {
    let dir = scratch();
    let sock = dir.join("agent.sock");
    let server = bind(&sock, keyring, backend::Nothing).await.unwrap();
    let probe = server.probe();
    let (stop, rx) = oneshot::channel::<()>();
    let task = tokio::spawn(server.serve(async {
        let _ = rx.await;
    }));
    Running {
        dir,
        sock,
        probe,
        stop,
        task,
    }
}

impl Running {
    pub async fn finish(self) {
        let _ = self.stop.send(());
        self.task.await.unwrap();
        assert!(
            !self.sock.exists(),
            "the socket file is removed on shutdown"
        );
        assert!(!self.probe.holds_key(), "the key is dropped on shutdown");
        fs::remove_dir(&self.dir).unwrap();
    }
}

pub struct Client {
    pub reader: BufReader<OwnedReadHalf>,
    pub writer: OwnedWriteHalf,
}

impl Client {
    pub async fn connect(path: &Path) -> Self {
        let (r, writer) = UnixStream::connect(path).await.unwrap().into_split();
        Self {
            reader: BufReader::new(r),
            writer,
        }
    }

    /// Connect and say `hello`.
    pub async fn greeted(path: &Path) -> Self {
        let mut client = Self::connect(path).await;
        let hello = client.ask(HELLO).await;
        assert!(hello["ok"].is_object());
        client
    }

    pub async fn send(&mut self, line: &str) {
        self.writer.write_all(line.as_bytes()).await.unwrap();
        self.writer.write_all(b"\n").await.unwrap();
    }

    /// The next response as JSON, or `None` when the server closed the connection.
    pub async fn next(&mut self) -> Option<Value> {
        let mut line = String::new();
        match self.reader.read_line(&mut line).await.unwrap() {
            0 => None,
            _ => Some(serde_json::from_str(&line).unwrap()),
        }
    }

    pub async fn ask(&mut self, line: &str) -> Value {
        self.send(line).await;
        self.next().await.expect("an answer")
    }

    pub async fn status(&mut self) -> String {
        let answer = self.ask(r#"{"id": "st", "type": "status"}"#).await;
        answer["ok"]["state"].as_str().expect("state").to_owned()
    }
}

pub const HELLO: &str = r#"{"id": 1, "type": "hello", "protocol": 1}"#;

pub fn kdf_json(kdf: Kdf) -> Value {
    match kdf {
        Kdf::Pbkdf2 { iterations } => {
            json!({"kind": "pbkdf2", "params": {"iterations": iterations}})
        }
        Kdf::Argon2id {
            iterations,
            memory_mib,
            parallelism,
        } => json!({"kind": "argon2id", "params": {
            "iterations": iterations, "memory_mib": memory_mib, "parallelism": parallelism}}),
    }
}

pub fn b64(text: &str) -> String {
    Base64::encode_string(text.as_bytes())
}

pub fn unlock_line(account: &Account) -> String {
    unlock_with(account, &account.password, &account.protected_key)
}

pub fn unlock_with(account: &Account, password: &str, protected_key: &str) -> String {
    json!({"id": 3, "type": "unlock", "password": b64(password), "kdf": kdf_json(account.kdf),
        "email": account.email, "protected_key": protected_key})
    .to_string()
}

pub fn hash_line(account: &Account) -> String {
    json!({"id": 5, "type": "password-hash", "password": b64(&account.password),
        "kdf": kdf_json(account.kdf), "email": account.email})
    .to_string()
}

pub fn totp_line(item_key: Option<&str>, secret: &str) -> String {
    json!({"id": 7, "type": "totp", "item_key": item_key, "secret": secret}).to_string()
}

pub fn encrypt_line(groups: &Value) -> String {
    json!({"id": 9, "type": "encrypt", "groups": groups}).to_string()
}

pub fn decrypt_line(groups: &Value) -> String {
    json!({"id": 6, "type": "decrypt", "groups": groups}).to_string()
}

/// An unlocked server: the key is held for `account`.
pub async fn unlocked(running: &Running, account: &Account) -> Client {
    let mut client = Client::greeted(&running.sock).await;
    let answer = client.ask(&unlock_line(account)).await;
    assert_eq!(answer, json!({"id": 3, "ok": {}}));
    client
}

/// The decoded value of a result, or its error object.
pub fn result_value(result: &Value) -> Result<String, Value> {
    result["value"].as_str().map_or_else(
        || Err(result["error"].clone()),
        |value| Ok(String::from_utf8(Base64::decode_vec(value).unwrap()).unwrap()),
    )
}
