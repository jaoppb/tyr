//! Shared by the server tests: a scratch socket directory, a running server and a raw NDJSON
//! client built on nothing but the socket.

#![allow(dead_code, reason = "each test file uses a different part")]

#[path = "../../../../keyring/app/tests/support/mod.rs"]
pub mod vectors;

// arch-lint: allow(allow-dep) reason="test-only edges"
pub mod backend;
pub mod scripted;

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
use tyr_agent_server::Timings;
use tyr_agent_server::{Backend, Server, StateProbe, TokioClock, inherited};
use tyr_identity_domain::{
    Account as Stored, DeviceId, Email, KdfParams, ProtectedUserKey, RefreshToken, ServerUrl,
    Session,
};
use tyr_keyring::{Keyring, WallClock};
use tyr_keyring_domain::IdleTimeout;
use tyr_vault_domain::{Folder, FolderId, RevisionDate};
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

/// Serve `profile` on a socket at `sock`, as a worker does on the one its supervisor bound: the
/// listener is made here, with the file of the turn at the KDF beside it.
pub async fn serve_on<B: Backend>(
    sock: &Path,
    profile: &str,
    keyring: Keyring,
    backend: B,
    timings: Timings,
) -> Server<B> {
    let listener = std::os::unix::net::UnixListener::bind(sock).unwrap();
    let kdf = fs::File::create(sock.with_extension("kdf")).unwrap();
    inherited(listener, profile, keyring, backend, timings, kdf)
        .await
        .unwrap()
}

/// Remove the socket and the KDF file of [`serve_on`].
pub fn remove_socket(sock: &Path) {
    fs::remove_file(sock).unwrap();
    fs::remove_file(sock.with_extension("kdf")).unwrap();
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
    pub store: backend::Store,
    pub dir: PathBuf,
    pub sock: PathBuf,
    pub probe: StateProbe,
    stop: oneshot::Sender<()>,
    task: JoinHandle<()>,
    pub vault: backend::Vault,
}

pub async fn start() -> Running {
    start_with(keyring()).await
}

pub async fn start_with(keyring: Keyring) -> Running {
    let dir = scratch();
    let sock = dir.join("agent.sock");
    let store = backend::Store::default();
    let vault = backend::Vault::default();
    let backend = backend::Nothing(Arc::clone(&store), Arc::clone(&vault));
    let server = serve_on(&sock, "default", keyring, backend, Timings::off()).await;
    let probe = server.probe();
    let (stop, rx) = oneshot::channel::<()>();
    let task = tokio::spawn(server.serve(async {
        let _ = rx.await;
    }));
    Running {
        store,
        dir,
        sock,
        probe,
        stop,
        task,
        vault,
    }
}

impl Running {
    pub async fn finish(self) {
        let _ = self.stop.send(());
        self.task.await.unwrap();
        assert!(!self.probe.holds_key(), "the key is dropped on shutdown");
        remove_socket(&self.sock);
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

pub const HELLO: &str = r#"{"id": 1, "type": "hello", "protocol": 2}"#;

pub fn b64(text: &str) -> String {
    Base64::encode_string(text.as_bytes())
}

/// The KDF of the vector as the session keeps it.
pub const fn kdf_params(kdf: Kdf) -> KdfParams {
    match kdf {
        Kdf::Pbkdf2 { iterations } => KdfParams::Pbkdf2 { iterations },
        Kdf::Argon2id {
            iterations,
            memory_mib,
            parallelism,
        } => KdfParams::Argon2id {
            iterations,
            memory_mib,
            parallelism,
        },
    }
}

impl Running {
    /// Put a session for `account` on the disk the agent sees.
    pub fn seed(&self, account: &Account, kdf: KdfParams, protected_key: &str) {
        let stored = (
            Stored {
                server: ServerUrl::parse("https://vault.example.test").unwrap(),
                email: Email::parse(&account.email).unwrap(),
                device_id: DeviceId::parse("0a1b2c3d-0000-4000-8000-0123456789ab").unwrap(),
                ca_file: None,
            },
            Session {
                refresh_token: RefreshToken::new("SYNTHETIC-REFRESH-TOKEN".to_owned()),
                kdf,
                protected_key: protected_key.parse::<ProtectedUserKey>().unwrap(),
            },
        );
        *self.store.lock().unwrap() = Some(stored);
        self.probe.forget_state();
    }
}

pub fn unlock_line(password: &str, stamp: Option<&str>) -> String {
    json!({"id": 3, "type": "unlock", "password": b64(password), "stamp": stamp}).to_string()
}

impl Client {
    /// The stamp of `status`.
    pub async fn stamp(&mut self) -> Option<String> {
        let answer = self.ask(r#"{"id": "st", "type": "status"}"#).await;
        answer["ok"]["stamp"].as_str().map(str::to_owned)
    }

    /// Seed the session of `account` and unlock with `password`.
    pub async fn try_unlock(
        &mut self,
        running: &Running,
        account: &Account,
        password: &str,
    ) -> Value {
        running.seed(account, kdf_params(account.kdf), &account.protected_key);
        let stamp = self.stamp().await;
        self.ask(&unlock_line(password, stamp.as_deref())).await
    }
}

/// An unlocked server: the key is held for `account`.
pub async fn unlocked(running: &Running, account: &Account) -> Client {
    let mut client = Client::greeted(&running.sock).await;
    let answer = client.try_unlock(running, account, &account.password).await;
    assert_eq!(answer, json!({"id": 3, "ok": {}}));
    client
}

/// Put the one folder of the vector of `account` in the cache.
pub fn cache_folder(running: &Running, account: &Account) {
    let folder = Folder {
        id: FolderId::parse("0a1b2c3d-0000-4000-8000-00000000000f").unwrap(),
        name: account.folder_cipher.parse().unwrap(),
        revision_date: RevisionDate::parse("2026-01-15T10:30:00Z").unwrap(),
    };
    *running.vault.lock().unwrap() = Some((vec![folder], Vec::new()));
    running.probe.forget_state();
}

pub const FOLDERS: &str = r#"{"id": 13, "type": "folder-list"}"#;
