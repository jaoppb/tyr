//! Helpers shared by every integration test.
//!
//! - [`tyr`] runs the real binary with `TYR_LOG`, `NO_COLOR` and the socket variables scrubbed,
//!   `HOME` removed and `XDG_STATE_HOME` on a path that does not exist, so no test reads or writes
//!   the real state; [`tyr_state`] points it at a scratch state instead ([`StateHome`] seeds it).
//! - [`assert_valid`] validates a document against a `$defs` entry of the output schema, and
//!   [`example`] reads `docs/architecture/cli-examples/<name>.json`.
//! - [`error_of`] and [`assert_error`] read the error document, the last line of stderr.
//! - [`vector_snapshot`] builds a cache from the cipherstrings of a `vectors.json` account, and
//!   [`StateHome::seed_snapshot`] saves it through the store.
//! - [`fake_agent_read`] serves a `status` and a scripted answer to the read requests.
//! - [`fake_agent`] serves the `tyr-ipc` handshake and a `status` answer on a scratch socket;
//!   [`fake_agent_locking`] also answers `lock`, or fails it.
//!
//! The validator is `jsonschema` with default features off: no HTTP resolver, no network.
//! Tests use synthetic values only (`TM-LEAK-7`).

use std::collections::BTreeMap;
use std::fs;
use std::io::{self, BufRead, BufReader, Write};
use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::sync::Arc;
use std::sync::Mutex;
use std::sync::atomic::{AtomicU32, AtomicUsize, Ordering};
use std::thread::{self, JoinHandle};
use std::time::Duration;

use serde_json::{Value, json};
use tokio::sync::oneshot;
// arch-lint: allow(allow-dep) reason="dev-dependency for the real-agent test; tyr-cli is kept clear of it by the cargo tree gate"
use tyr_agent_server::{StateProbe, TokioClock};
// arch-lint: allow(allow-dep) reason="test-only edges; tyr-cli is kept clear of them by the cargo tree gate"
use tyr_agent_supervisor::Config;
// arch-lint: allow(allow-dep) reason="test-only edges; tyr-cli is kept clear of them by the cargo tree gate"
use tyr_agent_supervisor::Exit;
// arch-lint: allow(allow-dep) reason="test-only edges; tyr-cli is kept clear of them by the cargo tree gate"
use tyr_agent_supervisor::Launcher;
// arch-lint: allow(allow-dep) reason="test-only edges; tyr-cli is kept clear of them by the cargo tree gate"
use tyr_agent_supervisor::Options;
// arch-lint: allow(allow-dep) reason="test-only edges; tyr-cli is kept clear of them by the cargo tree gate"
use tyr_agent_supervisor::Process;
// arch-lint: allow(allow-dep) reason="test-only edges; tyr-cli is kept clear of them by the cargo tree gate"
use tyr_agent_supervisor::Settings;
// arch-lint: allow(allow-dep) reason="test-only edges; tyr-cli is kept clear of them by the cargo tree gate"
use tyr_agent_supervisor::Started;
// arch-lint: allow(allow-dep) reason="test-only edges; tyr-cli is kept clear of them by the cargo tree gate"
use tyr_agent_supervisor::Supervisor;
// arch-lint: allow(allow-dep) reason="test-only edges; tyr-cli is kept clear of them by the cargo tree gate"
use tyr_agent_supervisor::SyncSettings;
// arch-lint: allow(allow-dep) reason="test-only edges; tyr-cli is kept clear of them by the cargo tree gate"
use tyr_agent_supervisor::WorkerSpec;
// arch-lint: allow(allow-dep) reason="test-only edges; tyr-cli is kept clear of them by the cargo tree gate"
use tyr_state_dir::StateRoot;
// arch-lint: allow(allow-dep) reason="test-only edges; tyr-cli is kept clear of them by the cargo tree gate"
use tyr_identity::LocalState;
// arch-lint: allow(allow-dep) reason="test-only edges; tyr-cli is kept clear of them by the cargo tree gate"
use tyr_identity_domain::Account;
// arch-lint: allow(allow-dep) reason="test-only edges; tyr-cli is kept clear of them by the cargo tree gate"
use tyr_identity_domain::DeviceId;
// arch-lint: allow(allow-dep) reason="test-only edges; tyr-cli is kept clear of them by the cargo tree gate"
use tyr_identity_domain::Email;
// arch-lint: allow(allow-dep) reason="test-only edges; tyr-cli is kept clear of them by the cargo tree gate"
use tyr_identity_domain::KdfParams;
// arch-lint: allow(allow-dep) reason="test-only edges; tyr-cli is kept clear of them by the cargo tree gate"
use tyr_identity_domain::ProtectedUserKey;
// arch-lint: allow(allow-dep) reason="test-only edges; tyr-cli is kept clear of them by the cargo tree gate"
use tyr_identity_domain::RefreshToken;
// arch-lint: allow(allow-dep) reason="test-only edges; tyr-cli is kept clear of them by the cargo tree gate"
use tyr_identity_domain::ServerUrl;
// arch-lint: allow(allow-dep) reason="test-only edges; tyr-cli is kept clear of them by the cargo tree gate"
use tyr_identity_domain::Session;
// arch-lint: allow(allow-dep) reason="dev-dependency for the real-agent test; tyr-cli is kept clear of it by the cargo tree gate"
use tyr_keyring::{Keyring, RandomFailure, RandomSource, WallClock};
// arch-lint: allow(allow-dep) reason="dev-dependency for the real-agent test; tyr-cli is kept clear of it by the cargo tree gate"
use tyr_keyring_domain::IdleTimeout;
// arch-lint: allow(allow-dep) reason="test-only edges; tyr-cli is kept clear of them by the cargo tree gate"
use tyr_store::StateDir;
// arch-lint: allow(allow-dep) reason="test-only edges; tyr-cli is kept clear of them by the cargo tree gate"
use tyr_vault::SnapshotStore;
// arch-lint: allow(allow-dep) reason="test-only edges; tyr-cli is kept clear of them by the cargo tree gate"
use tyr_vault_domain::Blob;
// arch-lint: allow(allow-dep) reason="test-only edges; tyr-cli is kept clear of them by the cargo tree gate"
use tyr_vault_domain::Content;
// arch-lint: allow(allow-dep) reason="test-only edges; tyr-cli is kept clear of them by the cargo tree gate"
use tyr_vault_domain::Fields;
// arch-lint: allow(allow-dep) reason="test-only edges; tyr-cli is kept clear of them by the cargo tree gate"
use tyr_vault_domain::Folder;
// arch-lint: allow(allow-dep) reason="test-only edges; tyr-cli is kept clear of them by the cargo tree gate"
use tyr_vault_domain::FolderId;
// arch-lint: allow(allow-dep) reason="test-only edges; tyr-cli is kept clear of them by the cargo tree gate"
use tyr_vault_domain::ItemId;
// arch-lint: allow(allow-dep) reason="test-only edges; tyr-cli is kept clear of them by the cargo tree gate"
use tyr_vault_domain::LoginItem;
// arch-lint: allow(allow-dep) reason="test-only edges; tyr-cli is kept clear of them by the cargo tree gate"
use tyr_vault_domain::LoginUri;
// arch-lint: allow(allow-dep) reason="test-only edges; tyr-cli is kept clear of them by the cargo tree gate"
use tyr_vault_domain::RawCipher;
// arch-lint: allow(allow-dep) reason="test-only edges; tyr-cli is kept clear of them by the cargo tree gate"
use tyr_vault_domain::RevisionDate;
// arch-lint: allow(allow-dep) reason="test-only edges; tyr-cli is kept clear of them by the cargo tree gate"
use tyr_vault_domain::Snapshot;
// arch-lint: allow(allow-dep) reason="test-only edges; tyr-cli is kept clear of them by the cargo tree gate"
use tyr_vault_domain::SyncTime;
// arch-lint: allow(allow-dep) reason="test-only edges; tyr-cli is kept clear of them by the cargo tree gate"
use tyr_vault_domain::VaultView;

use crate::auth_login::vectors::{Account as VectorAccount, Kdf as VectorKdf};

/// The wiring of `tyr-agent-worker`, so that the workers in process are the ones the binary builds
/// (`crate-layout.md` section 4).
// arch-lint: allow(allow-dep) reason="dev-dependency for the real-agent test; tyr-cli is kept clear of it by the cargo tree gate"
#[path = "../../../tyr-agent-worker/src/wiring.rs"]
mod wiring;

/// The `ok` payload of a scripted agent's `status`: a session, in the lock state `state`.
pub fn status_ok(state: &str) -> Value {
    json!({"logged_in": true, "stamp": "c3RhbXA", "state": state, "idle_timeout_secs": 900,
        "last_sync": null,
        "background_sync": {"state": "off", "last_success": null, "last_failure": null},
        "notifications": "off"})
}

/// A fresh scratch directory with mode 0700.
pub fn scratch() -> PathBuf {
    static N: AtomicU32 = AtomicU32::new(0);
    let dir = std::env::temp_dir().join(format!(
        "tyr-bin-{}-{}",
        std::process::id(),
        N.fetch_add(1, Ordering::Relaxed)
    ));
    fs::DirBuilder::new().mode(0o700).create(&dir).unwrap();
    fs::set_permissions(&dir, fs::Permissions::from_mode(0o700)).unwrap();
    dir
}

/// Run the `tyr` binary against the agent socket `sock`.
pub fn tyr(sock: &Path, args: &[&str]) -> Output {
    tyr_env(sock, args, &[])
}

/// Run the `tyr` binary with extra environment variables (for example `TYR_LOG`, `NO_COLOR`).
pub fn tyr_env(sock: &Path, args: &[&str], env: &[(&str, &str)]) -> Output {
    tyr_state_env(sock, Path::new("/nonexistent/state-home"), args, env)
}

/// Run the `tyr` binary with `state_home` as `XDG_STATE_HOME`.
pub fn tyr_state(sock: &Path, state_home: &Path, args: &[&str]) -> Output {
    tyr_state_env(sock, state_home, args, &[])
}

/// Run the `tyr` binary with `state_home` as `XDG_STATE_HOME` and extra environment variables.
pub fn tyr_state_env(
    sock: &Path,
    state_home: &Path,
    args: &[&str],
    env: &[(&str, &str)],
) -> Output {
    let mut command = Command::new(env!("CARGO_BIN_EXE_tyr"));
    command
        .args(args)
        .env_remove("TYR_LOG")
        .env_remove("NO_COLOR")
        .env_remove("XDG_RUNTIME_DIR")
        .env_remove("HOME")
        .env("XDG_STATE_HOME", state_home)
        .env("XDG_CONFIG_HOME", "/nonexistent/config-home")
        .env("TYR_AGENT_SOCK", sock);
    for (key, value) in env {
        command.env(key, value);
    }
    command.output().unwrap()
}

/// Run the `tyr` binary with `stdin` piped to it, `state_home` as `XDG_STATE_HOME` and extra
/// environment variables. Tests that can reach a prompt pass `--password-stdin` or
/// `--no-prompt`, so `/dev/tty` is never opened.
pub fn tyr_stdin(
    sock: &Path,
    state_home: &Path,
    args: &[&str],
    env: &[(&str, &str)],
    stdin: &[u8],
) -> Output {
    let mut command = Command::new(env!("CARGO_BIN_EXE_tyr"));
    command
        .args(args)
        .env_remove("TYR_LOG")
        .env_remove("NO_COLOR")
        .env_remove("XDG_RUNTIME_DIR")
        .env_remove("HOME")
        .env("XDG_STATE_HOME", state_home)
        .env("XDG_CONFIG_HOME", "/nonexistent/config-home")
        .env("TYR_AGENT_SOCK", sock)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    for (key, value) in env {
        command.env(key, value);
    }
    let mut child = command.spawn().unwrap();
    let mut pipe = child.stdin.take().unwrap();
    // The process may exit before it reads; a broken pipe is then expected.
    pipe.write_all(stdin).ok();
    drop(pipe);
    child.wait_with_output().unwrap()
}

/// Create the directory `path` with mode exactly 0700, whatever the umask of the moment: a test
/// that binds a real agent in this process lowers it, process-wide, for a short while.
pub fn make_dir(path: &Path) {
    fs::DirBuilder::new().mode(0o700).create(path).unwrap();
    fs::set_permissions(path, fs::Permissions::from_mode(0o700)).unwrap();
}

/// A socket path nothing listens on.
pub fn no_socket() -> &'static Path {
    Path::new("/nonexistent/agent.sock")
}

/// Parse `bytes` as one JSON document.
pub fn json_of(bytes: &[u8]) -> Value {
    serde_json::from_slice(bytes).unwrap()
}

fn docs() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../../../docs/architecture")
}

/// Validate `instance` against the `$defs` entry `def` of the output schema.
pub fn assert_valid(def: &str, instance: &Value) {
    let schema_text = fs::read_to_string(docs().join("cli-output.schema.json")).unwrap();
    let mut schema: Value = serde_json::from_str(&schema_text).unwrap();
    schema["$ref"] = json!(format!("#/$defs/{def}"));
    let validator = jsonschema::validator_for(&schema).unwrap();
    let errors: Vec<String> = validator
        .iter_errors(instance)
        .map(|error| error.to_string())
        .collect();
    assert!(
        errors.is_empty(),
        "{instance} is not a valid {def}: {errors:?}"
    );
}

/// The example document `docs/architecture/cli-examples/<name>.json`.
pub fn example(name: &str) -> Value {
    let path = docs().join("cli-examples").join(format!("{name}.json"));
    json_of(&fs::read(path).unwrap())
}

/// The non-empty lines of stderr.
pub fn stderr_lines(output: &Output) -> Vec<String> {
    String::from_utf8(output.stderr.clone())
        .unwrap()
        .lines()
        .map(str::to_owned)
        .collect()
}

/// The error document: the last line of stderr, which must be the only one with `error`.
pub fn error_of(output: &Output) -> Value {
    let lines = stderr_lines(output);
    let (last, before) = lines.split_last().expect("stderr is empty");
    for line in before {
        let value: Value = serde_json::from_str(line).unwrap();
        assert!(
            value.get("error").is_none(),
            "an earlier error line: {line}"
        );
    }
    json_of(last.as_bytes())
}

/// Assert the run failed with `code`, empty stdout and a valid error document.
pub fn assert_error(output: &Output, code: &str) {
    let document = error_of(output);
    assert_valid("error", &document);
    assert_eq!(document["error"]["code"], code);
    assert_eq!(
        output.status.code(),
        Some(i32::try_from(document["error"]["exit_code"].as_i64().unwrap()).unwrap())
    );
    assert_eq!(output.stdout, [] as [u8; 0]);
}

/// A fake agent speaking `protocol` on `dir/agent.sock`, answering `hello` and `status`.
pub fn fake_agent(dir: &Path, protocol: u32) -> JoinHandle<()> {
    fake_agent_locking(dir, protocol, OnLock::Ok)
}

/// A fake agent that answers every request after `hello` with `ok` as its payload.
pub fn fake_agent_answering(dir: &Path, ok: Value) -> JoinHandle<()> {
    let listener = UnixListener::bind(dir.join("agent.sock")).unwrap();
    thread::spawn(move || {
        let (stream, _) = listener.accept().unwrap();
        let mut reader = BufReader::new(stream.try_clone().unwrap());
        let mut writer = stream;
        let mut line = String::new();
        while reader.read_line(&mut line).unwrap_or(0) > 0 {
            let request: Value = serde_json::from_str(&line).unwrap();
            line.clear();
            let id = request["id"].clone();
            let answer = match request["type"].as_str().unwrap() {
                "hello" => json!({"id": id, "ok": {
                    "protocol": 2, "build": "0.0.0", "capabilities": []}}),
                _ => json!({"id": id, "ok": ok}),
            };
            writeln!(writer, "{answer}").unwrap();
        }
    })
}

/// What the fake agent does when it receives `lock` or `sign-out`.
#[derive(Debug, Clone, Copy)]
pub enum OnLock {
    /// Answer success.
    Ok,
    /// Close the connection without answering.
    Close,
    /// Answer an error with this code.
    Error(&'static str),
}

/// A fake agent speaking `protocol` on `dir/agent.sock`, answering `hello` and `status`, and
/// handling `lock` as `on_lock` says. Every other request is answered with a locked `status`.
pub fn fake_agent_locking(dir: &Path, protocol: u32, on_lock: OnLock) -> JoinHandle<()> {
    let listener = UnixListener::bind(dir.join("agent.sock")).unwrap();
    thread::spawn(move || {
        let (stream, _) = listener.accept().unwrap();
        let mut reader = BufReader::new(stream.try_clone().unwrap());
        let mut writer = stream;
        let mut line = String::new();
        while reader.read_line(&mut line).unwrap_or(0) > 0 {
            let request: Value = serde_json::from_str(&line).unwrap();
            line.clear();
            let id = request["id"].clone();
            let answer = match request["type"].as_str().unwrap() {
                "hello" => json!({"id": id, "ok": {
                    "protocol": protocol, "build": "0.0.0", "capabilities": []}}),
                "lock" | "sign-out" => match on_lock {
                    OnLock::Ok => json!({"id": id, "ok": {}}),
                    OnLock::Close => return,
                    OnLock::Error(code) => {
                        json!({"id": id, "error": {"code": code, "message": "m"}})
                    }
                },
                _ => json!({"id": id, "ok": status_ok("locked")}),
            };
            writeln!(writer, "{answer}").unwrap();
        }
    })
}

/// The wall second of the real agent of these tests: fixed, so that the TOTP codes are the known
/// answers of the vectors (`324550` for the PBKDF2 account, `017492` for the Argon2id one, with
/// 10 s left of the period).
pub const AGENT_WALL_SECS: u64 = 1_700_000_000;

struct FixedWall;

impl WallClock for FixedWall {
    fn unix_secs(&self) -> Option<u64> {
        Some(AGENT_WALL_SECS)
    }
}

/// The random source of the agent of these tests: the operating system's, read from
/// `/dev/urandom` (IVs and new item keys of `encrypt`).
struct UrandomSource;

impl RandomSource for UrandomSource {
    fn fill(&self, buffer: &mut [u8]) -> Result<(), RandomFailure> {
        use std::io::Read;
        fs::File::open("/dev/urandom")
            .and_then(|mut file| file.read_exact(buffer))
            .map_err(|_| RandomFailure)
    }
}

/// The running workers of one home, to tell them when its files change under them, each with the
/// directory of the socket of its agent.
type Agents = Arc<Mutex<Vec<(PathBuf, StateProbe)>>>;

/// The workers of one agent, each a thread of this process: the real server over the real private
/// socket, wired as `tyr-agent-worker` wires it. Only the fork is replaced.
struct Workers {
    state: PathBuf,
    wait: Duration,
    // arch-lint: allow(allow-dep) reason="test-only edges; tyr-cli is kept clear of them by the cargo tree gate"
    timings: tyr_agent_server::Timings,
    agents: Agents,
    dir: PathBuf,
    threads: Arc<Mutex<Vec<JoinHandle<()>>>>,
}

/// One worker thread. Either signal stops it: a thread cannot be killed.
struct Thread(Mutex<Option<oneshot::Sender<()>>>);

impl Thread {
    fn stop(&self) {
        let stop = self.0.lock().unwrap().take();
        if let Some(stop) = stop {
            // It has ended already.
            let _ = stop.send(());
        }
    }
}

impl Process for Thread {
    fn id(&self) -> u32 {
        std::process::id()
    }

    fn kill(&self) {
        self.stop();
    }

    fn terminate(&self) {
        self.stop();
    }
}

impl Workers {
    fn run(&self, spec: WorkerSpec) -> io::Result<Started> {
        let state = self.state.clone();
        let wait = self.wait;
        let timings = self.timings;
        let (stop, stopped) = oneshot::channel::<()>();
        let (ended, exit) = oneshot::channel();
        let (ready_tx, ready_rx) = std::sync::mpsc::channel();
        let thread = thread::spawn(move || {
            let runtime = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .unwrap();
            runtime.block_on(async {
                let keyring = Keyring::new(
                    IdleTimeout::new(spec.settings.idle_timeout).unwrap(),
                    Arc::new(TokioClock),
                )
                .with_wall_clock(Arc::new(FixedWall))
                .with_random_source(Arc::new(UrandomSource));
                let wiring = wiring::Wiring::confined(Ok(StateDir::at(state)), wait, &spec.profile);
                // arch-lint: allow(allow-dep) reason="test-only edges; tyr-cli is kept clear of them by the cargo tree gate"
                let server = tyr_agent_server::inherited(
                    spec.listener,
                    &spec.profile,
                    keyring,
                    wiring,
                    timings,
                    spec.kdf,
                )
                .await
                .unwrap();
                ready_tx.send(server.probe()).unwrap();
                server
                    .serve(async {
                        let _ = stopped.await;
                    })
                    .await;
                drop(spec.lifeline);
            });
            // Nobody waits when the supervisor is stopping.
            let _ = ended.send(Exit::Code(0));
        });
        self.threads.lock().unwrap().push(thread);
        // Before the start returns, so that no seed is missed by a worker that read already.
        let probe = ready_rx.recv().map_err(io::Error::other)?;
        self.agents.lock().unwrap().push((self.dir.clone(), probe));
        Ok(Started {
            process: Arc::new(Thread(Mutex::new(Some(stop)))),
            exit,
        })
    }
}

impl Launcher for Workers {
    fn start(&self, spec: WorkerSpec) -> impl Future<Output = io::Result<Started>> + Send {
        std::future::ready(self.run(spec))
    }
}

/// Wait until every worker of the profiles that exist has answered: `profiles` asks each one.
fn wait_for_workers(sock: &Path) {
    loop {
        let stream = UnixStream::connect(sock).unwrap();
        let mut reader = BufReader::new(stream.try_clone().unwrap());
        let mut writer = stream;
        let mut line = String::new();
        for request in [
            r#"{"id":1,"type":"hello","protocol":2}"#,
            r#"{"id":2,"type":"profiles"}"#,
        ] {
            writeln!(writer, "{request}").unwrap();
            line.clear();
            reader.read_line(&mut line).unwrap();
        }
        if json_of(line.as_bytes())["error"]["code"] != "internal" {
            return;
        }
    }
}

/// The real supervisor with real workers, serving on a scratch socket from threads of this
/// process.
pub struct RealAgent {
    agents: Agents,
    state: PathBuf,
    dir: PathBuf,
    stop: Option<oneshot::Sender<()>>,
    thread: Option<JoinHandle<()>>,
    workers: Arc<Mutex<Vec<JoinHandle<()>>>>,
}

impl RealAgent {
    /// An agent over the state of `home`.
    pub fn start(home: &StateHome) -> Self {
        // arch-lint: allow(allow-dep) reason="test-only edges; tyr-cli is kept clear of them by the cargo tree gate"
        Self::start_waiting(home, tyr_store::LOCK_WAIT)
    }

    /// [`Self::start`] with `wait` as the bound of the state lock.
    pub fn start_waiting(home: &StateHome, wait: Duration) -> Self {
        Self::launch(home, wait, None)
    }

    /// [`Self::start`] with the periodic sync on, at the default timing.
    pub fn start_syncing(home: &StateHome) -> Self {
        // arch-lint: allow(allow-dep) reason="test-only edges; tyr-cli is kept clear of them by the cargo tree gate"
        let timing = tyr_vault::SyncTiming {
            interval: Duration::from_hours(1),
            retry_min: Duration::from_mins(1),
            retry_max: Duration::from_hours(1),
        };
        // arch-lint: allow(allow-dep) reason="test-only edges; tyr-cli is kept clear of them by the cargo tree gate"
        Self::launch(home, tyr_store::LOCK_WAIT, Some(timing))
    }

    /// [`Self::start`] with the notification channel on and its shortest waits.
    pub fn start_listening(home: &StateHome) -> Self {
        // arch-lint: allow(allow-dep) reason="test-only edges; tyr-cli is kept clear of them by the cargo tree gate"
        let channel = tyr_vault::NotificationTiming {
            debounce: Duration::from_millis(100),
            min_gap: Duration::from_millis(200),
            retry_min: Duration::from_mins(1),
            retry_max: Duration::from_mins(5),
        };
        // arch-lint: allow(allow-dep) reason="test-only edges; tyr-cli is kept clear of them by the cargo tree gate"
        let off = tyr_agent_server::Timings::off();
        // arch-lint: allow(allow-dep) reason="test-only edges; tyr-cli is kept clear of them by the cargo tree gate"
        let timings = tyr_agent_server::Timings {
            notifications: Some(channel),
            ..off
        };
        // arch-lint: allow(allow-dep) reason="test-only edges; tyr-cli is kept clear of them by the cargo tree gate"
        Self::launch_with(home, tyr_store::LOCK_WAIT, timings)
    }

    // arch-lint: allow(allow-dep) reason="test-only edges; tyr-cli is kept clear of them by the cargo tree gate"
    fn launch(home: &StateHome, wait: Duration, sync: Option<tyr_vault::SyncTiming>) -> Self {
        // The channel stays off: the mock servers count their requests.
        // arch-lint: allow(allow-dep) reason="test-only edges; tyr-cli is kept clear of them by the cargo tree gate"
        let off = tyr_agent_server::Timings::off();
        // arch-lint: allow(allow-dep) reason="test-only edges; tyr-cli is kept clear of them by the cargo tree gate"
        let timings = sync.map_or(off, |sync| tyr_agent_server::Timings {
            sync,
            periodic: true,
            ..off
        });
        // arch-lint: allow(allow-dep) reason="test-only edges; tyr-cli is kept clear of them by the cargo tree gate"
        Self::launch_with(home, wait, timings)
    }

    // arch-lint: allow(allow-dep) reason="test-only edges; tyr-cli is kept clear of them by the cargo tree gate"
    fn launch_with(home: &StateHome, wait: Duration, timings: tyr_agent_server::Timings) -> Self {
        let state = home.state_dir();
        let dir = scratch();
        let sock = dir.join("agent.sock");
        let threads = Arc::new(Mutex::new(Vec::new()));
        let workers = Workers {
            state: state.clone(),
            wait,
            timings,
            agents: Arc::clone(&home.agents),
            dir: dir.clone(),
            threads: Arc::clone(&threads),
        };
        // What the supervisor says of a profile with no worker; the workers have `timings`.
        let second = Duration::from_secs(1);
        let base = Settings {
            idle_timeout: Duration::from_mins(15),
            sync: SyncSettings {
                interval: second,
                retry_min: second,
                retry_max: second,
            },
            periodic_sync: false,
            notifications: None,
        };
        let options = Options {
            socket: sock.clone(),
            state: Ok(StateRoot::at(state.clone())),
            config: Config {
                base,
                profiles: BTreeMap::new(),
            },
        };
        let (stop, rx) = oneshot::channel::<()>();
        let (ready_tx, ready_rx) = std::sync::mpsc::channel();
        let thread = thread::spawn(move || {
            let runtime = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .unwrap();
            runtime.block_on(async {
                let supervisor = Supervisor::start(options, workers).await.unwrap();
                ready_tx.send(()).unwrap();
                supervisor
                    .serve(async {
                        let _ = rx.await;
                    })
                    .await;
            });
        });
        ready_rx.recv().unwrap();
        wait_for_workers(&sock);
        Self {
            agents: Arc::clone(&home.agents),
            state,
            dir,
            stop: Some(stop),
            thread: Some(thread),
            workers: threads,
        }
    }

    pub fn sock(&self) -> PathBuf {
        self.dir.join("agent.sock")
    }

    /// Wait until every worker thread has ended.
    pub fn wait_for_no_worker(&self) {
        for _ in 0..500 {
            if self
                .workers
                .lock()
                .unwrap()
                .iter()
                .all(JoinHandle::is_finished)
            {
                return;
            }
            thread::sleep(Duration::from_millis(10));
        }
        panic!("a worker still runs");
    }
}

impl Drop for RealAgent {
    fn drop(&mut self) {
        if let Some(stop) = self.stop.take() {
            let _ = stop.send(());
        }
        if let Some(thread) = self.thread.take() {
            thread.join().unwrap();
        }
        for worker in self.workers.lock().unwrap().drain(..) {
            worker.join().unwrap();
        }
        // The probes hold the workers' state.
        self.agents
            .lock()
            .unwrap()
            .retain(|(dir, _)| *dir != self.dir);
        // Closing the lock is not yet releasing it: a child that another test forked meanwhile
        // holds the descriptor until its `exec`, and the next agent over this home would be
        // refused. Wait until it can be taken.
        if self.state.join("lock").exists() {
            // An unsafe state has no lock to wait for.
            drop(StateRoot::at(self.state.clone()).lock(Duration::from_secs(30)));
        }
        fs::remove_dir_all(&self.dir).ok();
    }
}

/// What the scripted agent does when it receives `unlock`.
#[derive(Debug, Clone, Copy)]
pub enum OnUnlock {
    /// Answer success.
    Ok,
    /// Close the connection without answering.
    Close,
    /// Answer an error with this code.
    Error(&'static str),
}

/// A fake agent speaking protocol 2 on `dir/agent.sock` that handles `unlock` as `on_unlock`
/// says and counts the `unlock` requests it receives. Every other request is answered as by
/// [`fake_agent`].
pub fn fake_agent_unlocking(dir: &Path, on_unlock: OnUnlock) -> (JoinHandle<()>, Arc<AtomicUsize>) {
    let listener = UnixListener::bind(dir.join("agent.sock")).unwrap();
    let seen = Arc::new(AtomicUsize::new(0));
    let counter = Arc::clone(&seen);
    let handle = thread::spawn(move || {
        let (stream, _) = listener.accept().unwrap();
        let mut reader = BufReader::new(stream.try_clone().unwrap());
        let mut writer = stream;
        let mut line = String::new();
        while reader.read_line(&mut line).unwrap_or(0) > 0 {
            let request: Value = serde_json::from_str(&line).unwrap();
            line.clear();
            let id = request["id"].clone();
            let answer = match request["type"].as_str().unwrap() {
                "hello" => json!({"id": id, "ok": {
                    "protocol": 2, "build": "0.0.0", "capabilities": []}}),
                "unlock" => {
                    counter.fetch_add(1, Ordering::SeqCst);
                    match on_unlock {
                        OnUnlock::Ok => json!({"id": id, "ok": {}}),
                        OnUnlock::Close => return,
                        OnUnlock::Error(code) => {
                            json!({"id": id, "error": {"code": code, "message": "m"}})
                        }
                    }
                }
                _ => json!({"id": id, "ok": status_ok("locked")}),
            };
            writeln!(writer, "{answer}").unwrap();
        }
    });
    (handle, seen)
}

/// A scratch `XDG_STATE_HOME`: the state directory is `path()/tyr`.
pub struct StateHome {
    dir: PathBuf,
    agents: Agents,
}

impl StateHome {
    /// A fresh scratch directory, with no state in it.
    pub fn new() -> Self {
        Self {
            dir: scratch(),
            agents: Agents::default(),
        }
    }

    /// Have the agents over this home read the files again. A real agent reads them once and
    /// then keeps its own copy (`local-state.md` section 4), so a test that writes them under a
    /// running one says so: every `seed_*` does, and a test that writes by hand calls this.
    pub fn reload(&self) {
        for (_, probe) in self.agents.lock().unwrap().iter() {
            probe.forget_state();
        }
    }

    /// The value of `XDG_STATE_HOME`.
    pub fn path(&self) -> &Path {
        &self.dir
    }

    /// The state directory itself.
    pub fn state_dir(&self) -> PathBuf {
        self.dir.join("tyr")
    }

    /// The store of `default`, `profiles/default/`, for seeding and for checking.
    pub fn store(&self) -> StateDir {
        self.store_of("default")
    }

    fn store_of(&self, name: &str) -> StateDir {
        StateDir::at(self.state_dir()).in_profiles(name)
    }

    /// The directory of the files of `default`.
    pub fn default_dir(&self) -> PathBuf {
        self.state_dir().join("profiles/default")
    }

    /// Create the state directory with mode exactly 0700 before seeding it. A test that binds a
    /// real agent in this process lowers the umask for a moment, process-wide, and a directory
    /// created then would come out as 0600; `chmod` is not affected.
    pub fn ensure_dir(&self) {
        let dir = self.state_dir();
        if !dir.exists() {
            fs::DirBuilder::new().mode(0o700).create(&dir).unwrap();
        }
        fs::set_permissions(&dir, fs::Permissions::from_mode(0o700)).unwrap();
    }

    /// [`Self::ensure_dir`] with the directory of `default` in it.
    pub fn ensure_default(&self) {
        self.ensure_dir();
        let profiles = self.state_dir().join("profiles");
        for dir in [profiles, self.default_dir()] {
            if !dir.exists() {
                make_dir(&dir);
            }
        }
    }

    /// Write `account.json` with the values of `cli-examples/auth-status.json`.
    pub fn seed_account(&self) {
        self.ensure_default();
        self.store().save_account(&account()).unwrap();
        self.reload();
    }

    /// Write the account of the named profile `name` with `email`, and its session when
    /// `logged_in`. Seed before the agent starts: a profile that appears later is not seen.
    pub fn seed_profile(&self, name: &str, email: &str, logged_in: bool) {
        self.ensure_dir();
        let mut account = account();
        account.email = Email::parse(email).unwrap();
        let mut store = self.store_of(name);
        store.save_account(&account).unwrap();
        if logged_in {
            store.save_session(&session(REFRESH_SENTINEL)).unwrap();
        }
        self.reload();
    }

    /// Write `account.json` and `session.json` with a sentinel refresh token.
    pub fn seed_logged_in(&self) {
        self.seed_account();
        self.store()
            .save_session(&session(REFRESH_SENTINEL))
            .unwrap();
        self.reload();
    }
}

impl StateHome {
    /// Write an account on `server` and a session with `protected_key` and `refresh_token`, for a
    /// test that talks to a mock.
    pub fn seed_logged_in_for(&self, server: &str, protected_key: &str, refresh_token: &str) {
        let mut account = account();
        account.server = ServerUrl::parse(server).unwrap();
        let mut session = session(refresh_token);
        session.protected_key = protected_key.parse::<ProtectedUserKey>().unwrap();
        self.ensure_default();
        let mut store = self.store();
        store.save_account(&account).unwrap();
        store.save_session(&session).unwrap();
        self.reload();
    }

    /// Write the account and the session of a `vectors.json` account: its email, KDF and
    /// protected key, so that a real agent can unlock with its password.
    pub fn seed_vector_account(&self, vector: &VectorAccount) {
        self.seed_vector_account_on(vector, "https://vault.example.test");
    }

    /// [`Self::seed_vector_account`] with the account on `server`, for a test with a mock.
    pub fn seed_vector_account_on(&self, vector: &VectorAccount, server: &str) {
        let mut account = account();
        account.server = ServerUrl::parse(server).unwrap();
        account.email = Email::parse(&vector.email).unwrap();
        let mut session = session(REFRESH_SENTINEL);
        session.kdf = match vector.kdf {
            VectorKdf::Pbkdf2 { iterations } => KdfParams::Pbkdf2 { iterations },
            VectorKdf::Argon2id {
                iterations,
                memory_mib,
                parallelism,
            } => KdfParams::Argon2id {
                iterations,
                memory_mib,
                parallelism,
            },
        };
        session.protected_key = vector.protected_key.parse::<ProtectedUserKey>().unwrap();
        self.ensure_default();
        let mut store = self.store();
        store.save_account(&account).unwrap();
        store.save_session(&session).unwrap();
        self.reload();
    }

    /// The refresh token stored in `session.json`.
    pub fn stored_refresh_token(&self) -> String {
        self.store()
            .load_session()
            .unwrap()
            .unwrap()
            .refresh_token
            .expose_str()
            .to_owned()
    }
}

impl Drop for StateHome {
    fn drop(&mut self) {
        // Nothing more can be done when the scratch directory cannot be removed.
        fs::remove_dir_all(&self.dir).ok();
    }
}

/// The refresh token written by [`StateHome::seed_logged_in`]. Synthetic (`TM-LEAK-7`).
pub const REFRESH_SENTINEL: &str = "SYNTHETIC-REFRESH-TOKEN-7c21";

const PROTECTED_KEY: &str = "2.AAAAAAAAAAAAAAAAAAAAAA==|AAAAAAAAAAAAAAAAAAAAAA==|AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=";

fn account() -> Account {
    Account {
        server: ServerUrl::parse("https://vault.example.test").unwrap(),
        email: Email::parse("user@example.test").unwrap(),
        device_id: DeviceId::parse("0a1b2c3d-0000-4000-8000-0123456789ab").unwrap(),
        ca_file: None,
    }
}

fn session(token: &str) -> Session {
    Session {
        refresh_token: RefreshToken::new(token.to_owned()),
        kdf: KdfParams::Pbkdf2 {
            iterations: 600_000,
        },
        protected_key: PROTECTED_KEY.parse::<ProtectedUserKey>().unwrap(),
    }
}

/// The folder of [`vector_snapshot`].
pub const FOLDER_ID: &str = "f0000001-4f50-4a61-8b72-93a4b5c6d7e8";
/// The item with an item key, in [`FOLDER_ID`].
pub const ITEM_A_ID: &str = "10000001-4f50-4a61-8b72-93a4b5c6d7e8";
/// The item without an item key and without a folder.
pub const ITEM_B_ID: &str = "10000002-4f50-4a61-8b72-93a4b5c6d7e8";

fn revision() -> RevisionDate {
    RevisionDate::parse("2026-01-15T10:30:00Z").unwrap()
}

/// A folder with the id `id` and the cipherstring `name`.
pub fn folder(id: &str, name: &str) -> Folder {
    Folder {
        id: FolderId::parse(id).unwrap(),
        name: name.parse().unwrap(),
        revision_date: revision(),
    }
}

/// A login item with every field of the account's item, so that a test can see none of them leave
/// the process. `username` and `folder` are as given.
pub fn item(
    id: &str,
    vector: &VectorAccount,
    name: &str,
    username: Option<&str>,
    folder: Option<&str>,
    keyed: bool,
) -> LoginItem {
    let field = |wanted: &str| {
        vector
            .item_fields
            .iter()
            .find(|f| f.0 == wanted)
            .unwrap()
            .1
            .parse()
            .unwrap()
    };
    LoginItem {
        id: ItemId::parse(id).unwrap(),
        folder_id: folder.map(|f| FolderId::parse(f).unwrap()),
        revision_date: revision(),
        item_key: keyed.then(|| vector.wrapped_item_key.parse().unwrap()),
        content: Content::Fields(Fields {
            name: name.parse().unwrap(),
            notes: Some(field("notes")),
            username: username.map(|u| u.parse().unwrap()),
            password: Some(field("password")),
            totp: Some(field("totp_secret")),
            uris: vec![LoginUri {
                uri: field("uri"),
                match_rule: None,
            }],
        }),
    }
}

/// The cache of a vector account: one folder (the folder-name vector) and two items. Item A has
/// the item key, the name and username vectors and is in the folder; item B has no item key, no
/// folder and no username, and its name is the folder-name vector (a user-key cipherstring).
pub fn vector_snapshot(vector: &VectorAccount) -> VaultView {
    let field = |wanted: &str| {
        vector
            .item_fields
            .iter()
            .find(|f| f.0 == wanted)
            .unwrap()
            .1
            .clone()
    };
    VaultView {
        synced_at: SyncTime::from_unix_secs(1_700_000_000).unwrap(),
        folders: vec![folder(FOLDER_ID, &vector.folder_cipher)],
        trashed: Vec::new(),
        items: vec![
            item(
                ITEM_A_ID,
                vector,
                &field("name"),
                Some(&field("username")),
                Some(FOLDER_ID),
                true,
            ),
            item(ITEM_B_ID, vector, &vector.folder_cipher, None, None, false),
        ],
    }
}

/// The `data` string of a blob cipher as a client writes it.
pub fn blob_data(blob: &Blob) -> String {
    serde_json::json!({
        "format_version": 1,
        "wrapped_cek": blob.wrapped_cek.to_wire(),
        "envelope": blob.envelope,
    })
    .to_string()
}

/// The cipher object of a login item as a server sends it: a blob item has its `data` and a null
/// name and login (`bitwarden-contracts.md` section 22.3).
pub fn raw_login(item: &LoginItem, trashed: bool) -> RawCipher {
    // arch-lint: allow(allow-dep) reason="test-only edges; tyr-cli is kept clear of them by the cargo tree gate"
    let wire = |cipher: &Option<tyr_cipherstring::CipherString>| {
        // arch-lint: allow(allow-dep) reason="test-only edges; tyr-cli is kept clear of them by the cargo tree gate"
        cipher.as_ref().map(tyr_cipherstring::CipherString::to_wire)
    };
    let mut object = serde_json::json!({
        "object": "cipherDetails",
        "id": item.id.as_str(),
        "type": 1,
        "organizationId": null,
        "folderId": item.folder_id.as_ref().map(tyr_vault_domain::FolderId::as_str),
        "deletedDate": trashed.then_some("2026-01-14T00:00:00Z"),
        "revisionDate": item.revision_date.as_str(),
        "key": wire(&item.item_key),
    });
    match &item.content {
        Content::Fields(held) => {
            let uris: Vec<serde_json::Value> = held
                .uris
                .iter()
                .map(|uri| serde_json::json!({"uri": uri.uri.to_wire(), "match": uri.match_rule}))
                .collect();
            object["name"] = held.name.to_wire().into();
            object["notes"] = wire(&held.notes).into();
            object["login"] = serde_json::json!({
                "username": wire(&held.username),
                "password": wire(&held.password),
                "totp": wire(&held.totp),
                "uris": uris,
            });
        }
        Content::Blob(blob) => {
            object["name"] = serde_json::Value::Null;
            object["notes"] = serde_json::Value::Null;
            object["login"] = serde_json::Value::Null;
            object["data"] = blob_data(blob).into();
        }
    }
    RawCipher::new(object.to_string())
}

/// The plaintext of the vector's item field `wanted`.
pub fn plain(vector: &VectorAccount, wanted: &str) -> String {
    vector
        .item_fields
        .iter()
        .find(|f| f.0 == wanted)
        .unwrap()
        .2
        .clone()
}

impl StateHome {
    /// Save `view` as `vault.json`, through the store: each login as the cipher object a server
    /// would send for it (the trashed ones with a `deletedDate`).
    pub fn seed_snapshot(&self, view: &VaultView) {
        self.ensure_default();
        let ciphers = view
            .items
            .iter()
            .map(|item| raw_login(item, false))
            .chain(view.trashed.iter().map(|item| raw_login(item, true)))
            .collect();
        self.store()
            .save(&Snapshot {
                synced_at: view.synced_at,
                user_id: None,
                folders: view.folders.clone(),
                ciphers,
            })
            .unwrap();
        self.reload();
    }
}

/// What the scripted agent does with a read request.
#[derive(Debug, Clone)]
pub enum OnRead {
    /// Answer an error with this code.
    Error(&'static str),
    /// Close the connection without answering.
    Close,
    /// Answer this `ok` payload.
    Ok(Value),
}

/// A fake agent speaking protocol 2 on `dir/agent.sock` that answers `status` as `state`
/// (`"locked"` or `"unlocked"`) and `item-list`, `item-get`, `item-totp` and `folder-list` as
/// `on_read` says. It records every request after `hello`, in order.
pub fn fake_agent_read(
    dir: &Path,
    state: &'static str,
    on_read: OnRead,
) -> (JoinHandle<()>, Arc<Mutex<Vec<Value>>>) {
    let listener = UnixListener::bind(dir.join("agent.sock")).unwrap();
    let seen = Arc::new(Mutex::new(Vec::new()));
    let log = Arc::clone(&seen);
    let handle = thread::spawn(move || {
        let (stream, _) = listener.accept().unwrap();
        let mut reader = BufReader::new(stream.try_clone().unwrap());
        let mut writer = stream;
        let mut line = String::new();
        while reader.read_line(&mut line).unwrap_or(0) > 0 {
            let request: Value = serde_json::from_str(&line).unwrap();
            line.clear();
            let id = request["id"].clone();
            let kind = request["type"].as_str().unwrap().to_owned();
            if kind != "hello" {
                log.lock().unwrap().push(request);
            }
            let answer = match kind.as_str() {
                "hello" => json!({"id": id, "ok": {
                    "protocol": 2, "build": "0.0.0", "capabilities": []}}),
                "item-list" | "item-get" | "item-totp" | "folder-list" => match &on_read {
                    OnRead::Close => return,
                    OnRead::Error(code) => {
                        json!({"id": id, "error": {"code": code, "message": "m"}})
                    }
                    OnRead::Ok(ok) => json!({"id": id, "ok": ok}),
                },
                _ => json!({"id": id, "ok": status_ok(state)}),
            };
            writeln!(writer, "{answer}").unwrap();
        }
    });
    (handle, seen)
}

/// The types of the requests a scripted agent recorded.
pub fn types(seen: &Mutex<Vec<Value>>) -> Vec<String> {
    seen.lock()
        .unwrap()
        .iter()
        .map(|request| request["type"].as_str().unwrap().to_owned())
        .collect()
}

/// The scripted pinentry of `tyr-prompt`'s tests (`fake-pinentry.sh`), the configuration that
/// names it, and what it recorded. The master password and the code are what the test leaves in
/// `answer.<run>` (else `answer`), or `CANCEL`.
pub struct FakePinentry {
    base: PathBuf,
    records: PathBuf,
}

const PINENTRY_SCRIPT: &str =
    include_str!("../../../../adapters/prompt/tests/fixtures/fake-pinentry.sh");

/// The program, written once: a script rewritten while another test starts a process can fail
/// with "text file busy".
fn fake_pinentry_program() -> &'static Path {
    static PROGRAM: std::sync::OnceLock<PathBuf> = std::sync::OnceLock::new();
    PROGRAM.get_or_init(|| {
        let bin = scratch().join("bin");
        fs::create_dir(&bin).unwrap();
        fs::set_permissions(&bin, fs::Permissions::from_mode(0o755)).unwrap();
        let program = bin.join("fake-pinentry");
        fs::write(&program, PINENTRY_SCRIPT).unwrap();
        fs::set_permissions(&program, fs::Permissions::from_mode(0o755)).unwrap();
        program
    })
}

impl FakePinentry {
    /// A configuration that names the fake with the scenario `answers`.
    pub fn new() -> Self {
        Self::with_program(fake_pinentry_program())
    }

    /// A configuration that names `program` (which may not exist or may be unsafe) and passes the
    /// records directory and the scenario `answers`.
    pub fn with_program(program: &Path) -> Self {
        let base = scratch();
        let dir = base.join("tyr");
        fs::create_dir(&dir).unwrap();
        fs::set_permissions(&dir, fs::Permissions::from_mode(0o755)).unwrap();
        let records = scratch();
        let text = format!(
            "[pinentry]\nprogram = \"{}\"\nargs = [\"{}\", \"answers\"]\n",
            program.display(),
            records.display()
        );
        let file = dir.join("config.toml");
        fs::write(&file, text).unwrap();
        fs::set_permissions(&file, fs::Permissions::from_mode(0o600)).unwrap();
        Self { base, records }
    }

    /// The `XDG_CONFIG_HOME` that holds the configuration.
    pub fn config_home(&self) -> String {
        self.base.to_str().unwrap().to_owned()
    }

    /// What the fake answers on its run `n` (1-based): one line.
    pub fn answer(&self, n: usize, line: &str) {
        fs::write(
            self.records.join(format!("answer.{n}")),
            format!("{line}\n"),
        )
        .unwrap();
    }

    /// Make the answer of run `n` a named pipe: the fake blocks at its `GETPIN`, so the prompt
    /// stays open, until the test writes a line to the returned path.
    pub fn answer_when_written(&self, n: usize) -> PathBuf {
        let path = self.records.join(format!("answer.{n}"));
        let status = Command::new("mkfifo").arg(&path).status().unwrap();
        assert!(status.success());
        path
    }

    /// Wait until run `n` of the fake has received its `GETPIN`: the prompt is open.
    pub fn wait_for_prompt(&self, n: usize) {
        for _ in 0..500 {
            if self.record("in", n).contains("GETPIN") {
                return;
            }
            thread::sleep(Duration::from_millis(20));
        }
        panic!("the prompt did not open");
    }

    /// What the fake answers on every run without its own answer.
    pub fn answer_always(&self, line: &str) {
        fs::write(self.records.join("answer"), format!("{line}\n")).unwrap();
    }

    /// How many times the fake was started.
    pub fn runs(&self) -> usize {
        (1..1000)
            .take_while(|n| self.records.join(format!("pid.{n}")).exists())
            .count()
    }

    /// A record of run `n`: `argv.n`, `env.n` or `in.n`.
    pub fn record(&self, name: &str, n: usize) -> String {
        fs::read_to_string(self.records.join(format!("{name}.{n}"))).unwrap_or_default()
    }

    /// Every argv, environment and received line of every run, as one text.
    pub fn everything_seen(&self) -> String {
        (1..=self.runs())
            .flat_map(|n| ["argv", "env", "in"].map(|name| self.record(name, n)))
            .collect::<Vec<_>>()
            .join("\n")
    }
}

/// The environment that shortens the wait for the state lock to 300 ms (`TYR_STATE_LOCK_WAIT_MS`).
pub const SHORT_LOCK_WAIT: [(&str, &str); 1] = [("TYR_STATE_LOCK_WAIT_MS", "300")];

/// The environment that lets a run wait 20 s for the state lock, for the tests that release it.
pub const LONG_LOCK_WAIT: [(&str, &str); 1] = [("TYR_STATE_LOCK_WAIT_MS", "20000")];

/// The fields of an item of the field format, for the tests that damage or remove one.
pub trait Held {
    fn held_mut(&mut self) -> &mut Fields;
}

impl Held for LoginItem {
    fn held_mut(&mut self) -> &mut Fields {
        match &mut self.content {
            Content::Fields(fields) => fields,
            Content::Blob(_) => panic!("a blob item has no fields"),
        }
    }
}

const VECTORS: &str =
    include_str!("../../../../../docs/architecture/bitwarden-contracts/vectors.json");

/// The `blob_cases` entry `name` of `vectors.json`: made under a vector account's keys.
pub fn blob_case(name: &str) -> serde_json::Value {
    let file: serde_json::Value = serde_json::from_str(VECTORS).unwrap();
    file["blob_cases"]
        .as_array()
        .unwrap()
        .iter()
        .find(|case| case["name"] == name)
        .unwrap_or_else(|| panic!("no blob case {name}"))
        .clone()
}

/// The login item with the id `id` whose content is the blob of the case `name`.
pub fn blob_item(id: &str, name: &str, folder: Option<&str>) -> LoginItem {
    let inputs = blob_case(name)["inputs"].clone();
    LoginItem {
        id: ItemId::parse(id).unwrap(),
        folder_id: folder.map(|f| FolderId::parse(f).unwrap()),
        revision_date: revision(),
        item_key: inputs["item_key"].as_str().map(|key| key.parse().unwrap()),
        content: Content::Blob(Blob {
            wrapped_cek: inputs["wrapped_cek"].as_str().unwrap().parse().unwrap(),
            envelope: inputs["envelope"].as_str().unwrap().to_owned(),
        }),
    }
}

/// A random source that repeats itself, so that the same value is sealed to the same text.
struct SameBytes;

impl RandomSource for SameBytes {
    fn fill(&self, buffer: &mut [u8]) -> Result<(), RandomFailure> {
        buffer.fill(7);
        Ok(())
    }
}

/// An unlocked keyring of the vector account, to read and make the values of a cache.
// arch-lint: allow(allow-dep) reason="dev-dependency for the real-agent test; tyr-cli is kept clear of it by the cargo tree gate"
fn unlocked(account: &crate::auth_login::vectors::Account) -> Keyring {
    use crate::auth_login::vectors::Kdf;
    let kdf = match account.kdf {
        // arch-lint: allow(allow-dep) reason="dev-dependency for the real-agent test; tyr-cli is kept clear of it by the cargo tree gate"
        Kdf::Pbkdf2 { iterations } => tyr_keyring_domain::KdfParams::Pbkdf2 { iterations },
        Kdf::Argon2id {
            iterations,
            memory_mib,
            parallelism,
            // arch-lint: allow(allow-dep) reason="dev-dependency for the real-agent test; tyr-cli is kept clear of it by the cargo tree gate"
        } => tyr_keyring_domain::KdfParams::Argon2id {
            iterations,
            memory_mib,
            parallelism,
        },
    };
    // arch-lint: allow(allow-dep) reason="dev-dependency for the real-agent test; tyr-cli is kept clear of it by the cargo tree gate"
    let key = tyr_keyring::derive_user_key(
        account.password.as_bytes(),
        &account.email,
        kdf,
        &account.protected_key,
    )
    .unwrap();
    // arch-lint: allow(allow-dep) reason="dev-dependency for the real-agent test; tyr-cli is kept clear of it by the cargo tree gate"
    let mut keyring = Keyring::new(
        IdleTimeout::new(Duration::from_mins(15)).unwrap(),
        Arc::new(TokioClock),
    )
    .with_random_source(Arc::new(SameBytes));
    keyring.unlock(key);
    keyring
}

/// `use_it` on the unlocked keyring of `account`, made once: the key derivation is slow.
fn with_keyring<T>(
    account: &crate::auth_login::vectors::Account,
    // arch-lint: allow(allow-dep) reason="dev-dependency for the real-agent test; tyr-cli is kept clear of it by the cargo tree gate"
    use_it: impl FnOnce(&mut Keyring) -> T,
) -> T {
    thread_local! {
        // arch-lint: allow(allow-dep) reason="dev-dependency for the real-agent test; tyr-cli is kept clear of it by the cargo tree gate"
        static HELD: std::cell::RefCell<std::collections::HashMap<String, Keyring>> =
            std::cell::RefCell::default();
    }
    HELD.with_borrow_mut(|held| {
        use_it(
            held.entry(account.email.clone())
                .or_insert_with(|| unlocked(account)),
        )
    })
}

/// The plaintext of `cipher` under the wrapped item key `item_key` of the vector account.
pub fn opened(
    account: &crate::auth_login::vectors::Account,
    item_key: &str,
    cipher: &str,
) -> String {
    // arch-lint: allow(allow-dep) reason="dev-dependency for the real-agent test; tyr-cli is kept clear of it by the cargo tree gate"
    let groups = [tyr_keyring::Group {
        item_key: Some(item_key),
        items: vec![cipher],
    }];
    let outcome = with_keyring(account, |keyring| {
        keyring.decrypt(&groups).unwrap().remove(0)
    });
    // arch-lint: allow(allow-dep) reason="dev-dependency for the real-agent test; tyr-cli is kept clear of it by the cargo tree gate"
    let tyr_keyring::GroupOutcome::Items(mut results) = outcome else {
        panic!("the item key did not unwrap");
    };
    String::from_utf8(results.remove(0).unwrap().expose_bytes().to_vec()).unwrap()
}

/// `plain` encrypted under the item key of the vector account.
pub fn sealed(account: &crate::auth_login::vectors::Account, plain: &str) -> String {
    // arch-lint: allow(allow-dep) reason="dev-dependency for the real-agent test; tyr-cli is kept clear of it by the cargo tree gate"
    let groups = [tyr_keyring::EncryptGroup {
        // arch-lint: allow(allow-dep) reason="dev-dependency for the real-agent test; tyr-cli is kept clear of it by the cargo tree gate"
        key: tyr_keyring::EncryptKey::Item(&account.wrapped_item_key),
        // arch-lint: allow(allow-dep) reason="dev-dependency for the real-agent test; tyr-cli is kept clear of it by the cargo tree gate"
        entries: vec![tyr_keyring::EncryptEntry {
            value: plain.as_bytes(),
            totp: false,
            same_as: None,
        }],
    }];
    let encrypted = with_keyring(account, |keyring| {
        keyring.encrypt(&groups).unwrap().unwrap()
    });
    // arch-lint: allow(allow-dep) reason="dev-dependency for the real-agent test; tyr-cli is kept clear of it by the cargo tree gate"
    let tyr_keyring::EncryptOutcome::Encrypted { results, .. } = &encrypted.outcomes[0] else {
        panic!("the item key did not unwrap");
    };
    results[0].as_ref().unwrap().to_wire()
}

/// The checksum a URI must be stored with.
pub fn checksum(uri: &str) -> String {
    // arch-lint: allow(allow-dep) reason="dev-dependency for the real-agent test; tyr-cli is kept clear of it by the cargo tree gate"
    tyr_uri_checksum::uri_checksum(uri.as_bytes()).to_string()
}
