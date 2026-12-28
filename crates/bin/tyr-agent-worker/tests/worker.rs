//! The built `tyr-agent-worker`, started as a supervisor starts it (`ipc-contract.md` section
//! 11), with no supervisor: the test binds the listener and holds the other ends. Synthetic
//! values only (`TM-LEAK-7`).

use std::fs::{self, File};
use std::io::{BufRead, BufReader, PipeWriter, Write};
use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, ExitStatus, Stdio};
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use base64ct::{Base64, Encoding};
use serde_json::{Value, json};
use tyr_identity::{LocalState, StateLock};
use tyr_identity_domain::{
    Account, DeviceId, Email, KdfParams, ProtectedUserKey, RefreshToken, ServerUrl,
    Session as Stored,
};
use tyr_store::{StateDir, StateLocker};

#[path = "../../../adapters/api/tests/support/sync_fixture.rs"]
mod fixture;
#[path = "../../../adapters/api/tests/support/mock.rs"]
mod mock;
#[path = "../../../keyring/app/tests/support/mod.rs"]
mod vectors;

use mock::{Mock, Reply, Request as Sent};

/// A state directory and the files a supervisor would make for its workers.
struct Home {
    dir: PathBuf,
}

impl Home {
    fn new() -> Self {
        static N: AtomicU32 = AtomicU32::new(0);
        let dir = std::env::temp_dir().join(format!(
            "tyr-wk-{}-{}",
            std::process::id(),
            N.fetch_add(1, Ordering::Relaxed)
        ));
        for dir in [dir.clone(), dir.join("state"), dir.join("state/tyr")] {
            fs::DirBuilder::new().mode(0o700).create(&dir).unwrap();
            fs::set_permissions(&dir, fs::Permissions::from_mode(0o700)).unwrap();
        }
        File::create(dir.join("kdf")).unwrap();
        Self { dir }
    }

    fn state(&self) -> StateDir {
        StateDir::at(self.dir.join("state/tyr"))
    }

    /// An open description of the `kdf` file of its own.
    fn kdf(&self) -> File {
        File::open(self.dir.join("kdf")).unwrap()
    }

    /// The account of the vectors in `profiles/<profile>/`, with a session, on `server`.
    fn seed(&self, profile: &str, server: &str) {
        let vector = vectors::pbkdf2();
        let mut state = self.state().in_profiles(profile);
        state.create().unwrap();
        state
            .save_account(&Account {
                server: ServerUrl::parse(server).unwrap(),
                email: Email::parse(&vector.email).unwrap(),
                device_id: DeviceId::parse("0a1b2c3d-0000-4000-8000-0123456789ab").unwrap(),
                ca_file: None,
            })
            .unwrap();
        let vectors::Kdf::Pbkdf2 { iterations } = vector.kdf else {
            panic!("not pbkdf2")
        };
        state
            .save_session(&Stored {
                refresh_token: RefreshToken::new("SYNTHETIC-REFRESH-TOKEN-0".to_owned()),
                kdf: KdfParams::Pbkdf2 { iterations },
                protected_key: vector.protected_key.parse::<ProtectedUserKey>().unwrap(),
            })
            .unwrap();
    }
}

impl Drop for Home {
    fn drop(&mut self) {
        // A leftover in the temporary directory is not the test's failure.
        // arch-lint: allow(no-silent-result-drop)
        fs::remove_dir_all(&self.dir).ok();
    }
}

/// The arguments of the settings: no sync of its own and no channel.
const SETTINGS: [&str; 6] = [
    "--idle-timeout-ms=900000",
    "--sync-interval-ms=3600000",
    "--sync-retry-min-ms=60000",
    "--sync-retry-max-ms=3600000",
    "--no-periodic-sync",
    "--no-notifications",
];

const WORKER: &str = env!("CARGO_BIN_EXE_tyr-agent-worker");

/// The command of a worker of `profile` over `home`, with its descriptors, and the write end of
/// its lifeline.
fn command(home: &Home, profile: &str, sock: &Path) -> (Command, PipeWriter) {
    with_worker_arguments(Command::new(WORKER), home, home.kdf(), profile, sock)
}

/// Give `command`, which ends in the worker program, what a worker is given.
fn with_worker_arguments(
    mut command: Command,
    home: &Home,
    kdf: File,
    profile: &str,
    sock: &Path,
) -> (Command, PipeWriter) {
    let listener = UnixListener::bind(sock).unwrap();
    let (read, write) = std::io::pipe().unwrap();
    command
        .env("XDG_STATE_HOME", home.dir.join("state"))
        .env("XDG_CONFIG_HOME", home.dir.join("config"))
        .env_remove("HOME")
        .env_remove("TYR_LOG")
        .stdin(Stdio::null())
        .stdout(Stdio::null());
    let descriptors = vec![listener.into(), read.into(), kdf.into()];
    let numbers = tyr_hardening::pass_descriptors(&mut command, descriptors).unwrap();
    command
        .args(["--profile", profile])
        .arg(format!("--listen-fd={}", numbers[0]))
        .arg(format!("--lifeline-fd={}", numbers[1]))
        .arg(format!("--kdf-fd={}", numbers[2]))
        .args(SETTINGS);
    (command, write)
}

struct Worker {
    child: Child,
    sock: PathBuf,
    lifeline: Option<PipeWriter>,
    log: Arc<Mutex<String>>,
    reader: Option<JoinHandle<()>>,
}

impl Worker {
    fn start(home: &Home, profile: &str) -> Self {
        Self::start_with(home, home.kdf(), profile)
    }

    /// A worker whose `kdf` descriptor is `kdf`.
    fn start_with(home: &Home, kdf: File, profile: &str) -> Self {
        let sock = home.dir.join(format!("{profile}.sock"));
        let (mut command, lifeline) =
            with_worker_arguments(Command::new(WORKER), home, kdf, profile, &sock);
        let mut child = command
            .arg(format!("--supervisor-pid={}", std::process::id()))
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        // The command holds this process's copies of the descriptors.
        drop(command);
        let mut stderr = BufReader::new(child.stderr.take().unwrap());
        let log = Arc::new(Mutex::new(String::new()));
        let lines = Arc::clone(&log);
        let reader = std::thread::spawn(move || {
            let mut line = String::new();
            while stderr.read_line(&mut line).unwrap() > 0 {
                lines.lock().unwrap().push_str(&line);
                line.clear();
            }
        });
        let worker = Self {
            child,
            sock,
            lifeline: Some(lifeline),
            log,
            reader: Some(reader),
        };
        worker.wait_for_log("serving, locked");
        worker
    }

    fn log(&self) -> String {
        self.log.lock().unwrap().clone()
    }

    fn wait_for_log(&self, text: &str) {
        let start = Instant::now();
        while !self.log().contains(text) {
            assert!(start.elapsed() < Duration::from_secs(30), "{}", self.log());
            std::thread::sleep(Duration::from_millis(10));
        }
    }

    fn connect(&self) -> Client {
        Client::open(&self.sock)
    }

    /// Wait for the exit and for the last line.
    fn exit(&mut self) -> ExitStatus {
        let start = Instant::now();
        let status = loop {
            if let Some(status) = self.child.try_wait().unwrap() {
                break status;
            }
            assert!(start.elapsed() < Duration::from_secs(30), "{}", self.log());
            std::thread::sleep(Duration::from_millis(10));
        };
        if let Some(reader) = self.reader.take() {
            reader.join().unwrap();
        }
        status
    }
}

impl Drop for Worker {
    fn drop(&mut self) {
        // The test is over; a worker that already left is not interesting.
        // arch-lint: allow(no-silent-result-drop)
        self.child.kill().ok();
        // arch-lint: allow(no-silent-result-drop)
        self.child.wait().ok();
    }
}

/// One greeted connection.
struct Client {
    reader: BufReader<UnixStream>,
}

impl Client {
    fn open(sock: &Path) -> Self {
        let stream = UnixStream::connect(sock).unwrap();
        stream
            .set_read_timeout(Some(Duration::from_secs(30)))
            .unwrap();
        let mut client = Self {
            reader: BufReader::new(stream),
        };
        let hello = client.ask(&json!({"id": 0, "type": "hello", "protocol": 2}));
        assert_eq!(hello["ok"]["protocol"], 2, "{hello}");
        client
    }

    fn send(&mut self, request: &Value) {
        writeln!(self.reader.get_mut(), "{request}").unwrap();
    }

    fn answer(&mut self) -> Value {
        let mut line = String::new();
        assert!(self.reader.read_line(&mut line).unwrap() > 0, "closed");
        serde_json::from_str(&line).unwrap()
    }

    fn ask(&mut self, request: &Value) -> Value {
        self.send(request);
        self.answer()
    }

    /// Whether no answer arrives within `wait`.
    fn is_silent_for(&mut self, wait: Duration) -> bool {
        let stream = self.reader.get_ref();
        stream.set_read_timeout(Some(wait)).unwrap();
        let silent = self.reader.fill_buf().is_err();
        self.reader
            .get_ref()
            .set_read_timeout(Some(Duration::from_secs(30)))
            .unwrap();
        silent
    }

    fn unlock_request(&mut self, profile: &str) -> Value {
        let status = self.ask(&json!({"id": 1, "type": "status", "profile": profile}));
        let password = Base64::encode_string(vectors::pbkdf2().password.as_bytes());
        json!({"id": 2, "type": "unlock", "profile": profile, "password": password,
            "stamp": status["ok"]["stamp"]})
    }
}

/// The server of the account of the vectors.
fn server() -> Mock {
    let account = vectors::pbkdf2();
    let vectors::Kdf::Pbkdf2 { iterations } = account.kdf else {
        panic!("not pbkdf2")
    };
    let kdf = format!(
        r#"{{"kdf":0,"kdfIterations":{iterations},"kdfMemory":null,"kdfParallelism":null}}"#
    );
    let body = fixture::body_with_profile_key(Some(&account.protected_key));
    let granted = json!({"access_token": "SYNTHETIC-ACCESS", "refresh_token": "SYNTHETIC-REFRESH",
        "expires_in": 7200, "token_type": "Bearer", "Key": account.protected_key, "Kdf": 0})
    .to_string();
    Mock::start(move |request: &Sent| match request.path.as_str() {
        "/identity/accounts/prelogin" => Reply::json(200, &kdf),
        "/identity/connect/token" => Reply::json(200, &granted),
        path if path.starts_with("/api/sync") => Reply::json(200, &body),
        _ => Reply::json(404, "{}"),
    })
}

fn every_line_names(log: &str, profile: &str) {
    for line in log.lines() {
        assert!(
            line.contains(&format!("profile={profile}")),
            "{line:?} in {log}"
        );
    }
}

/// A whole account in the worker of `default`: its files are in `profiles/default/`, the state
/// directory itself is not read or written, and the supervisor's `lock` is not in its way.
#[test]
fn a_worker_of_default_serves_from_its_own_directory_and_takes_no_lock() {
    let mock = server();
    let home = Home::new();
    let supervisor = StateLocker::new(home.state(), Duration::ZERO);
    let _held = supervisor.acquire().unwrap();
    // What the one agent left, and a configuration file it would refuse.
    let root = home.dir.join("state/tyr/account.json");
    fs::write(&root, "SYNTHETIC-NOT-READ").unwrap();
    fs::set_permissions(&root, fs::Permissions::from_mode(0o600)).unwrap();
    fs::create_dir_all(home.dir.join("config/tyr")).unwrap();
    fs::write(home.dir.join("config/tyr/config.toml"), "not toml [").unwrap();

    let mut worker = Worker::start(&home, "default");
    let mut client = worker.connect();
    let password = Base64::encode_string(vectors::pbkdf2().password.as_bytes());
    let signed_in = client.ask(
        &json!({"id": 3, "type": "sign-in", "server": mock.http_url(),
        "email": vectors::pbkdf2().email, "password": password}),
    );
    assert!(signed_in["ok"].is_object(), "{signed_in}");
    let own = home.dir.join("state/tyr/profiles/default");
    for file in ["account.json", "session.json", "vault.json"] {
        assert!(own.join(file).exists(), "{file}");
    }
    assert_eq!(fs::read_to_string(&root).unwrap(), "SYNTHETIC-NOT-READ");
    assert!(!home.dir.join("state/tyr/session.json").exists());

    let unlock = client.unlock_request("default");
    assert!(client.ask(&unlock)["ok"].is_object());
    for kind in ["account", "sync", "item-list", "folder-list", "lock"] {
        let answer = client.ask(&json!({"id": 4, "type": kind}));
        assert!(answer["ok"].is_object(), "{kind}: {answer}");
        // The lines after the first of a chunked answer.
        let mut last = answer;
        while last["ok"]["final"] == false {
            last = client.answer();
        }
    }
    let answer = client.ask(&json!({"id": 5, "type": "sign-out", "all": true}));
    assert!(answer["ok"].is_object(), "{answer}");
    assert!(!own.join("session.json").exists());

    drop(worker.lifeline.take());
    assert!(worker.exit().success(), "{}", worker.log());
    assert!(worker.sock.exists(), "the socket file is its maker's");
    every_line_names(&worker.log(), "default");
}

#[test]
fn a_request_for_another_profile_is_refused_and_nothing_of_it_is_read() {
    let home = Home::new();
    home.seed("work", "https://vault.example.test");
    home.seed("other", "https://vault.example.test");
    let mut worker = Worker::start(&home, "work");
    let mut client = worker.connect();

    for request in [
        json!({"id": 1, "type": "status", "profile": "other"}),
        json!({"id": 2, "type": "status"}),
        json!({"id": 3, "type": "lock", "profile": "other"}),
        json!({"id": 4, "type": "sign-out", "profile": "other"}),
    ] {
        let answer = client.ask(&request);
        assert_eq!(answer["error"]["code"], "internal", "{request}: {answer}");
    }
    let listed = client.ask(&json!({"id": 5, "type": "profiles"}));
    let text = listed.to_string();
    assert!(text.contains("work") && !text.contains("other"), "{text}");
    assert!(
        home.dir
            .join("state/tyr/profiles/other/session.json")
            .exists()
    );

    terminate(&worker.child);
    assert!(worker.exit().success(), "SIGTERM exits 0: {}", worker.log());
    let log = worker.log();
    assert_eq!(log.matches("a request for another profile").count(), 4);
    every_line_names(&log, "work");
}

/// A worker of a name with no account is logged out, and `lock` of it is `not_logged_in`.
#[test]
fn a_worker_of_a_new_name_is_logged_out() {
    let home = Home::new();
    let worker = Worker::start(&home, "work");
    let mut client = worker.connect();
    let status = client.ask(&json!({"id": 1, "type": "status", "profile": "work"}));
    assert_eq!(status["ok"]["logged_in"], false, "{status}");
    let locked = client.ask(&json!({"id": 2, "type": "lock", "profile": "work"}));
    assert_eq!(locked["error"]["code"], "not_logged_in", "{locked}");
    assert!(!home.dir.join("state/tyr/profiles").exists());
}

/// The table of `local-state.md` section 5: the supervisor starts a worker for such a directory
/// at a sign-in only, and the worker still says why it cannot be used.
#[test]
fn a_session_without_an_account_is_unreadable() {
    let home = Home::new();
    home.seed("work", "https://vault.example.test");
    fs::remove_file(home.dir.join("state/tyr/profiles/work/account.json")).unwrap();
    let worker = Worker::start(&home, "work");
    let mut client = worker.connect();
    let status = client.ask(&json!({"id": 1, "type": "status", "profile": "work"}));
    assert_eq!(status["error"]["code"], "state_unreadable", "{status}");
}

/// The turn at the KDF is the `flock` on the `kdf` file: neither worker derives while another
/// process holds it, and both answer what needs no derivation.
#[test]
fn two_workers_derive_one_at_a_time_through_the_kdf_file() {
    let home = Home::new();
    home.seed("one", "https://vault.example.test");
    home.seed("two", "https://vault.example.test");
    let workers = [Worker::start(&home, "one"), Worker::start(&home, "two")];
    let holder = home.kdf();
    holder.lock().unwrap();

    let mut clients: Vec<_> = workers.iter().map(Worker::connect).collect();
    for (client, profile) in clients.iter_mut().zip(["one", "two"]) {
        let unlock = client.unlock_request(profile);
        client.send(&unlock);
    }
    for (client, worker) in clients.iter_mut().zip(&workers) {
        assert!(client.is_silent_for(Duration::from_secs(2)));
        let mut other = worker.connect();
        let profile = if worker.sock.ends_with("one.sock") {
            "one"
        } else {
            "two"
        };
        let locked = other.ask(&json!({"id": 9, "type": "lock", "profile": profile}));
        assert!(locked["ok"].is_object(), "{locked}");
    }
    holder.unlock().unwrap();
    for client in &mut clients {
        let answer = client.answer();
        assert!(answer["ok"].is_object(), "{answer}");
    }
}

fn terminate(child: &Child) {
    let pid = rustix::process::Pid::from_child(child);
    rustix::process::kill_process(pid, rustix::process::Signal::TERM).unwrap();
}

#[test]
fn a_descriptor_that_was_not_inherited_stops_the_start() {
    let home = Home::new();
    let output = Command::new(env!("CARGO_BIN_EXE_tyr-agent-worker"))
        .env("XDG_STATE_HOME", home.dir.join("state"))
        .args(["--profile=work", "--listen-fd=200", "--lifeline-fd=201"])
        .args(["--kdf-fd=202", "--supervisor-pid"])
        .arg(std::process::id().to_string())
        .args(SETTINGS)
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(1));
    let text = String::from_utf8_lossy(&output.stderr);
    assert_eq!(
        text,
        "tyr-agent-worker: the descriptor is not open profile=work\n"
    );
}

#[test]
fn a_worker_of_a_parent_that_is_gone_does_not_start() {
    let home = Home::new();
    let sock = home.dir.join("work.sock");
    let (mut command, _lifeline) = command(&home, "work", &sock);
    let output = command.arg("--supervisor-pid=1").output().unwrap();
    assert_eq!(output.status.code(), Some(1));
    let text = String::from_utf8_lossy(&output.stderr);
    assert!(text.contains("the parent process is gone"), "{text}");
    every_line_names(&text, "work");
}

#[cfg(target_os = "linux")]
mod linux {
    use std::os::unix::fs::MetadataExt;

    use super::*;

    /// No derivation runs without the turn: a `flock` that fails is the answer.
    #[test]
    fn a_kdf_file_that_cannot_be_locked_derives_nothing() {
        use std::os::unix::fs::OpenOptionsExt;

        let home = Home::new();
        home.seed("work", "https://vault.example.test");
        // `flock` refuses a descriptor opened as a path only.
        let path_only = fs::OpenOptions::new()
            .read(true)
            .custom_flags(rustix::fs::OFlags::PATH.bits().cast_signed())
            .open(home.dir.join("kdf"))
            .unwrap();
        let worker = Worker::start_with(&home, path_only, "work");
        let mut client = worker.connect();
        let unlock = client.unlock_request("work");
        let answer = client.ask(&unlock);
        assert_eq!(answer["error"]["code"], "internal", "{answer}");
    }

    #[test]
    fn a_worker_is_hardened() {
        let home = Home::new();
        let worker = Worker::start(&home, "work");
        let proc = format!("/proc/{}", worker.child.id());
        let limits = fs::read_to_string(format!("{proc}/limits")).unwrap();
        let core = limits
            .lines()
            .find(|line| line.starts_with("Max core file size"))
            .unwrap();
        let values: Vec<_> = core.split_whitespace().skip(4).take(2).collect();
        assert_eq!(values, ["0", "0"], "{core}");
        // Root owns everything under `/proc/<pid>` anyway.
        if fs::metadata("/proc/self").unwrap().uid() != 0 {
            assert_eq!(fs::metadata(format!("{proc}/mem")).unwrap().uid(), 0);
        }
        worker.wait_for_log("hardening: core_dumps=off inspection=denied mlock=");
        let log = worker.log();
        if !log.contains("mlock=failed") {
            assert!(log.contains("mlock=applied dontdump=applied"), "{log}");
            let status = fs::read_to_string(format!("{proc}/status")).unwrap();
            let locked = status
                .lines()
                .find_map(|line| line.strip_prefix("VmLck:"))
                .unwrap();
            assert_ne!(locked.trim(), "0 kB");
        }
    }

    /// The lifeline stays open here, so only the parent-death signal can end the worker.
    #[test]
    fn a_worker_is_killed_when_its_parent_dies() {
        let home = Home::new();
        let sock = home.dir.join("work.sock");
        // A shell is the parent: it starts the worker, says its number and waits.
        let mut shell = Command::new("sh");
        shell.args([
            "-c",
            "\"$0\" \"$@\" --supervisor-pid=$$ 2>/dev/null & echo $!; wait",
            WORKER,
        ]);
        let (mut shell, _lifeline) = with_worker_arguments(shell, &home, home.kdf(), "work", &sock);
        let mut parent = shell.stdout(Stdio::piped()).spawn().unwrap();
        drop(shell);
        let mut line = String::new();
        BufReader::new(parent.stdout.take().unwrap())
            .read_line(&mut line)
            .unwrap();
        let worker: u32 = line.trim().parse().unwrap();
        // It serves, so it has asked for the signal.
        Client::open(&sock);

        parent.kill().unwrap();
        parent.wait().unwrap();

        let start = Instant::now();
        // Gone, or a zombie that its new parent has not reaped yet.
        while fs::read_to_string(format!("/proc/{worker}/stat"))
            .is_ok_and(|stat| !stat.contains(") Z "))
        {
            assert!(start.elapsed() < Duration::from_secs(30), "still running");
            std::thread::sleep(Duration::from_millis(10));
        }
    }
}
