//! What a write, a sync, a sign-out and a lock do to each other inside one agent
//! (`ipc-contract.md` sections 8.2 and 8.3, `local-state.md` sections 6 and 7), through the real
//! binary, the real agent in process and a mock server that holds a request until it is told to
//! answer. Synthetic values only (`TM-LEAK-7`).

use std::collections::BTreeSet;
use std::os::unix::fs::PermissionsExt;
use std::process::{Command, Output, Stdio};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use serde_json::{Value, json};

use crate::auth_login::mock::{Mock, Reply, Request};
use crate::auth_login::vectors::{self, Account};
use crate::folder_create::{NEW_ID, echo};
use crate::harness::{
    RealAgent, StateHome, assert_error, error_of, json_of, stderr_lines, tyr_stdin, vector_snapshot,
};

const NAME: &str = "Synthetic Concurrent Folder";

/// The requests the server holds, and those that arrived.
#[derive(Default)]
struct Gate {
    held: Mutex<BTreeSet<&'static str>>,
    opened: Condvar,
    arrived: Mutex<Vec<&'static str>>,
}

impl Gate {
    fn pass(&self, kind: &'static str) {
        self.arrived.lock().unwrap().push(kind);
        let mut held = self.held.lock().unwrap();
        while held.contains(kind) {
            held = self.opened.wait(held).unwrap();
        }
        drop(held);
    }

    fn hold(&self, kind: &'static str) {
        self.held.lock().unwrap().insert(kind);
    }

    fn release(&self, kind: &'static str) {
        self.held.lock().unwrap().remove(kind);
        self.opened.notify_all();
    }

    fn count(&self, kind: &str) -> usize {
        self.arrived
            .lock()
            .unwrap()
            .iter()
            .filter(|seen| **seen == kind)
            .count()
    }

    fn wait_for(&self, kind: &str, count: usize) {
        let start = Instant::now();
        while self.count(kind) < count {
            assert!(start.elapsed() < Duration::from_secs(10), "no {kind}");
            thread::sleep(Duration::from_millis(10));
        }
    }
}

/// What the mock answers to a write and, after the sync at start, to `/api/sync`.
#[derive(Clone, Default)]
struct Answers {
    write: Option<Reply>,
    /// The account key of every sync but the first is another one: the session is over.
    key_changes: bool,
}

struct World {
    agent: RealAgent,
    home: StateHome,
    gate: Arc<Gate>,
    _mock: Mock,
    account: Account,
}

impl World {
    fn new(wait: Duration) -> Self {
        Self::build(&Answers::default(), |home| {
            RealAgent::start_waiting(home, wait)
        })
    }

    fn build(answers: &Answers, start: impl FnOnce(&StateHome) -> RealAgent) -> Self {
        let account = vectors::pbkdf2();
        let gate = Arc::new(Gate::default());
        let handler_gate = Arc::clone(&gate);
        let syncs = AtomicUsize::new(0);
        let answers = answers.clone();
        let key = account.protected_key.clone();
        let mock = Mock::start(move |request: &Request| match request.path.as_str() {
            "/identity/connect/token" => Reply::json(
                200,
                &json!({"access_token": "SYNTHETIC-ACCESS", "refresh_token": "SYNTHETIC-REFRESH",
                        "expires_in": 7200, "token_type": "Bearer"})
                .to_string(),
            ),
            path if path.starts_with("/api/folders") => {
                handler_gate.pass("write");
                answers.write.clone().unwrap_or_else(|| echo(request))
            }
            path if path.starts_with("/api/sync") => {
                handler_gate.pass("sync");
                let first = syncs.fetch_add(1, Ordering::SeqCst) == 0;
                let key = if answers.key_changes && !first {
                    "2.AAAAAAAAAAAAAAAAAAAAAA==|AAAAAAAAAAAAAAAAAAAAAA==|AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="
                } else {
                    key.as_str()
                };
                Reply::json(
                    200,
                    &json!({"profile": {"key": key, "id": NEW_ID}, "folders": [], "ciphers": []})
                        .to_string(),
                )
            }
            _ => Reply::json(404, "{}"),
        });
        let home = StateHome::new();
        home.seed_vector_account_on(&account, &mock.http_url());
        home.seed_snapshot(&vector_snapshot(&account));
        let world = Self {
            agent: start(&home),
            home,
            gate,
            _mock: mock,
            account,
        };
        let unlocked = world.run_with(
            &["vault", "unlock", "--password-stdin"],
            &format!("{}\n", world.account.password),
        );
        assert_eq!(unlocked.status.code(), Some(0));
        world
    }

    fn run_with(&self, args: &[&str], stdin: &str) -> Output {
        tyr_stdin(
            &self.agent.sock(),
            self.home.path(),
            args,
            &[],
            stdin.as_bytes(),
        )
    }

    fn run(&self, args: &[&str]) -> Output {
        self.run_with(args, "")
    }

    /// The command on a thread of its own.
    fn spawn(&self, args: &'static [&'static str]) -> JoinHandle<Output> {
        let sock = self.agent.sock();
        let home = self.home.path().to_owned();
        thread::spawn(move || tyr_stdin(&sock, &home, args, &[], b""))
    }

    /// The command as a process that can be killed.
    fn process(&self, args: &[&str]) -> std::process::Child {
        Command::new(env!("CARGO_BIN_EXE_tyr"))
            .args(args)
            .env_remove("HOME")
            .env_remove("XDG_RUNTIME_DIR")
            .env("XDG_STATE_HOME", self.home.path())
            .env("XDG_CONFIG_HOME", "/nonexistent/config-home")
            .env("TYR_AGENT_SOCK", self.agent.sock())
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .unwrap()
    }

    fn cached_folders(&self) -> Vec<String> {
        let text = std::fs::read(self.home.default_dir().join("vault.json")).unwrap();
        let cache: Value = serde_json::from_slice(&text).unwrap();
        cache["folders"]
            .as_array()
            .unwrap()
            .iter()
            .map(|folder| folder["id"].as_str().unwrap().to_owned())
            .collect()
    }

    fn wait_for_the_new_folder(&self) {
        let start = Instant::now();
        while !self.cached_folders().iter().any(|id| id == NEW_ID) {
            assert!(start.elapsed() < Duration::from_secs(10), "no cache update");
            thread::sleep(Duration::from_millis(10));
        }
    }

    fn no_session_and_no_cache(&self) {
        assert!(!self.home.default_dir().join("vault.json").exists());
        assert!(!self.home.default_dir().join("session.json").exists());
    }
}

const CREATE: &[&str] = &["--no-prompt", "--json", "folder", "create", NAME];
const SYNC: &[&str] = &["--json", "vault", "sync"];

fn pause() {
    thread::sleep(Duration::from_millis(500));
}

/// S7 of #193: a write that cannot start within the bound is `state_busy`, with nothing sent.
#[test]
fn a_write_behind_a_slow_sync_is_state_busy_after_the_bound_with_nothing_sent() {
    let world = World::new(Duration::from_millis(300));
    world.gate.hold("sync");
    let sync = world.spawn(SYNC);
    world.gate.wait_for("sync", 1);
    let out = world.run(CREATE);
    assert_error(&out, "state_busy");
    assert_eq!(out.status.code(), Some(18));
    assert_eq!(world.gate.count("write"), 0, "nothing was sent");
    world.gate.release("sync");
    assert_eq!(sync.join().unwrap().status.code(), Some(0));
}

/// A write and a sync never interleave on the cache: the write waits its turn, and patches the
/// cache the sync left.
#[test]
fn a_write_waits_behind_a_sync_and_patches_the_cache_the_sync_left() {
    let world = World::new(Duration::from_secs(30));
    world.gate.hold("sync");
    let sync = world.spawn(SYNC);
    world.gate.wait_for("sync", 1);
    let create = world.spawn(CREATE);
    pause();
    assert!(!create.is_finished());
    assert_eq!(world.gate.count("write"), 0, "not while the sync runs");
    world.gate.release("sync");
    assert_eq!(sync.join().unwrap().status.code(), Some(0));
    let out = create.join().unwrap();
    assert_eq!(out.status.code(), Some(0), "{:?}", stderr_lines(&out));
    // The sync body has no folder: only the write's own is there.
    assert_eq!(world.cached_folders(), [NEW_ID]);
}

#[test]
fn a_sync_waits_behind_a_write_and_never_runs_beside_it() {
    let world = World::new(Duration::from_secs(30));
    world.gate.hold("write");
    let create = world.spawn(CREATE);
    world.gate.wait_for("write", 1);
    let sync = world.spawn(SYNC);
    pause();
    assert_eq!(world.gate.count("sync"), 0, "not while the write runs");
    world.gate.release("write");
    assert_eq!(create.join().unwrap().status.code(), Some(0));
    assert_eq!(sync.join().unwrap().status.code(), Some(0));
    assert_eq!(world.gate.count("sync"), 1);
}

/// S8: the sign-out never waits; a write already sent has an unknown outcome and leaves no cache.
#[test]
fn a_sign_out_during_a_sent_write_answers_at_once_and_the_write_is_outcome_unknown() {
    let world = World::new(Duration::from_secs(30));
    world.gate.hold("write");
    let create = world.spawn(CREATE);
    world.gate.wait_for("write", 1);
    let logout = world.run(&["auth", "logout"]);
    assert_eq!(logout.status.code(), Some(0), "{:?}", stderr_lines(&logout));
    world.no_session_and_no_cache();
    world.gate.release("write");
    let out = create.join().unwrap();
    assert_error(&out, "outcome_unknown");
    assert_eq!(out.status.code(), Some(21));
    world.no_session_and_no_cache();
}

#[test]
fn a_sign_out_during_a_sync_leaves_no_cache_and_the_sync_is_not_logged_in() {
    let world = World::new(Duration::from_secs(30));
    world.gate.hold("sync");
    let sync = world.spawn(SYNC);
    world.gate.wait_for("sync", 1);
    assert_eq!(world.run(&["auth", "logout"]).status.code(), Some(0));
    world.gate.release("sync");
    assert_error(&sync.join().unwrap(), "not_logged_in");
    world.no_session_and_no_cache();
}

#[test]
fn a_write_still_queued_at_a_sign_out_sends_nothing() {
    let world = World::new(Duration::from_secs(30));
    world.gate.hold("sync");
    let sync = world.spawn(SYNC);
    world.gate.wait_for("sync", 1);
    let create = world.spawn(CREATE);
    pause();
    assert_eq!(world.run(&["auth", "logout"]).status.code(), Some(0));
    world.gate.release("sync");
    assert_error(&create.join().unwrap(), "not_logged_in");
    assert_error(&sync.join().unwrap(), "not_logged_in");
    assert_eq!(world.gate.count("write"), 0, "nothing was sent");
    world.no_session_and_no_cache();
}

/// P8 of #192: the agent finishes a write it has sent, also when the CLI is gone.
#[test]
fn a_write_whose_command_is_killed_after_it_was_sent_is_completed_by_the_agent() {
    let world = World::new(Duration::from_secs(30));
    world.gate.hold("write");
    let mut child = world.process(CREATE);
    world.gate.wait_for("write", 1);
    child.kill().unwrap();
    child.wait().unwrap();
    pause();
    world.gate.release("write");
    world.wait_for_the_new_folder();
    assert_eq!(world.gate.count("write"), 1);
}

/// `ipc-contract.md` section 8.2: a request still waiting when its connection closes is removed
/// without starting.
#[test]
fn a_queued_write_whose_command_is_killed_never_starts() {
    let world = World::new(Duration::from_secs(30));
    world.gate.hold("sync");
    let sync = world.spawn(SYNC);
    world.gate.wait_for("sync", 1);
    let mut child = world.process(CREATE);
    pause();
    child.kill().unwrap();
    child.wait().unwrap();
    pause();
    world.gate.release("sync");
    assert_eq!(sync.join().unwrap().status.code(), Some(0));
    pause();
    assert_eq!(world.gate.count("write"), 0, "it never started");
    // The turn was given back.
    assert_eq!(world.run(CREATE).status.code(), Some(0));
}

/// `TM-MEM-14`: a lock never waits, and a write that had finished encrypting goes on.
#[test]
fn a_lock_during_a_sent_write_answers_at_once_and_the_write_completes() {
    let world = World::new(Duration::from_secs(30));
    world.gate.hold("write");
    let create = world.spawn(CREATE);
    world.gate.wait_for("write", 1);
    let started = Instant::now();
    assert_eq!(world.run(&["vault", "lock"]).status.code(), Some(0));
    assert!(started.elapsed() < Duration::from_secs(5));
    world.gate.release("write");
    let out = create.join().unwrap();
    assert_eq!(out.status.code(), Some(0), "{:?}", stderr_lines(&out));
    assert!(world.cached_folders().iter().any(|id| id == NEW_ID));
}

/// W2 of #196: the sync inside a write is a sync of the schedule. One whose session the server
/// no longer accepts stops the background work, as `tyr vault sync` would.
#[test]
fn a_rejected_session_in_the_sync_of_a_write_stops_the_background_work() {
    let answers = Answers {
        write: Some(Reply::json(400, r#"{"message":"Invalid folder"}"#)),
        key_changes: true,
    };
    let world = World::build(&answers, RealAgent::start_syncing);
    world.gate.wait_for("sync", 1);
    let background = || {
        let status = world.run(&["--json", "vault", "status"]);
        json_of(&status.stdout)["background_sync"]["state"].clone()
    };
    assert_eq!(background(), "on");
    let out = world.run(CREATE);
    assert_error(&out, "write_rejected");
    assert_eq!(
        error_of(&out)["error"]["message"],
        "the server rejected the change. Run: tyr vault sync, then run the command again."
    );
    assert_eq!(world.gate.count("sync"), 2);
    assert_eq!(background(), "stopped");
}

/// `local-state.md` section 4: the files are read once, then memory is the authority.
#[test]
fn a_cache_changed_on_disk_under_a_running_agent_is_not_read() {
    let world = World::new(Duration::from_secs(30));
    let listed = world.run(&["--json", "folder", "list"]).stdout;
    std::fs::write(world.home.default_dir().join("vault.json"), b"{}").unwrap();
    let out = world.run(&["--json", "folder", "list"]);
    assert_eq!(out.status.code(), Some(0), "{:?}", stderr_lines(&out));
    assert_eq!(out.stdout, listed);
}

/// `local-state.md` section 8.2: a commit that finds the state unsafe puts the profile in the
/// error mode. The command says so, not that somebody signed out; the key is gone, nothing is
/// written, and a repaired directory needs no restart.
#[test]
fn a_commit_that_finds_the_state_unsafe_enters_the_error_mode() {
    let world = World::new(Duration::from_secs(30));
    let directory = world.home.state_dir();
    let mode = |mode| std::fs::set_permissions(&directory, std::fs::Permissions::from_mode(mode));
    let cache_file = world.home.default_dir().join("vault.json");
    let cache = std::fs::read(&cache_file).unwrap();

    // A write the server accepted stays a success, with the warning.
    world.gate.hold("write");
    let create = world.spawn(CREATE);
    world.gate.wait_for("write", 1);
    mode(0o755).unwrap();
    world.gate.release("write");
    let out = create.join().unwrap();
    assert_eq!(out.status.code(), Some(0), "{:?}", stderr_lines(&out));
    let warning = json_of(stderr_lines(&out).last().unwrap().as_bytes());
    assert_eq!(
        warning["warning"]["message"],
        "the change was saved, but the local cache could not be updated. Run: tyr vault sync"
    );
    assert_eq!(std::fs::read(&cache_file).unwrap(), cache);
    assert_error(&world.run(SYNC), "state_unsafe");

    mode(0o700).unwrap();
    let status = world.run(&["--json", "vault", "status"]);
    assert_eq!(
        json_of(&status.stdout)["state"],
        "locked",
        "the key is gone"
    );

    // A sync whose commit finds it.
    world.gate.hold("sync");
    let sync = world.spawn(SYNC);
    world.gate.wait_for("sync", 1);
    mode(0o755).unwrap();
    world.gate.release("sync");
    assert_error(&sync.join().unwrap(), "state_unsafe");
    mode(0o700).unwrap();
    assert_eq!(world.run(SYNC).status.code(), Some(0));
}
