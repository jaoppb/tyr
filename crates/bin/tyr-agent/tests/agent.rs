//! The built `tyr-agent` binary.

use std::fs;
use std::io::{BufRead, BufReader, Write};
use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicU32, Ordering};
use std::time::{Duration, Instant};

use tyr_ipc::{
    Expect, Id, KdfSpec, LockState, Outcome, Payload, Request, RequestKind, SecretBytes,
    decode_response, encode_request, encode_unlock,
};

#[path = "../../../keyring/app/tests/support/mod.rs"]
mod vectors;

fn scratch() -> PathBuf {
    static N: AtomicU32 = AtomicU32::new(0);
    let dir = std::env::temp_dir().join(format!(
        "tyr-agent-it-{}-{}",
        std::process::id(),
        N.fetch_add(1, Ordering::Relaxed)
    ));
    fs::DirBuilder::new().mode(0o700).create(&dir).unwrap();
    fs::set_permissions(&dir, fs::Permissions::from_mode(0o700)).unwrap();
    dir
}

fn agent(sock: &Path, args: &[&str]) -> Child {
    Command::new(env!("CARGO_BIN_EXE_tyr-agent"))
        .args(args)
        .env("TYR_AGENT_SOCK", sock)
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .unwrap()
}

fn wait_for_socket(sock: &Path) {
    let start = Instant::now();
    while std::fs::metadata(sock).is_err() {
        assert!(
            start.elapsed() < Duration::from_secs(10),
            "the agent did not create its socket"
        );
        std::thread::sleep(Duration::from_millis(20));
    }
}

/// A connection that has said `hello`.
struct Session {
    reader: BufReader<UnixStream>,
    writer: UnixStream,
    next_id: i64,
}

impl Session {
    fn open(sock: &Path) -> Self {
        let stream = UnixStream::connect(sock).unwrap();
        let mut session = Self {
            reader: BufReader::new(stream.try_clone().unwrap()),
            writer: stream,
            next_id: 0,
        };
        let line = session.next(|id| {
            encode_request(&Request {
                id,
                kind: RequestKind::Hello { protocol: 1 },
            })
            .unwrap()
        });
        session.answer(&line, Expect::Hello);
        session
    }

    fn next(&mut self, build: impl FnOnce(Id) -> tyr_ipc::LineBuffer) -> tyr_ipc::LineBuffer {
        self.next_id += 1;
        build(Id::Int(self.next_id))
    }

    fn answer(&mut self, line: &tyr_ipc::LineBuffer, expect: Expect) -> Outcome {
        self.writer.write_all(line.as_bytes()).unwrap();
        let mut answer = String::new();
        self.reader.read_line(&mut answer).unwrap();
        decode_response(answer.trim_end().as_bytes(), expect)
            .unwrap()
            .outcome
    }

    fn status(&mut self) -> (LockState, u64) {
        let line = self.next(|id| {
            encode_request(&Request {
                id,
                kind: RequestKind::Status,
            })
            .unwrap()
        });
        let Outcome::Ok(Payload::Status(status)) = self.answer(&line, Expect::Status) else {
            panic!("error answer")
        };
        (status.state, status.idle_timeout_secs)
    }
}

/// The idle timeout reported by `status`, after a `hello`.
fn reported_idle_timeout(sock: &Path) -> u64 {
    Session::open(sock).status().1
}

#[test]
fn reports_the_configured_idle_timeout_and_stops_on_sigterm() {
    let dir = scratch();
    let sock = dir.join("agent.sock");
    let mut child = agent(&sock, &["--idle-timeout", "30s"]);
    wait_for_socket(&sock);
    assert_eq!(reported_idle_timeout(&sock), 30);

    let kill = Command::new("kill")
        .args(["-TERM", &child.id().to_string()])
        .status()
        .unwrap();
    assert!(kill.success());
    let status = child.wait().unwrap();
    assert!(status.success(), "SIGTERM exits 0, got {status}");
    assert!(!sock.exists(), "the socket file is removed");
    fs::remove_dir_all(dir).unwrap();
}

#[test]
fn the_default_idle_timeout_is_fifteen_minutes() {
    let dir = scratch();
    let sock = dir.join("agent.sock");
    let mut child = agent(&sock, &[]);
    wait_for_socket(&sock);
    assert_eq!(reported_idle_timeout(&sock), 900);
    child.kill().unwrap();
    child.wait().unwrap();
    fs::remove_dir_all(dir).unwrap();
}

#[test]
fn a_zero_idle_timeout_is_a_usage_error() {
    let dir = scratch();
    let status = agent(&dir.join("agent.sock"), &["--idle-timeout", "0s"])
        .wait()
        .unwrap();
    assert_eq!(status.code(), Some(2));
    fs::remove_dir_all(dir).unwrap();
}

#[test]
fn an_unsafe_directory_stops_the_start_with_exit_1() {
    let dir = scratch();
    fs::set_permissions(&dir, fs::Permissions::from_mode(0o755)).unwrap();
    let status = agent(&dir.join("agent.sock"), &[]).wait().unwrap();
    assert_eq!(status.code(), Some(1));
    fs::remove_dir_all(dir).unwrap();
}

#[test]
fn unlock_over_the_socket_then_status_is_unlocked_and_sigterm_exits_0() {
    let account = vectors::pbkdf2();
    let vectors::Kdf::Pbkdf2 { iterations } = account.kdf else {
        panic!("not pbkdf2")
    };
    let dir = scratch();
    let sock = dir.join("agent.sock");
    let mut child = agent(&sock, &[]);
    wait_for_socket(&sock);
    let mut session = Session::open(&sock);
    assert_eq!(session.status().0, LockState::Locked);
    let password = SecretBytes::new(account.password.clone().into_bytes());
    let line = session.next(|id| {
        encode_unlock(
            &id,
            &password,
            KdfSpec::Pbkdf2 { iterations },
            &account.email,
            &account.protected_key,
        )
        .unwrap()
    });
    assert!(matches!(
        session.answer(&line, Expect::Empty),
        Outcome::Ok(Payload::Empty)
    ));
    assert_eq!(session.status(), (LockState::Unlocked, 900));

    let kill = Command::new("kill")
        .args(["-TERM", &child.id().to_string()])
        .status()
        .unwrap();
    assert!(kill.success());
    let status = child.wait().unwrap();
    assert!(status.success(), "SIGTERM exits 0, got {status}");
    assert!(!sock.exists(), "the socket file is removed");
    fs::remove_dir_all(dir).unwrap();
}
