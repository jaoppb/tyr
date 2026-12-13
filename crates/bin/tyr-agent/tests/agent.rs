//! The built `tyr-agent` binary.

use std::fs;
use std::io::{BufRead, BufReader, Write};
use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicU32, Ordering};
use std::time::{Duration, Instant};

use tyr_ipc::{Id, Outcome, Request, RequestKind, decode_response, encode_request};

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

/// The idle timeout reported by `status`, after a `hello`.
fn reported_idle_timeout(sock: &Path) -> u64 {
    let stream = UnixStream::connect(sock).unwrap();
    let mut reader = BufReader::new(stream.try_clone().unwrap());
    let mut writer = stream;
    let mut ask = |id, kind| {
        writer
            .write_all(&encode_request(&Request {
                id: Id::Int(id),
                kind,
            }))
            .unwrap();
        let mut line = String::new();
        reader.read_line(&mut line).unwrap();
        decode_response(line.trim_end().as_bytes()).unwrap()
    };
    ask(1, RequestKind::Hello { protocol: 1 });
    let Outcome::Ok(value) = ask(2, RequestKind::Status).outcome else {
        panic!("error answer")
    };
    value["idle_timeout_secs"].as_u64().unwrap()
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
