//! `BlockingAgent` as Identity's key-handover port, against a scripted fake agent on a real
//! socket. Synthetic values only (`TM-LEAK-7`).

use std::fs;
use std::io::{BufRead, BufReader, Write};
use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
use std::os::unix::net::UnixListener;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU32, Ordering};
use std::thread::{self, JoinHandle};

use serde_json::{Value, json};
use tyr_agent_client::{BlockingAgent, ConnectError, Unavailable};
use tyr_identity::{CustodyError, KeyCustody};

fn scratch() -> PathBuf {
    static N: AtomicU32 = AtomicU32::new(0);
    let dir = std::env::temp_dir().join(format!(
        "tyr-blocking-{}-{}",
        std::process::id(),
        N.fetch_add(1, Ordering::Relaxed)
    ));
    fs::DirBuilder::new().mode(0o700).create(&dir).unwrap();
    fs::set_permissions(&dir, fs::Permissions::from_mode(0o700)).unwrap();
    dir
}

/// What the fake answers to `lock`.
enum OnLock {
    Ok,
    Error(&'static str),
    Close,
}

fn fake(dir: &std::path::Path, protocol: u32, on_lock: OnLock) -> JoinHandle<()> {
    let listener = UnixListener::bind(dir.join("agent.sock")).unwrap();
    thread::spawn(move || {
        let (stream, _) = listener.accept().unwrap();
        let mut reader = BufReader::new(stream.try_clone().unwrap());
        let mut writer = stream;
        let mut line = String::new();
        reader.read_line(&mut line).unwrap();
        let hello: Value = serde_json::from_str(&line).unwrap();
        let answer = json!({"id": hello["id"], "ok": {
            "protocol": protocol, "build": "0.0.0", "capabilities": []}});
        writeln!(writer, "{answer}").unwrap();
        line.clear();
        if reader.read_line(&mut line).unwrap_or(0) == 0 {
            return;
        }
        let request: Value = serde_json::from_str(&line).unwrap();
        assert_eq!(request["type"], "lock");
        let answer = match on_lock {
            OnLock::Ok => json!({"id": request["id"], "ok": {}}),
            OnLock::Error(code) => {
                json!({"id": request["id"], "error": {"code": code, "message": "m"}})
            }
            OnLock::Close => return,
        };
        writeln!(writer, "{answer}").unwrap();
    })
}

#[test]
fn lock_succeeds_when_the_agent_confirms() {
    let dir = scratch();
    let agent = fake(&dir, 1, OnLock::Ok);
    let mut blocking = BlockingAgent::connect(&dir.join("agent.sock")).unwrap();
    blocking.lock().unwrap();
    agent.join().unwrap();
    fs::remove_dir_all(dir).unwrap();
}

#[test]
fn agent_errors_map_to_custody_errors() {
    for (code, expected) in [
        ("wrong_password", CustodyError::WrongPassword),
        ("unsupported", CustodyError::Unsupported),
        ("internal", CustodyError::Failed),
        ("invalid_request", CustodyError::Failed),
        ("too_large", CustodyError::Failed),
        ("locked", CustodyError::Failed),
    ] {
        let dir = scratch();
        let agent = fake(&dir, 1, OnLock::Error(code));
        let mut blocking = BlockingAgent::connect(&dir.join("agent.sock")).unwrap();
        assert_eq!(blocking.lock().unwrap_err(), expected, "{code}");
        agent.join().unwrap();
        fs::remove_dir_all(dir).unwrap();
    }
}

#[test]
fn a_closed_connection_is_unavailable() {
    let dir = scratch();
    let agent = fake(&dir, 1, OnLock::Close);
    let mut blocking = BlockingAgent::connect(&dir.join("agent.sock")).unwrap();
    assert_eq!(blocking.lock().unwrap_err(), CustodyError::Unavailable);
    agent.join().unwrap();
    fs::remove_dir_all(dir).unwrap();
}

#[test]
fn connect_reports_a_missing_agent_and_a_version_mismatch() {
    let dir = scratch();
    let error = BlockingAgent::connect(&dir.join("agent.sock"))
        .err()
        .unwrap();
    assert!(
        matches!(error, ConnectError::Unavailable(Unavailable::NoAgent)),
        "{error}"
    );

    let agent = fake(&dir, 2, OnLock::Ok);
    let error = BlockingAgent::connect(&dir.join("agent.sock"))
        .err()
        .unwrap();
    assert!(
        matches!(error, ConnectError::VersionMismatch { agent_protocol: 2 }),
        "{error}"
    );
    agent.join().unwrap();
    fs::remove_dir_all(dir).unwrap();
}
