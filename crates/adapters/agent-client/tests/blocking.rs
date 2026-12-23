//! `BlockingAgent` against a scripted fake agent on a real socket. Synthetic values only (`TM-LEAK-7`).

use std::fs;
use std::io::{BufRead, BufReader, Write};
use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
use std::os::unix::net::UnixListener;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU32, Ordering};
use std::thread::{self, JoinHandle};

use serde_json::{Value, json};
use tyr_agent_client::{BlockingAgent, ConnectError, ErrorCode, RequestError, Unavailable};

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
    let agent = fake(&dir, 2, OnLock::Ok);
    let mut blocking = BlockingAgent::connect(&dir.join("agent.sock")).unwrap();
    blocking.lock().unwrap();
    agent.join().unwrap();
    fs::remove_dir_all(dir).unwrap();
}

#[test]
fn an_agent_error_is_reported_with_its_code() {
    for (code, expected) in [
        ("internal", ErrorCode::Internal),
        ("state_busy", ErrorCode::StateBusy),
    ] {
        let dir = scratch();
        let agent = fake(&dir, 2, OnLock::Error(code));
        let mut blocking = BlockingAgent::connect(&dir.join("agent.sock")).unwrap();
        let error = blocking.lock().unwrap_err();
        assert!(
            matches!(error, RequestError::Agent { code, .. } if code == expected),
            "{error}"
        );
        agent.join().unwrap();
        fs::remove_dir_all(dir).unwrap();
    }
}

#[test]
fn a_closed_connection_is_closed() {
    let dir = scratch();
    let agent = fake(&dir, 2, OnLock::Close);
    let mut blocking = BlockingAgent::connect(&dir.join("agent.sock")).unwrap();
    assert!(matches!(blocking.lock().unwrap_err(), RequestError::Closed));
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

    let agent = fake(&dir, 1, OnLock::Ok);
    let error = BlockingAgent::connect(&dir.join("agent.sock"))
        .err()
        .unwrap();
    assert!(
        matches!(error, ConnectError::VersionMismatch { agent_protocol: 1 }),
        "{error}"
    );
    agent.join().unwrap();
    fs::remove_dir_all(dir).unwrap();
}

/// A fake that answers the requests of a login: it records each request and answers `answers`
/// in turn, after the `hello`.
fn recording(dir: &std::path::Path, answers: Vec<Value>) -> JoinHandle<Vec<Value>> {
    let listener = UnixListener::bind(dir.join("agent.sock")).unwrap();
    thread::spawn(move || {
        let (stream, _) = listener.accept().unwrap();
        let mut reader = BufReader::new(stream.try_clone().unwrap());
        let mut writer = stream;
        let mut line = String::new();
        reader.read_line(&mut line).unwrap();
        let hello: Value = serde_json::from_str(&line).unwrap();
        let answer = json!({"id": hello["id"], "ok": {
            "protocol": 2, "build": "0.0.0", "capabilities": []}});
        writeln!(writer, "{answer}").unwrap();
        let mut seen = Vec::new();
        for mut answer in answers {
            line.clear();
            reader.read_line(&mut line).unwrap();
            let request: Value = serde_json::from_str(&line).unwrap();
            answer["id"] = request["id"].clone();
            seen.push(request);
            writeln!(writer, "{answer}").unwrap();
        }
        seen
    })
}

#[test]
fn decrypt_sends_the_wire_text_and_maps_the_agents_answers() {
    use tyr_cipherstring::CipherString;
    use tyr_vault::{DecryptError, DecryptGroup, Decryptor};

    let dir = scratch();
    let agent = recording(
        &dir,
        vec![
            json!({"ok": {"groups": [{"results": [{"value": "ZXhhbXBsZQ=="}, {"error": {"code": "internal", "message": "m"}}]}]}}),
            json!({"error": {"code": "locked", "message": "m"}}),
            json!({"error": {"code": "too_large", "message": "m"}}),
            json!({"ok": {}}),
        ],
    );
    let mut blocking = BlockingAgent::connect(&dir.join("agent.sock")).unwrap();
    let a: CipherString = "2.AAAAAAAAAAAAAAAAAAAAAA==|AAAAAAAAAAAAAAAAAAAAAA==|AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="
        .parse()
        .unwrap();
    let groups = vec![DecryptGroup {
        item_key: None,
        fields: vec![&a, &a],
    }];
    let results = blocking.decrypt(&groups).unwrap();
    assert_eq!(results[0][0].as_ref().unwrap().as_utf8(), Some("example"));
    assert!(results[0][1].is_err());
    assert_eq!(
        blocking.decrypt(&groups).err().unwrap(),
        DecryptError::Locked
    );
    assert_eq!(
        blocking.decrypt(&groups).err().unwrap(),
        DecryptError::Failed
    );
    // An answer of the wrong kind is a protocol failure.
    assert_eq!(
        blocking.decrypt(&groups).err().unwrap(),
        DecryptError::Failed
    );
    let seen = agent.join().unwrap();
    assert_eq!(seen[0]["type"], "decrypt");
    assert_eq!(seen[0]["groups"][0]["items"][0], a.to_wire());
    assert_eq!(seen[0]["groups"][0]["items"].as_array().unwrap().len(), 2);
    fs::remove_dir_all(dir).unwrap();
}
