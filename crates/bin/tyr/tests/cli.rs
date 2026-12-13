//! The built `tyr` binary against a fake agent built on `tyr-ipc` only.

use std::fs;
use std::io::{BufRead, BufReader, Write};
use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
use std::os::unix::net::UnixListener;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::sync::atomic::{AtomicU32, Ordering};
use std::thread::{self, JoinHandle};

use serde_json::{Value, json};
use tyr_ipc::{HelloOk, Id, LockState, Response, StatusOk, encode_response};

fn scratch() -> PathBuf {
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

fn tyr(sock: &Path, args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_tyr"))
        .args(args)
        .env("TYR_AGENT_SOCK", sock)
        .env_remove("TYR_LOG")
        .output()
        .unwrap()
}

fn json_of(bytes: &[u8]) -> Value {
    serde_json::from_slice(bytes).unwrap()
}

fn fake_agent(dir: &Path, protocol: u32) -> JoinHandle<()> {
    let listener = UnixListener::bind(dir.join("agent.sock")).unwrap();
    thread::spawn(move || {
        let (stream, _) = listener.accept().unwrap();
        let mut reader = BufReader::new(stream.try_clone().unwrap());
        let mut writer = stream;
        let mut line = String::new();
        let mut step = 0;
        while reader.read_line(&mut line).unwrap_or(0) > 0 {
            line.clear();
            step += 1;
            let response = if step == 1 {
                let hello = HelloOk {
                    protocol,
                    build: "0.0.0".into(),
                    capabilities: vec![],
                };
                Response::ok(Some(Id::Int(1)), &hello)
            } else {
                let status = StatusOk {
                    state: LockState::Locked,
                    idle_timeout_secs: 900,
                };
                Response::ok(Some(Id::Int(2)), &status)
            };
            writer.write_all(&encode_response(&response)).unwrap();
        }
    })
}

#[test]
fn an_absent_agent_is_unreachable_with_exit_0() {
    let dir = scratch();
    let out = tyr(&dir.join("agent.sock"), &["vault", "status", "--json"]);
    assert_eq!(out.status.code(), Some(0));
    assert_eq!(
        json_of(&out.stdout),
        json!({"agent": "unreachable", "state": null, "idle_timeout_secs": null, "last_sync": null})
    );
    assert!(
        out.stderr.is_empty(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    fs::remove_dir(dir).unwrap();
}

#[test]
fn another_protocol_is_incompatible_with_exit_0() {
    let dir = scratch();
    let agent = fake_agent(&dir, 2);
    let out = tyr(&dir.join("agent.sock"), &["vault", "status", "--json"]);
    assert_eq!(out.status.code(), Some(0));
    assert_eq!(json_of(&out.stdout)["agent"], "incompatible");
    assert_eq!(json_of(&out.stdout)["state"], Value::Null);
    agent.join().unwrap();
    fs::remove_dir_all(dir).unwrap();
}

#[test]
fn a_protocol_1_agent_is_reachable_and_locked() {
    let dir = scratch();
    let agent = fake_agent(&dir, 1);
    let out = tyr(&dir.join("agent.sock"), &["vault", "status", "--json"]);
    assert_eq!(out.status.code(), Some(0));
    assert_eq!(
        json_of(&out.stdout),
        json!({"agent": "reachable", "state": "locked", "idle_timeout_secs": 900, "last_sync": null})
    );
    agent.join().unwrap();
    fs::remove_dir_all(dir).unwrap();
}

#[test]
fn human_output_is_key_value_lines() {
    let dir = scratch();
    let agent = fake_agent(&dir, 1);
    let out = tyr(&dir.join("agent.sock"), &["vault", "status"]);
    assert_eq!(
        String::from_utf8(out.stdout).unwrap(),
        "agent: reachable\nstate: locked\nidle timeout: 900s\nlast sync: never\n"
    );
    agent.join().unwrap();
    fs::remove_dir_all(dir).unwrap();
}

#[test]
fn an_unreachable_agent_names_how_to_start_it() {
    let dir = scratch();
    let out = tyr(&dir.join("agent.sock"), &["vault", "status"]);
    let text = String::from_utf8(out.stdout).unwrap();
    assert!(
        text.starts_with("agent: unreachable (start it with: tyr-agent)\n"),
        "{text}"
    );
    fs::remove_dir(dir).unwrap();
}

#[test]
fn an_unsafe_directory_warns_and_reports_unreachable() {
    let dir = scratch();
    fs::set_permissions(&dir, fs::Permissions::from_mode(0o755)).unwrap();
    let out = tyr(&dir.join("agent.sock"), &["vault", "status", "--json"]);
    assert_eq!(out.status.code(), Some(0));
    assert_eq!(json_of(&out.stdout)["agent"], "unreachable");
    let err = String::from_utf8(out.stderr).unwrap();
    assert!(
        err.contains("warning") && err.contains(dir.to_str().unwrap()),
        "{err}"
    );
    fs::remove_dir(dir).unwrap();
}

#[test]
fn a_usage_error_is_exit_2() {
    let out = tyr(Path::new("/nonexistent/agent.sock"), &["vault", "bogus"]);
    assert_eq!(out.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&out.stderr).starts_with("tyr: "));
    assert_eq!(out.stdout, [] as [u8; 0]);
}

#[test]
fn a_usage_error_under_json_is_a_json_error_on_stderr() {
    let out = tyr(
        Path::new("/nonexistent/agent.sock"),
        &["--json", "vault", "bogus"],
    );
    assert_eq!(out.status.code(), Some(2));
    assert_eq!(out.stdout, [] as [u8; 0]);
    let error = json_of(&out.stderr);
    assert_eq!(error["error"]["code"], "usage");
    assert_eq!(error["error"]["exit_code"], 2);
}

#[test]
fn help_and_version_go_to_stdout_with_exit_0() {
    for flag in ["--help", "--version"] {
        let out = tyr(Path::new("/nonexistent/agent.sock"), &[flag]);
        assert_eq!(out.status.code(), Some(0), "{flag}");
        assert!(!out.stdout.is_empty(), "{flag}");
    }
}
