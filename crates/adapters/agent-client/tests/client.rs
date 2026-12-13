//! The client against a scripted fake agent built on `tyr-ipc` only.

use std::fs;
use std::io::{BufRead, BufReader, Write};
use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
use std::os::unix::net::UnixListener;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU32, Ordering};
use std::thread::{self, JoinHandle};
use std::time::Duration;

use tyr_agent_client::{ClientError, Unavailable, fetch_status};
use tyr_ipc::{HelloOk, Id, LockState, Response, StatusOk, encode_response};

fn scratch() -> PathBuf {
    static N: AtomicU32 = AtomicU32::new(0);
    let dir = std::env::temp_dir().join(format!(
        "tyr-cli-{}-{}",
        std::process::id(),
        N.fetch_add(1, Ordering::Relaxed)
    ));
    fs::DirBuilder::new().mode(0o700).create(&dir).unwrap();
    // The umask is process-wide and another test may be binding; set the mode explicitly.
    fs::set_permissions(&dir, fs::Permissions::from_mode(0o700)).unwrap();
    dir
}

/// How the fake agent behaves after reading a line.
enum Script {
    Healthy { protocol: u32 },
    Silent,
    HangUp,
}

fn fake_agent(dir: &std::path::Path, script: Script) -> JoinHandle<()> {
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
            match script {
                Script::Healthy { protocol } => {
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
                Script::Silent => thread::sleep(Duration::from_secs(4)),
                Script::HangUp => return,
            }
        }
    })
}

#[tokio::test]
async fn reports_the_status_of_a_healthy_agent() {
    let dir = scratch();
    let agent = fake_agent(&dir, Script::Healthy { protocol: 1 });
    let status = fetch_status(&dir.join("agent.sock")).await.unwrap();
    assert_eq!(status.state, LockState::Locked);
    assert_eq!(status.idle_timeout_secs, 900);
    agent.join().unwrap();
    fs::remove_dir_all(dir).unwrap();
}

#[tokio::test]
async fn a_missing_socket_file_is_unavailable() {
    let dir = scratch();
    let error = fetch_status(&dir.join("agent.sock")).await.unwrap_err();
    assert!(
        matches!(error, ClientError::Unavailable(Unavailable::NoAgent)),
        "{error}"
    );
    fs::remove_dir(dir).unwrap();
}

#[tokio::test]
async fn a_missing_directory_is_unavailable() {
    let dir = scratch();
    let error = fetch_status(&dir.join("none").join("agent.sock"))
        .await
        .unwrap_err();
    assert!(
        matches!(error, ClientError::Unavailable(Unavailable::NoAgent)),
        "{error}"
    );
    fs::remove_dir(dir).unwrap();
}

#[tokio::test]
async fn a_dead_socket_file_is_unavailable() {
    let dir = scratch();
    drop(UnixListener::bind(dir.join("agent.sock")).unwrap());
    let error = fetch_status(&dir.join("agent.sock")).await.unwrap_err();
    assert!(
        matches!(error, ClientError::Unavailable(Unavailable::NoAgent)),
        "{error}"
    );
    fs::remove_dir_all(dir).unwrap();
}

#[tokio::test]
async fn another_protocol_is_a_version_mismatch() {
    let dir = scratch();
    let agent = fake_agent(&dir, Script::Healthy { protocol: 2 });
    let error = fetch_status(&dir.join("agent.sock")).await.unwrap_err();
    assert!(
        matches!(error, ClientError::VersionMismatch { agent_protocol: 2 }),
        "{error}"
    );
    agent.join().unwrap();
    fs::remove_dir_all(dir).unwrap();
}

#[tokio::test]
async fn a_silent_agent_times_out() {
    let dir = scratch();
    let agent = fake_agent(&dir, Script::Silent);
    let error = fetch_status(&dir.join("agent.sock")).await.unwrap_err();
    assert!(
        matches!(error, ClientError::Unavailable(Unavailable::Timeout)),
        "{error}"
    );
    agent.join().unwrap();
    fs::remove_dir_all(dir).unwrap();
}

#[tokio::test]
async fn a_closed_connection_is_unavailable() {
    let dir = scratch();
    let agent = fake_agent(&dir, Script::HangUp);
    let error = fetch_status(&dir.join("agent.sock")).await.unwrap_err();
    assert!(
        matches!(error, ClientError::Unavailable(Unavailable::Closed)),
        "{error}"
    );
    agent.join().unwrap();
    fs::remove_dir_all(dir).unwrap();
}

#[tokio::test]
async fn an_unsafe_directory_is_never_connected_to() {
    let dir = scratch();
    let agent = fake_agent(&dir, Script::Healthy { protocol: 1 });
    fs::set_permissions(&dir, fs::Permissions::from_mode(0o755)).unwrap();
    let error = fetch_status(&dir.join("agent.sock")).await.unwrap_err();
    assert!(
        matches!(
            error,
            ClientError::Unavailable(Unavailable::UnsafeLocation(_))
        ),
        "{error}"
    );
    // Unblock the fake agent's accept() so the thread ends.
    fs::set_permissions(&dir, fs::Permissions::from_mode(0o700)).unwrap();
    drop(std::os::unix::net::UnixStream::connect(dir.join("agent.sock")).unwrap());
    agent.join().unwrap();
    fs::remove_dir_all(dir).unwrap();
}
