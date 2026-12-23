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
    CipherAnswer, DecryptGroup, EncryptGroupRef, EncryptItemRef, Expect, Id, ItemAnswer, KdfSpec,
    LockState, Outcome, Payload, Request, RequestKind, SecretBytes, decode_response,
    encode_decrypt, encode_encrypt, encode_request, encode_totp, encode_unlock,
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
                profile: None,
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
                profile: None,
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

#[test]
fn totp_over_the_real_agent_gives_a_code_and_the_logs_hold_no_seed_or_code() {
    let account = vectors::pbkdf2();
    let vectors::Kdf::Pbkdf2 { iterations } = account.kdf else {
        panic!("not pbkdf2")
    };
    let dir = scratch();
    let sock = dir.join("agent.sock");
    let child = Command::new(env!("CARGO_BIN_EXE_tyr-agent"))
        .env("TYR_AGENT_SOCK", &sock)
        .env("TYR_LOG", "trace")
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    wait_for_socket(&sock);

    let mut session = Session::open(&sock);
    // The agent announces the capability.
    let hello = session.next(|id| {
        encode_request(&Request {
            profile: None,
            id,
            kind: RequestKind::Hello { protocol: 1 },
        })
        .unwrap()
    });
    let Outcome::Ok(Payload::Hello(hello)) = session.answer(&hello, Expect::Hello) else {
        panic!("not a hello answer")
    };
    assert_eq!(
        hello.capabilities,
        ["totp", "uri-match", "encrypt", "encrypt-compare", "blob"]
    );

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

    // The system clock decides the code, so the code is only checked for its shape. A Steam secret
    // is used because five characters of its alphabet cannot be mistaken for a timestamp.
    let line = session.next(|id| {
        encode_totp(
            &id,
            Some(&account.wrapped_item_key),
            &tyr_ipc::TotpSource::Secret(vectors::totp::PBKDF2_STEAM.to_owned()),
        )
        .unwrap()
    });
    let Outcome::Ok(Payload::Totp(answer)) = session.answer(&line, Expect::Totp) else {
        panic!("not a totp answer")
    };
    let code = answer.code.expose_str().to_owned();
    assert_eq!(code.len(), 5);
    assert!(
        code.bytes()
            .all(|byte| b"23456789BCDFGHJKMNPQRTVWXY".contains(&byte))
    );
    assert_eq!(answer.period, 30);
    assert!((1..=30).contains(&answer.remaining_secs));

    let kill = Command::new("kill")
        .args(["-TERM", &child.id().to_string()])
        .status()
        .unwrap();
    assert!(kill.success());
    let output = child.wait_with_output().unwrap();
    assert!(output.status.success());
    let log = String::from_utf8_lossy(&output.stderr);
    assert!(
        log.contains("listening"),
        "the agent logged at trace: {log}"
    );
    for secret in [
        code.as_str(),
        "JBSWY3DPEHPK3PXP",
        "steam://",
        vectors::totp::PBKDF2_STEAM,
        account.wrapped_item_key.as_str(),
        account.password.as_str(),
    ] {
        assert!(!log.contains(secret), "the log holds {secret}: {log}");
    }
    fs::remove_dir_all(dir).unwrap();
}

#[test]
fn encrypt_over_the_real_agent_uses_the_os_source_and_the_logs_hold_no_plaintext_or_cipherstring() {
    let account = vectors::pbkdf2();
    let vectors::Kdf::Pbkdf2 { iterations } = account.kdf else {
        panic!("not pbkdf2")
    };
    let dir = scratch();
    let sock = dir.join("agent.sock");
    let child = Command::new(env!("CARGO_BIN_EXE_tyr-agent"))
        .env("TYR_AGENT_SOCK", &sock)
        .env("TYR_LOG", "trace")
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    wait_for_socket(&sock);

    let mut session = Session::open(&sock);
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

    // The same plaintext twice, in one request and in another: four cipherstrings, all different.
    let plain = "an example value for the log check";
    let item = EncryptItemRef {
        value: plain.as_bytes(),
        totp: false,
        same_as: None,
    };
    let group = || EncryptGroupRef {
        item_key: None,
        new_item_key: false,
        items: vec![item, item],
    };
    let mut ciphers: Vec<String> = Vec::new();
    for _ in 0..2 {
        let line = session.next(|id| encode_encrypt(&id, &[group()]).unwrap());
        let Outcome::Ok(Payload::Encrypt(answer)) = session.answer(&line, Expect::Encrypt) else {
            panic!("not an encrypt answer")
        };
        for result in &answer.groups[0].results {
            let CipherAnswer::Cipher(text) = result else {
                panic!("an error result")
            };
            ciphers.push(text.clone());
        }
    }
    let mut distinct = ciphers.clone();
    distinct.sort();
    distinct.dedup();
    assert_eq!(distinct.len(), 4, "a fresh IV for every value");

    // Each one decrypts to the plaintext through `decrypt`.
    let line = session.next(|id| {
        encode_decrypt(
            &id,
            &[DecryptGroup {
                item_key: None,
                items: ciphers.clone(),
            }],
        )
        .unwrap()
    });
    let Outcome::Ok(Payload::Decrypt(back)) = session.answer(&line, Expect::Decrypt) else {
        panic!("not a decrypt answer")
    };
    for result in &back.groups[0].results {
        let ItemAnswer::Value(value) = result else {
            panic!("an error result")
        };
        assert_eq!(value.expose_bytes(), plain.as_bytes());
    }

    let kill = Command::new("kill")
        .args(["-TERM", &child.id().to_string()])
        .status()
        .unwrap();
    assert!(kill.success());
    let output = child.wait_with_output().unwrap();
    assert!(output.status.success());
    let log = String::from_utf8_lossy(&output.stderr);
    assert!(
        log.contains("listening"),
        "the agent logged at trace: {log}"
    );
    for secret in ciphers
        .iter()
        .map(String::as_str)
        .chain([plain, "YW4gZXhhbXBsZSB2YWx1ZQ"])
    {
        assert!(!log.contains(secret), "the log holds {secret}: {log}");
    }
    fs::remove_dir_all(dir).unwrap();
}
