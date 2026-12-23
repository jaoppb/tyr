//! The built `tyr-agent` binary.

use std::fs;
use std::io::{BufRead, BufReader, Write};
use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicU32, Ordering};
use std::time::{Duration, Instant};

use serde_json::json;
use tyr_identity::LocalState;
use tyr_identity_domain::{
    Account, DeviceId, Email, KdfParams, ProtectedUserKey, RefreshToken, ServerUrl,
    Session as Stored,
};
use tyr_ipc::{
    CipherAnswer, DecryptGroup, EncryptGroupRef, EncryptItemRef, ErrorCode, Expect, Id, ItemAnswer,
    ItemListRequest, ItemTotpOk, ItemTotpRequest, LockState, Outcome, Payload, Request,
    RequestKind, SecretBytes, Selector, SignIn, SignInOk, StatusOk, decode_response,
    encode_decrypt, encode_encrypt, encode_request, encode_sign_in, encode_unlock,
};
use tyr_store::StateDir;
use tyr_vault::SnapshotStore;
use tyr_vault_domain::{RawCipher, Snapshot, SyncTime};

#[path = "../../../adapters/api/tests/support/sync_fixture.rs"]
mod fixture;
#[path = "../../../adapters/api/tests/support/mock.rs"]
mod mock;
#[path = "../../../keyring/app/tests/support/mod.rs"]
mod vectors;

use mock::{Mock, Reply, Request as Sent};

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

/// `tyr-agent` on `sock` with its state in `dir`, so no test touches the real one.
fn command(dir: &Path, sock: &Path) -> Command {
    let mut command = Command::new(env!("CARGO_BIN_EXE_tyr-agent"));
    command
        .env("TYR_AGENT_SOCK", sock)
        .env("XDG_STATE_HOME", dir.join("xdg"))
        .env_remove("HOME")
        .env_remove("TYR_LOG")
        .stdout(Stdio::null());
    command
}

fn agent(dir: &Path, sock: &Path, args: &[&str]) -> Child {
    command(dir, sock)
        .args(args)
        .stderr(Stdio::null())
        .spawn()
        .unwrap()
}

/// Seed the account of `vector` on `server`, with a session, in the state of `dir`.
fn seed(dir: &Path, vector: &vectors::Account, server: &str) {
    let mut state = StateDir::at(dir.join("xdg").join("tyr"));
    state
        .save_account(&Account {
            server: ServerUrl::parse(server).unwrap(),
            email: Email::parse(&vector.email).unwrap(),
            device_id: DeviceId::parse("0a1b2c3d-0000-4000-8000-0123456789ab").unwrap(),
            ca_file: None,
        })
        .unwrap();
    let kdf = match vector.kdf {
        vectors::Kdf::Pbkdf2 { iterations } => KdfParams::Pbkdf2 { iterations },
        vectors::Kdf::Argon2id {
            iterations,
            memory_mib,
            parallelism,
        } => KdfParams::Argon2id {
            iterations,
            memory_mib,
            parallelism,
        },
    };
    state
        .save_session(&Stored {
            refresh_token: RefreshToken::new("SYNTHETIC-REFRESH-TOKEN-0".to_owned()),
            kdf,
            protected_key: vector.protected_key.parse::<ProtectedUserKey>().unwrap(),
        })
        .unwrap();
}

const ITEM_ID: &str = "10000001-4f50-4a61-8b72-93a4b5c6d7e8";

/// Save a cache with one login item whose TOTP secret is `totp`, under the item key of `vector`.
fn seed_cache(dir: &Path, vector: &vectors::Account, totp: &str) {
    let name = vector.item_fields.iter().find(|field| field.0 == "name");
    let cipher = json!({"id": ITEM_ID, "type": 1, "name": name.unwrap().1,
        "key": vector.wrapped_item_key, "revisionDate": "2026-01-15T10:30:00Z",
        "login": {"totp": totp}});
    let mut state = StateDir::at(dir.join("xdg").join("tyr"));
    state
        .save(&Snapshot {
            synced_at: SyncTime::EPOCH,
            user_id: None,
            folders: Vec::new(),
            ciphers: vec![RawCipher::new(cipher.to_string())],
        })
        .unwrap();
}

fn terminate(child: &Child) {
    let kill = Command::new("kill")
        .args(["-TERM", &child.id().to_string()])
        .status()
        .unwrap();
    assert!(kill.success());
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
                kind: RequestKind::Hello { protocol: 2 },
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

    fn request(&mut self, kind: RequestKind, expect: Expect) -> Outcome {
        let line = self.next(|id| {
            encode_request(&Request {
                profile: None,
                id,
                kind,
            })
            .unwrap()
        });
        self.answer(&line, expect)
    }

    fn full_status(&mut self) -> StatusOk {
        let Outcome::Ok(Payload::Status(status)) =
            self.request(RequestKind::Status, Expect::Status)
        else {
            panic!("error answer")
        };
        status
    }

    fn status(&mut self) -> (LockState, u64) {
        let status = self.full_status();
        (status.state, status.idle_timeout_secs)
    }

    /// Unlock with the password of `account` and the current stamp.
    fn unlock(&mut self, account: &vectors::Account) {
        let stamp = self.full_status().stamp;
        let password = SecretBytes::new(account.password.clone().into_bytes());
        let line = self.next(|id| encode_unlock(&id, &password, stamp.as_deref()).unwrap());
        assert!(matches!(
            self.answer(&line, Expect::Empty),
            Outcome::Ok(Payload::Empty)
        ));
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
    let mut child = agent(&dir, &sock, &["--idle-timeout", "30s"]);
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
    let mut child = agent(&dir, &sock, &[]);
    wait_for_socket(&sock);
    assert_eq!(reported_idle_timeout(&sock), 900);
    child.kill().unwrap();
    child.wait().unwrap();
    fs::remove_dir_all(dir).unwrap();
}

#[test]
fn a_zero_idle_timeout_is_a_usage_error() {
    let dir = scratch();
    let status = agent(&dir, &dir.join("agent.sock"), &["--idle-timeout", "0s"])
        .wait()
        .unwrap();
    assert_eq!(status.code(), Some(2));
    fs::remove_dir_all(dir).unwrap();
}

#[test]
fn an_unsafe_directory_stops_the_start_with_exit_1() {
    let dir = scratch();
    fs::set_permissions(&dir, fs::Permissions::from_mode(0o755)).unwrap();
    let status = agent(&dir, &dir.join("agent.sock"), &[]).wait().unwrap();
    assert_eq!(status.code(), Some(1));
    fs::remove_dir_all(dir).unwrap();
}

#[test]
fn unlock_over_the_socket_then_status_is_unlocked_and_sigterm_exits_0() {
    let account = vectors::pbkdf2();
    let dir = scratch();
    seed(&dir, &account, "https://vault.example.test");
    let sock = dir.join("agent.sock");
    let mut child = agent(&dir, &sock, &[]);
    wait_for_socket(&sock);
    let mut session = Session::open(&sock);
    let status = session.full_status();
    assert_eq!(status.state, LockState::Locked);
    assert!(status.logged_in && status.stamp.is_some());
    session.unlock(&account);
    assert_eq!(session.status(), (LockState::Unlocked, 900));

    terminate(&child);
    let status = child.wait().unwrap();
    assert!(status.success(), "SIGTERM exits 0, got {status}");
    assert!(!sock.exists(), "the socket file is removed");
    fs::remove_dir_all(dir).unwrap();
}

#[test]
fn an_unusable_state_directory_stops_nothing_and_the_requests_report_it() {
    let dir = scratch();
    let sock = dir.join("agent.sock");
    let mut child = command(&dir, &sock)
        .env("XDG_STATE_HOME", "relative")
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    wait_for_socket(&sock);
    let mut session = Session::open(&sock);
    let Outcome::Error(error) = session.request(RequestKind::Status, Expect::Status) else {
        panic!("a status")
    };
    assert_eq!(error.code, ErrorCode::StateUnreadable);
    assert!(matches!(
        session.request(RequestKind::Lock { all: false }, Expect::Empty),
        Outcome::Ok(Payload::Empty)
    ));
    child.kill().unwrap();
    child.wait().unwrap();
    fs::remove_dir_all(dir).unwrap();
}

/// Exit never waits (`TM-MEM-14`): a sync that is inside a request to a server that does not
/// answer is abandoned.
#[test]
fn sigterm_stops_the_agent_while_a_sync_waits_for_the_server() {
    let account = vectors::pbkdf2();
    let mock = Mock::start(|_: &Sent| {
        std::thread::sleep(Duration::from_secs(20));
        Reply::json(500, "{}")
    });
    let dir = scratch();
    seed(&dir, &account, &mock.http_url());
    let sock = dir.join("agent.sock");
    let mut child = agent(&dir, &sock, &[]);
    wait_for_socket(&sock);
    let mut session = Session::open(&sock);
    let line = session.next(|id| {
        encode_request(&Request {
            profile: None,
            id,
            kind: RequestKind::Sync,
        })
        .unwrap()
    });
    session.writer.write_all(line.as_bytes()).unwrap();
    let start = Instant::now();
    while mock.connections() == 0 {
        assert!(start.elapsed() < Duration::from_secs(10), "no request made");
        std::thread::sleep(Duration::from_millis(20));
    }

    let stopping = Instant::now();
    terminate(&child);
    assert!(child.wait().unwrap().success());
    assert!(
        stopping.elapsed() < Duration::from_secs(1),
        "{:?}",
        stopping.elapsed()
    );
    // The mock's handler is still asleep; it goes with the process.
    std::mem::forget(mock);
    fs::remove_dir_all(dir).unwrap();
}

const CODE: &str = "123456";
const ACCESS: &str = "SYNTHETIC-ACCESS-TOKEN";
const REFRESH: &str = "SYNTHETIC-REFRESH-TOKEN";

/// The server of one account that asks for a TOTP code.
fn server(account: &vectors::Account) -> Mock {
    let vectors::Kdf::Pbkdf2 { iterations } = account.kdf else {
        panic!("not pbkdf2")
    };
    let kdf = format!(
        r#"{{"kdf":0,"kdfIterations":{iterations},"kdfMemory":null,"kdfParallelism":null}}"#
    );
    let body = fixture::body_with_profile_key(Some(&account.protected_key));
    let tokens = |key: &str| {
        json!({"access_token": ACCESS, "refresh_token": REFRESH, "expires_in": 7200,
            "token_type": "Bearer", "Key": key, "Kdf": 0})
        .to_string()
    };
    let granted = tokens(&account.protected_key);
    Mock::start(move |request: &Sent| match request.path.as_str() {
        "/identity/accounts/prelogin" => Reply::json(200, &kdf),
        "/identity/connect/token"
            if request.form_value("grant_type").as_deref() == Some("refresh_token")
                || request.form_value("twoFactorToken").is_some() =>
        {
            Reply::json(200, &granted)
        }
        "/identity/connect/token" => Reply::json(
            400,
            r#"{"error":"invalid_grant","TwoFactorProviders":["0"],"TwoFactorProviders2":{"0":null}}"#,
        ),
        path if path.starts_with("/api/sync") => Reply::json(200, &body),
        _ => Reply::json(404, "{}"),
    })
}

/// Drive a sign-in, a sync, an unlock and a sign-out, and give back the agent's log.
fn driven_log(level: Option<&str>) -> (String, String, PathBuf) {
    let account = vectors::pbkdf2();
    let mock = server(&account);
    let dir = scratch();
    let sock = dir.join("agent.sock");
    let mut start = command(&dir, &sock);
    if let Some(level) = level {
        start.env("TYR_LOG", level);
    }
    let child = start.stderr(Stdio::piped()).spawn().unwrap();
    wait_for_socket(&sock);
    let mut session = Session::open(&sock);
    let secret = |text: &str| Some(SecretBytes::new(text.as_bytes().to_vec()));
    let mut request = SignIn {
        server: Some(mock.http_url()),
        email: Some(account.email.clone()),
        ca_file: None,
        password: secret(&account.password),
        totp_code: None,
        check: false,
    };
    for expected_signed_in in [false, true] {
        let line = session.next(|id| encode_sign_in(&id, &request).unwrap());
        let Outcome::Ok(Payload::SignIn(answer)) = session.answer(&line, Expect::SignIn) else {
            panic!("not a sign-in answer")
        };
        match *answer {
            SignInOk::TwoFactorRequired => assert!(!expected_signed_in),
            SignInOk::SignedIn { sync, .. } => {
                assert!(expected_signed_in);
                assert!(sync.is_some(), "the first sync");
            }
        }
        request.totp_code = secret(CODE);
    }
    assert!(matches!(
        session.request(RequestKind::Sync, Expect::Sync),
        Outcome::Ok(Payload::Sync(_))
    ));
    session.unlock(&account);
    assert!(matches!(
        session.request(RequestKind::SignOut { all: false }, Expect::Empty),
        Outcome::Ok(Payload::Empty)
    ));
    terminate(&child);
    let output = child.wait_with_output().unwrap();
    assert!(output.status.success());
    let log = String::from_utf8_lossy(&output.stderr).into_owned();
    (log, mock.http_url(), dir)
}

#[test]
fn the_log_of_an_account_dialogue_holds_no_secret_at_any_level() {
    let account = vectors::pbkdf2();
    let (log, _, dir) = driven_log(Some("trace"));
    assert!(
        log.contains("listening"),
        "the agent logged at trace: {log}"
    );
    let mut secrets = fixture::kept_cipherstrings();
    secrets.extend(fixture::plaintexts());
    secrets.extend(
        [
            account.password.as_str(),
            account.hash_base64.as_str(),
            account.protected_key.as_str(),
            CODE,
            ACCESS,
            REFRESH,
        ]
        .map(str::to_owned),
    );
    for secret in &secrets {
        assert!(
            !log.contains(secret.as_str()),
            "the log holds {secret}: {log}"
        );
    }
    fs::remove_dir_all(dir).unwrap();
}

#[test]
fn the_default_log_names_no_email_server_or_path() {
    let account = vectors::pbkdf2();
    let (log, server, dir) = driven_log(None);
    let state = dir.join("xdg");
    for private in [
        account.email.as_str(),
        server.trim_start_matches("http://"),
        state.to_str().unwrap(),
    ] {
        assert!(!log.contains(private), "the log holds {private}: {log}");
    }
    fs::remove_dir_all(dir).unwrap();
}

#[test]
fn the_reads_over_the_real_agent_answer_and_the_logs_hold_nothing_of_them() {
    let account = vectors::pbkdf2();
    let dir = scratch();
    seed(&dir, &account, "https://vault.example.test");
    seed_cache(&dir, &account, vectors::totp::PBKDF2_STEAM);
    let sock = dir.join("agent.sock");
    let child = command(&dir, &sock)
        .env("TYR_LOG", "trace")
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    wait_for_socket(&sock);

    let mut session = Session::open(&sock);
    // Protocol 2 reset the capability list.
    let hello = session.next(|id| {
        encode_request(&Request {
            profile: None,
            id,
            kind: RequestKind::Hello { protocol: 2 },
        })
        .unwrap()
    });
    let Outcome::Ok(Payload::Hello(hello)) = session.answer(&hello, Expect::Hello) else {
        panic!("not a hello answer")
    };
    assert_eq!(hello.capabilities, [] as [String; 0]);

    session.unlock(&account);

    // The system clock decides the code, so the code is only checked for its shape. A Steam secret
    // is used because five characters of its alphabet cannot be mistaken for a timestamp.
    let line = session.next(|id| {
        encode_request(&Request {
            profile: None,
            id,
            kind: RequestKind::ItemList(ItemListRequest {
                name: Some("TYPED-SENTINEL-4711".to_owned()),
                ..ItemListRequest::default()
            }),
        })
        .unwrap()
    });
    let Outcome::Ok(Payload::ItemList(list)) = session.answer(&line, Expect::ItemList) else {
        panic!("not a list answer")
    };
    assert!(list.last && list.items.is_empty());

    let line = session.next(|id| {
        encode_request(&Request {
            profile: None,
            id,
            kind: RequestKind::ItemTotp(Box::new(ItemTotpRequest {
                selector: Selector {
                    item: Some(ITEM_ID.to_owned()),
                    default_match: 0,
                    ..Selector::default()
                },
                candidates: false,
                fuzzy: false,
            })),
        })
        .unwrap()
    });
    let Outcome::Ok(Payload::ItemTotp(ItemTotpOk::Code {
        code,
        period,
        remaining_secs,
        ..
    })) = session.answer(&line, Expect::ItemTotp)
    else {
        panic!("not a code answer")
    };
    let code = String::from_utf8(code.expose_bytes().to_vec()).unwrap();
    assert_eq!(code.len(), 5);
    assert!(
        code.bytes()
            .all(|byte| b"23456789BCDFGHJKMNPQRTVWXY".contains(&byte))
    );
    assert_eq!(period, 30);
    assert!((1..=30).contains(&remaining_secs));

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
        "TYPED-SENTINEL-4711",
        ITEM_ID,
    ] {
        assert!(!log.contains(secret), "the log holds {secret}: {log}");
    }
    fs::remove_dir_all(dir).unwrap();
}

#[test]
fn encrypt_over_the_real_agent_uses_the_os_source_and_the_logs_hold_no_plaintext_or_cipherstring() {
    let account = vectors::pbkdf2();
    let dir = scratch();
    seed(&dir, &account, "https://vault.example.test");
    let sock = dir.join("agent.sock");
    let child = command(&dir, &sock)
        .env("TYR_LOG", "trace")
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    wait_for_socket(&sock);

    let mut session = Session::open(&sock);
    session.unlock(&account);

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
