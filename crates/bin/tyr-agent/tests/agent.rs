//! The built `tyr-agent` with the built `tyr-agent-worker` beside it, against a mock server:
//! what a person sees of the agent, whichever of its processes does the work.

use std::fs;
use std::io::{BufRead, BufReader, Write};
use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use serde_json::json;
use tyr_identity::{LocalState, StateLock};
use tyr_identity_domain::{
    Account, DeviceId, Email, KdfParams, ProtectedUserKey, RefreshToken, ServerUrl,
    Session as Stored,
};
use tyr_ipc::{
    BackgroundState, CacheState, ErrorCode, Expect, FolderCreateBody, Id, ItemListRequest,
    ItemTotpOk, ItemTotpRequest, LockState, Outcome, Payload, Request, RequestKind, SecretBytes,
    Secrets, Selector, SignIn, SignInOk, StatusOk, WriteBody, WriteRequest, decode_response,
    encode_request, encode_sign_in, encode_unlock, encode_write,
};
use tyr_store::{StateDir, StateLocker};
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
        .env("XDG_CONFIG_HOME", dir.join("config"))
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

/// Write `config.toml` for the agent of `dir`, with `mode`.
fn configure(dir: &Path, text: &str, mode: u32) {
    let config = dir.join("config").join("tyr");
    fs::create_dir_all(&config).unwrap();
    for path in [dir.join("config"), config.clone()] {
        fs::set_permissions(path, fs::Permissions::from_mode(0o700)).unwrap();
    }
    let file = config.join("config.toml");
    fs::write(&file, text).unwrap();
    fs::set_permissions(file, fs::Permissions::from_mode(mode)).unwrap();
}

/// The directory of the state of the profile `default` (`local-state.md` section 2.1).
fn default_dir(dir: &Path) -> StateDir {
    StateDir::at(dir.join("xdg").join("tyr")).in_profiles("default")
}

/// Seed the account of `vector` on `server`, with a session, in the state of `dir`.
fn seed(dir: &Path, vector: &vectors::Account, server: &str) {
    let mut state = default_dir(dir);
    state.create().unwrap();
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
    let mut state = default_dir(dir);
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
        let line = self.next(|id| encode_unlock(&id, &password, stamp.as_deref(), None).unwrap());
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
    configure(&dir, "[agent]\nidle_timeout = \"30s\"\n", 0o600);
    let mut child = agent(&dir, &sock, &[]);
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
fn the_removed_flag_is_an_unknown_argument() {
    let dir = scratch();
    let status = agent(&dir, &dir.join("agent.sock"), &["--idle-timeout", "30s"])
        .wait()
        .unwrap();
    assert_eq!(status.code(), Some(2));
    fs::remove_dir_all(dir).unwrap();
}

/// Run the agent on `text` until it exits: its code and its stderr. It serves nothing.
fn refused(text: &str, mode: u32) -> (Option<i32>, String) {
    let dir = scratch();
    configure(&dir, text, mode);
    let sock = dir.join("agent.sock");
    let output = command(&dir, &sock).output().unwrap();
    assert!(!sock.exists(), "nothing is served");
    let log = String::from_utf8(output.stderr).unwrap();
    assert!(!log.contains(dir.to_str().unwrap()), "no path: {log}");
    fs::remove_dir_all(dir).unwrap();
    (output.status.code(), log)
}

#[test]
fn an_invalid_or_unsafe_configuration_stops_the_start_with_exit_16() {
    for text in [
        "not toml [",
        "[agent]\nidle_timeout = 900\n",
        "[agent.sync]\ninterval = \"1m\"\n",
        "[agent.sync.retry]\nmin = \"2h\"\n",
        "agent = true\n",
    ] {
        let (code, log) = refused(text, 0o600);
        assert_eq!(code, Some(16), "{text}");
        assert_eq!(
            log,
            "tyr-agent: the configuration file is not valid. Fix it. Its path: tyr config path\n",
            "{text}"
        );
    }
    let (code, log) = refused("", 0o666);
    assert_eq!(code, Some(16));
    assert_eq!(
        log,
        "tyr-agent: the configuration file or its directory has unsafe ownership or \
         permissions. Fix them. Its path: tyr config path\n"
    );
}

#[test]
fn an_unknown_key_warns_once_and_the_cli_tables_are_not_looked_at() {
    let dir = scratch();
    let sock = dir.join("agent.sock");
    configure(
        &dir,
        "[agent]\nshell = \"SYNTHETIC-VALUE\"\n[profile.work.agent]\nfoo = \"SYNTHETIC-VALUE\"\n\
         [profile.work.cli]\npicker = 3\n[cli]\npicker = 3\n[pinentry]\nprogram = \"SYNTHETIC-PROGRAM\"\n",
        0o600,
    );
    let mut child = command(&dir, &sock).stderr(Stdio::piped()).spawn().unwrap();
    wait_for_socket(&sock);
    terminate(&child);
    let output = {
        let mut log = String::new();
        std::io::Read::read_to_string(&mut child.stderr.take().unwrap(), &mut log).unwrap();
        assert!(child.wait().unwrap().success());
        log
    };
    assert_eq!(
        output.matches("unknown configuration key").count(),
        2,
        "{output}"
    );
    assert!(
        output.contains("agent.shell") && output.contains("profile.work.agent.foo"),
        "{output}"
    );
    assert!(!output.contains("SYNTHETIC"), "{output}");
    assert!(
        !output.contains("pinentry") && !output.contains("cli."),
        "{output}"
    );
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
        let line = session.next(|id| encode_sign_in(&id, &request, None).unwrap());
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
    // Protocol 2 reset the capability list; the supervisor adds `stop`.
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
    assert_eq!(hello.capabilities, ["stop"]);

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

/// A write over the real agent: the check, the write, what the server got, and a log at `trace`
/// that holds none of the values (`TM-LEAK-1`, `TM-LEAK-4`, `TM-MEM-12`).
#[test]
fn a_write_over_the_real_agent_sends_ciphertext_only_and_the_logs_hold_no_secret() {
    let account = vectors::pbkdf2();
    let bodies = Arc::new(Mutex::new(Vec::<String>::new()));
    let seen = Arc::clone(&bodies);
    let body = fixture::body_with_profile_key(Some(&account.protected_key));
    let mock = Mock::start(move |request: &Sent| match request.path.as_str() {
        "/identity/connect/token" => Reply::json(
            200,
            &json!({"access_token": ACCESS, "refresh_token": REFRESH, "expires_in": 7200,
                "token_type": "Bearer"})
            .to_string(),
        ),
        "/api/folders" => {
            seen.lock()
                .unwrap()
                .push(String::from_utf8_lossy(&request.body).into_owned());
            Reply::json(
                200,
                r#"{"id":"0a1b2c3d-0000-4000-8000-00000000000a","name":"2.x|y|z",
                    "revisionDate":"2026-01-15T10:30:00Z"}"#,
            )
        }
        path if path.starts_with("/api/sync") => Reply::json(200, &body),
        _ => Reply::json(404, "{}"),
    });
    let dir = scratch();
    seed(&dir, &account, &mock.http_url());
    seed_cache(&dir, &account, vectors::totp::PBKDF2_STEAM);
    configure(&dir, "[agent.sync]\nenabled = false\n", 0o600);
    let sock = dir.join("agent.sock");
    let child = command(&dir, &sock)
        .env("TYR_LOG", "trace")
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    wait_for_socket(&sock);
    let mut session = Session::open(&sock);
    session.unlock(&account);

    let name = "SENTINEL-FOLDER-NAME";
    let write = |check: bool, stamp: Option<String>| WriteRequest {
        check,
        stamp,
        body: WriteBody::FolderCreate(FolderCreateBody {
            name: name.to_owned(),
        }),
        secrets: Secrets::default(),
    };
    let line = session.next(|id| encode_write(&id, &write(true, None), None).unwrap());
    let Outcome::Ok(Payload::Check(check)) = session.answer(&line, Expect::Check) else {
        panic!("not a check answer")
    };
    let line =
        session.next(|id| encode_write(&id, &write(false, Some(check.stamp)), None).unwrap());
    let Outcome::Ok(Payload::Write(written)) = session.answer(&line, Expect::Write) else {
        panic!("not a write answer")
    };
    assert_eq!(written.cache, CacheState::Updated);
    let sent = bodies.lock().unwrap().clone();
    assert_eq!(sent.len(), 1);
    assert!(sent[0].starts_with(r#"{"name":"2."#), "{}", sent[0]);
    assert!(!sent[0].contains(name));

    terminate(&child);
    let output = child.wait_with_output().unwrap();
    assert!(output.status.success());
    let log = String::from_utf8_lossy(&output.stderr);
    assert!(
        log.contains("listening"),
        "the agent logged at trace: {log}"
    );
    for secret in [name, account.password.as_str(), ACCESS, REFRESH] {
        assert!(!log.contains(secret), "the log holds {secret}: {log}");
    }
    fs::remove_dir_all(dir).unwrap();
}

/// What the background server saw of one refresh or sync.
#[derive(Clone, Default)]
struct Seen {
    /// The refresh token each refresh sent.
    sent: Arc<Mutex<Vec<String>>>,
    /// The refresh token in `session.json` when each `/api/sync` arrived.
    stored: Arc<Mutex<Vec<String>>>,
}

/// The refresh token `session.json` of `dir` holds now.
fn stored_token(dir: &Path) -> String {
    let state = default_dir(dir);
    let session = state.load_session().unwrap().unwrap();
    session.refresh_token.expose_str().to_owned()
}

/// A server whose refresh rotates the token to `SYNTHETIC-ROTATED-<n>`, and accepts every token
/// it ever gave out, as contracts section 8 observed. `on_refresh` runs before each answer.
fn rotating_server(
    account: &vectors::Account,
    dir: &Path,
    seen: &Seen,
    on_refresh: impl Fn(usize) + Send + Sync + 'static,
) -> Mock {
    let body = fixture::body_with_profile_key(Some(&account.protected_key));
    let (seen, dir) = (seen.clone(), dir.to_owned());
    Mock::start(move |request: &Sent| match request.path.as_str() {
        "/identity/connect/token" => {
            let count = {
                let mut sent = seen.sent.lock().unwrap();
                sent.push(request.form_value("refresh_token").unwrap());
                sent.len()
            };
            on_refresh(count);
            Reply::json(
                200,
                &json!({"access_token": ACCESS, "refresh_token": format!("SYNTHETIC-ROTATED-{count}"),
                    "expires_in": 7200, "token_type": "Bearer"})
                .to_string(),
            )
        }
        path if path.starts_with("/api/sync") => {
            seen.stored.lock().unwrap().push(stored_token(&dir));
            Reply::json(200, &body)
        }
        _ => Reply::json(404, "{}"),
    })
}

/// Poll `status` until `done` accepts it.
fn until_status(session: &mut Session, done: impl Fn(&StatusOk) -> bool) -> StatusOk {
    let start = Instant::now();
    loop {
        let status = session.full_status();
        if done(&status) {
            return status;
        }
        assert!(start.elapsed() < Duration::from_secs(10), "{status:?}");
        std::thread::sleep(Duration::from_millis(20));
    }
}

#[test]
fn the_start_sync_stores_the_rotated_token_before_it_uses_the_answer() {
    let account = vectors::pbkdf2();
    let dir = scratch();
    let seen = Seen::default();
    let mock = rotating_server(&account, &dir, &seen, |_| {});
    seed(&dir, &account, &mock.http_url());
    let sock = dir.join("agent.sock");
    let mut child = agent(&dir, &sock, &[]);
    wait_for_socket(&sock);
    let mut session = Session::open(&sock);
    let status = until_status(&mut session, |status| {
        status.background_sync.last_success.is_some()
    });
    assert_eq!(status.background_sync.state, BackgroundState::On);
    assert_eq!(status.state, LockState::Locked);
    assert!(status.last_sync.is_some());
    assert_eq!(*seen.stored.lock().unwrap(), ["SYNTHETIC-ROTATED-1"]);
    assert!(matches!(
        session.request(RequestKind::Sync, Expect::Sync),
        Outcome::Ok(Payload::Sync(_))
    ));
    // The access token is kept between runs (`local-state.md` section 6.6): one refresh.
    assert_eq!(*seen.sent.lock().unwrap(), ["SYNTHETIC-REFRESH-TOKEN-0"]);
    terminate(&child);
    assert!(child.wait().unwrap().success());
    fs::remove_dir_all(dir).unwrap();
}

/// The process id of the worker of `default`, as the agent's log says it, once it does.
fn worker_pid(log: &Mutex<String>) -> u32 {
    let start = Instant::now();
    loop {
        let found = log.lock().unwrap().lines().find_map(|line| {
            line.split_once("worker started profile=default pid=")
                .map(|(_, pid)| pid.trim().parse().unwrap())
        });
        if let Some(pid) = found {
            return pid;
        }
        assert!(start.elapsed() < Duration::from_secs(10), "no worker");
        std::thread::sleep(Duration::from_millis(5));
    }
}

/// Gather the lines of the stderr of `child` as they come.
fn gather(child: &mut Child) -> (Arc<Mutex<String>>, std::thread::JoinHandle<()>) {
    let lines = BufReader::new(child.stderr.take().unwrap());
    let log = Arc::new(Mutex::new(String::new()));
    let sink = Arc::clone(&log);
    let reading = std::thread::spawn(move || {
        for line in lines.lines().map_while(Result::ok) {
            let mut log = sink.lock().unwrap();
            log.push_str(&line);
            log.push('\n');
        }
    });
    (log, reading)
}

/// The worker, which holds the token, is killed after the server rotated it and before it could
/// store the new one.
#[test]
fn a_crash_between_the_refresh_and_the_store_is_survived() {
    let account = vectors::pbkdf2();
    let dir = scratch();
    let seen = Seen::default();
    let victim = Arc::new(AtomicU32::new(0));
    let kill = Arc::clone(&victim);
    let mock = rotating_server(&account, &dir, &seen, move |count| {
        if count == 1 {
            while kill.load(Ordering::SeqCst) == 0 {
                std::thread::sleep(Duration::from_millis(5));
            }
            let status = Command::new("kill")
                .args(["-KILL", &kill.load(Ordering::SeqCst).to_string()])
                .status()
                .unwrap();
            assert!(status.success());
            // What was stored by the time the worker is gone.
            std::thread::sleep(Duration::from_millis(200));
        }
    });
    seed(&dir, &account, &mock.http_url());
    let sock = dir.join("agent.sock");
    let mut child = command(&dir, &sock).stderr(Stdio::piped()).spawn().unwrap();
    let (log, reading) = gather(&mut child);
    victim.store(worker_pid(&log), Ordering::SeqCst);

    // The agent starts the worker again, which syncs with the token it finds.
    let start = Instant::now();
    while seen.stored.lock().unwrap().is_empty() {
        assert!(start.elapsed() < Duration::from_secs(10), "no sync");
        std::thread::sleep(Duration::from_millis(20));
    }
    assert_eq!(
        *seen.sent.lock().unwrap(),
        ["SYNTHETIC-REFRESH-TOKEN-0", "SYNTHETIC-REFRESH-TOKEN-0"]
    );
    assert_eq!(*seen.stored.lock().unwrap(), ["SYNTHETIC-ROTATED-2"]);
    terminate(&child);
    assert!(child.wait().unwrap().success());
    reading.join().unwrap();
    fs::remove_dir_all(dir).unwrap();
}

#[test]
fn a_rejected_refresh_token_stops_the_background_work_and_the_cache_stays() {
    let account = vectors::pbkdf2();
    let mock = Mock::start(|_: &Sent| Reply::json(400, r#"{"error":"invalid_grant"}"#));
    let dir = scratch();
    seed(&dir, &account, &mock.http_url());
    seed_cache(&dir, &account, "");
    let cache = dir.join("xdg/tyr/profiles/default/vault.json");
    let before = fs::read(&cache).unwrap();
    let sock = dir.join("agent.sock");
    let mut child = agent(&dir, &sock, &[]);
    wait_for_socket(&sock);
    let mut session = Session::open(&sock);
    let status = until_status(&mut session, |status| {
        status.background_sync.state == BackgroundState::Stopped
    });
    let failure = status.background_sync.last_failure.unwrap();
    assert_eq!(failure.kind, ErrorCode::SessionExpired);
    let Outcome::Error(error) = session.request(RequestKind::Sync, Expect::Sync) else {
        panic!("a sync")
    };
    assert_eq!(error.code, ErrorCode::SessionExpired);
    assert_eq!(fs::read(&cache).unwrap(), before);
    terminate(&child);
    assert!(child.wait().unwrap().success());
    fs::remove_dir_all(dir).unwrap();
}

#[test]
fn a_switched_off_timer_makes_no_request_at_start() {
    let account = vectors::pbkdf2();
    let mock = Mock::start(|_: &Sent| Reply::json(500, "{}"));
    let dir = scratch();
    seed(&dir, &account, &mock.http_url());
    configure(
        &dir,
        "[agent.sync]\nenabled = false\n[agent.notifications]\nenabled = false\n",
        0o600,
    );
    let sock = dir.join("agent.sock");
    let mut child = agent(&dir, &sock, &[]);
    wait_for_socket(&sock);
    let mut session = Session::open(&sock);
    assert_eq!(
        session.full_status().background_sync.state,
        BackgroundState::Off
    );
    std::thread::sleep(Duration::from_millis(300));
    assert_eq!(mock.connections(), 0);
    terminate(&child);
    assert!(child.wait().unwrap().success());
    fs::remove_dir_all(dir).unwrap();
}

/// What a failed background sync logs at the default level: its kind, and nothing of the account.
#[test]
fn a_failed_background_sync_is_logged_by_its_kind_only() {
    let account = vectors::pbkdf2();
    let mock = Mock::start(|_: &Sent| Reply::json(500, "SYNTHETIC-BODY"));
    let dir = scratch();
    seed(&dir, &account, &mock.http_url());
    let sock = dir.join("agent.sock");
    let mut child = command(&dir, &sock).stderr(Stdio::piped()).spawn().unwrap();
    wait_for_socket(&sock);
    let mut session = Session::open(&sock);
    until_status(&mut session, |status| {
        status.background_sync.last_failure.is_some()
    });
    terminate(&child);
    let mut log = String::new();
    std::io::Read::read_to_string(&mut child.stderr.take().unwrap(), &mut log).unwrap();
    assert!(child.wait().unwrap().success());
    assert!(log.contains("background sync failed"), "{log}");
    for secret in [
        "SYNTHETIC",
        account.email.as_str(),
        mock.http_url().as_str(),
        dir.to_str().unwrap().trim_start_matches('/'),
    ] {
        // The socket line names the socket, which is inside the scratch directory.
        let hits = log
            .lines()
            .filter(|line| !line.contains("listening") && line.contains(secret));
        assert_eq!(hits.count(), 0, "{secret}: {log}");
    }
    fs::remove_dir_all(dir).unwrap();
}

/// Exit never waits (`TM-MEM-14`): nor for the sync the agent started on its own.
#[test]
fn sigterm_stops_the_agent_while_its_start_sync_waits_for_the_server() {
    let account = vectors::pbkdf2();
    let mock = Mock::start(|_: &Sent| {
        std::thread::sleep(Duration::from_secs(20));
        Reply::json(500, "{}")
    });
    let dir = scratch();
    seed(&dir, &account, &mock.http_url());
    let sock = dir.join("agent.sock");
    let mut child = agent(&dir, &sock, &[]);
    let start = Instant::now();
    while mock.connections() == 0 {
        assert!(start.elapsed() < Duration::from_secs(10), "no request made");
        std::thread::sleep(Duration::from_millis(20));
    }
    let stopping = Instant::now();
    terminate(&child);
    assert!(child.wait().unwrap().success());
    assert!(stopping.elapsed() < Duration::from_secs(1));
    // The mock's handler is still asleep; it goes with the process.
    std::mem::forget(mock);
    fs::remove_dir_all(dir).unwrap();
}

/// `local-state.md` section 6.1: the lock is held for the agent's life, so a second agent on the
/// same directory, or one started while an older `tyr` command holds it, refuses to start.
#[test]
fn a_second_agent_on_the_same_state_directory_refuses_to_start() {
    let dir = scratch();
    let sock = dir.join("agent.sock");
    let mut first = agent(&dir, &sock, &[]);
    wait_for_socket(&sock);
    let other = dir.join("other.sock");
    let output = command(&dir, &other)
        .stderr(Stdio::piped())
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(1));
    let error = String::from_utf8_lossy(&output.stderr);
    assert!(
        error.contains("another tyr-agent, or an older tyr command, is using the state directory"),
        "{error}"
    );
    assert!(!other.exists(), "nothing is served");

    // The lock goes with the process: the next agent takes it, also after a kill.
    first.kill().unwrap();
    first.wait().unwrap();
    let mut next = agent(&dir, &other, &[]);
    wait_for_socket(&other);
    let older = StateLocker::new(StateDir::at(dir.join("xdg").join("tyr")), Duration::ZERO);
    assert!(older.acquire().is_err(), "an older tyr waits behind it");
    terminate(&next);
    assert!(next.wait().unwrap().success());
    fs::remove_dir_all(dir).unwrap();
}

/// Section 8.1: the temporary files a killed process left are removed at the start.
#[test]
fn leftover_temporary_files_are_removed_at_start() {
    let account = vectors::pbkdf2();
    let dir = scratch();
    seed(&dir, &account, "https://vault.example.test");
    let leftover = dir.join("xdg/tyr/profiles/default/.vault.json.tmp.1");
    fs::write(&leftover, b"x").unwrap();
    let sock = dir.join("agent.sock");
    let mut child = agent(&dir, &sock, &[]);
    wait_for_socket(&sock);
    // The worker removes them when it reads the state, before it answers for it.
    assert!(Session::open(&sock).full_status().logged_in);
    assert!(!leftover.exists());
    terminate(&child);
    assert!(child.wait().unwrap().success());
    fs::remove_dir_all(dir).unwrap();
}

#[test]
fn a_profile_table_that_is_not_valid_stops_the_start() {
    for text in [
        "[profile.work.agent]\nidle_timeout = 1\n",
        "[profile.\"SYNTHETIC NAME\".agent]\n",
    ] {
        let dir = scratch();
        configure(&dir, text, 0o600);
        let output = command(&dir, &dir.join("agent.sock")).output().unwrap();
        assert_eq!(output.status.code(), Some(16), "{text}");
        let log = String::from_utf8(output.stderr).unwrap();
        assert!(!log.contains("SYNTHETIC"), "{log}");
    }
}

/// Every line of the log about a profile says which one (P2 of #208), and none carries an email or
/// a token.
#[test]
fn each_line_about_a_profile_names_it() {
    let dir = scratch();
    let sock = dir.join("agent.sock");
    let account = vectors::pbkdf2();
    // Nothing listens: each profile's sync at start fails, and is logged.
    let port = {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        listener.local_addr().unwrap().port()
    };
    let server = format!("http://127.0.0.1:{port}");
    seed(&dir, &account, &server);
    let default = default_dir(&dir);
    let mut work = StateDir::at(dir.join("xdg").join("tyr")).in_profiles("work");
    work.create().unwrap();
    work.save_account(&default.load_account().unwrap().unwrap())
        .unwrap();
    work.save_session(&default.load_session().unwrap().unwrap())
        .unwrap();
    let mut child = command(&dir, &sock)
        .env("TYR_LOG", "debug")
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let lines = BufReader::new(child.stderr.take().unwrap());
    let log = Arc::new(Mutex::new(String::new()));
    let sink = Arc::clone(&log);
    let reading = std::thread::spawn(move || {
        for line in lines.lines().map_while(Result::ok) {
            let mut log = sink.lock().unwrap();
            log.push_str(&line);
            log.push('\n');
        }
    });
    let failed = |log: &str, name: &str| {
        log.lines().any(|line| {
            line.contains("background sync failed") && line.contains(&format!("profile={name}"))
        })
    };
    let start = Instant::now();
    loop {
        let so_far = log.lock().unwrap().clone();
        if failed(&so_far, "default") && failed(&so_far, "work") {
            break;
        }
        assert!(start.elapsed() < Duration::from_secs(30), "{so_far}");
        std::thread::sleep(Duration::from_millis(20));
    }
    terminate(&child);
    assert!(child.wait().unwrap().success());
    reading.join().unwrap();
    let log = log.lock().unwrap().clone();
    for line in log.lines().filter(|line| {
        line.contains("sync") || line.contains("notification") || line.contains("stamp")
    }) {
        assert!(line.contains("profile="), "{line}");
    }
    assert!(!log.contains(&account.email), "{log}");
    assert!(!log.contains("SYNTHETIC-REFRESH-TOKEN"), "{log}");
    fs::remove_dir_all(dir).unwrap();
}

/// A state directory of one account, as `v0.4.0` left it, is the `default` profile: its files
/// move to `profiles/default/` as they were (`local-state.md` section 8.1).
#[test]
fn a_state_of_one_account_is_moved_and_served_as_default() {
    let dir = scratch();
    let sock = dir.join("agent.sock");
    let account = vectors::pbkdf2();
    seed(&dir, &account, "https://vault.example.test");
    let state = dir.join("xdg").join("tyr");
    let moved = state.join("profiles").join("default");
    let before = ["account.json", "session.json"].map(|name| {
        let bytes = fs::read(moved.join(name)).unwrap();
        fs::rename(moved.join(name), state.join(name)).unwrap();
        bytes
    });
    fs::remove_dir_all(state.join("profiles")).unwrap();
    configure(
        &dir,
        "[agent.sync]\nenabled = false\n[agent.notifications]\nenabled = false\n",
        0o600,
    );
    let mut child = agent(&dir, &sock, &[]);
    wait_for_socket(&sock);
    let mut session = Session::open(&sock);
    assert!(session.full_status().logged_in);
    session.unlock(&account);
    terminate(&child);
    assert!(child.wait().unwrap().success());
    let after = ["account.json", "session.json"].map(|name| fs::read(moved.join(name)).unwrap());
    assert_eq!(before, after);
    assert!(!state.join("account.json").exists() && !state.join("session.json").exists());
    fs::remove_dir_all(dir).unwrap();
}

/// The `agent` table of a profile reaches that profile and no other (M6).
#[test]
fn a_profile_takes_the_idle_timeout_of_its_table() {
    let dir = scratch();
    let sock = dir.join("agent.sock");
    configure(
        &dir,
        "[agent]\nidle_timeout = \"40s\"\n[profile.work.agent]\nidle_timeout = \"30s\"\n",
        0o600,
    );
    let mut child = agent(&dir, &sock, &[]);
    wait_for_socket(&sock);
    let mut session = Session::open(&sock);
    assert_eq!(session.status().1, 40);
    let line = session.next(|id| {
        encode_request(&Request {
            profile: Some("work".to_owned()),
            id,
            kind: RequestKind::Status,
        })
        .unwrap()
    });
    let Outcome::Ok(Payload::Status(status)) = session.answer(&line, Expect::Status) else {
        panic!("error answer")
    };
    assert_eq!(status.idle_timeout_secs, 30);
    child.kill().unwrap();
    child.wait().unwrap();
    fs::remove_dir_all(dir).unwrap();
}
