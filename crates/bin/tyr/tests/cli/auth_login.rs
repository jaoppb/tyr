//! `tyr auth login` through the real binary, the real agent in process and a scripted mock of
//! the server. The accounts are the two of `vectors.json`; the mock checks the master password
//! hash against the vector and a fixed synthetic code for the TOTP account. Every test that can
//! reach a prompt passes `--password-stdin` or `--no-prompt`, so `/dev/tty` is never opened.
//! Synthetic values only (`TM-LEAK-7`).

#[path = "../../../../adapters/api/tests/support/sync_fixture.rs"]
pub mod fixture;
#[path = "../../../../adapters/api/tests/support/mock.rs"]
pub mod mock;
// arch-lint: allow(allow-dep) reason="test-only"
#[path = "../../../../adapters/api/tests/support/tls.rs"]
pub mod tls;
#[path = "../../../../keyring/app/tests/support/mod.rs"]
pub mod vectors;

use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::Output;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use crate::harness::{
    LONG_LOCK_WAIT, RealAgent, StateHome, assert_error, assert_valid, error_of, example,
    fake_agent, json_of, no_socket, scratch, tyr_stdin,
};
use mock::{Mock, Reply, Request};
use serde_json::{Value, json};
use tyr_cli::error::{CliError, report};
use vectors::{Account, Kdf};

const ACCESS: &str = "SYNTHETIC-ACCESS-TOKEN-1";
const REFRESH: &str = "SYNTHETIC-REFRESH-TOKEN-1";
const CODE: &str = "123456";
const REFRESHED_ACCESS: &str = "SYNTHETIC-ACCESS-TOKEN-2";
const REFRESHED_REFRESH: &str = "SYNTHETIC-REFRESH-TOKEN-2";

/// What the mock does at the token endpoint.
#[derive(Debug, Clone, Copy)]
enum Mode {
    Normal,
    /// Every grant is a plain `400`.
    WrongPassword,
    /// Every grant is refused for the client version.
    OldClient,
    /// A second factor is needed and TOTP is not offered.
    OtherProvider,
    TooMany,
    Status(u16),
    Html,
    /// The other account's protected key.
    OtherKey,
}

/// What the mock does at `/api/sync`.
#[derive(Debug, Clone, Copy)]
enum Sync {
    /// The fixture's body, with the account's protected key as `profile.key`.
    Normal,
    /// Not served: a `404`.
    Absent,
    Status(u16),
    /// A `401` for the first request, the body after.
    FirstUnauthorized,
}

fn kdf_json(account: &Account) -> String {
    match account.kdf {
        Kdf::Pbkdf2 { iterations } => {
            format!(
                r#"{{"kdf":0,"kdfIterations":{iterations},"kdfMemory":null,"kdfParallelism":null}}"#
            )
        }
        Kdf::Argon2id {
            iterations,
            memory_mib,
            parallelism,
        } => format!(
            r#"{{"kdf":1,"kdfIterations":{iterations},"kdfMemory":{memory_mib},"kdfParallelism":{parallelism}}}"#
        ),
    }
}

/// A mock of the server for `account`. `totp` makes it ask for a code.
fn server(account: &Account, other_key: &str, totp: bool, mode: Mode) -> Mock {
    server_syncing(account, other_key, totp, mode, Sync::Normal)
}

fn server_syncing(account: &Account, other_key: &str, totp: bool, mode: Mode, sync: Sync) -> Mock {
    let kdf = kdf_json(account);
    let body = fixture::body_with_profile_key(Some(&account.protected_key));
    let syncs = AtomicUsize::new(0);
    let hash = account.hash_base64.clone();
    let key = match mode {
        Mode::OtherKey => other_key.to_owned(),
        _ => account.protected_key.clone(),
    };
    Mock::start(move |request: &Request| match request.path.as_str() {
        "/identity/accounts/prelogin" => Reply::json(200, &kdf),
        "/identity/connect/token" => token(request, &hash, &key, totp, mode),
        path if path.starts_with("/api/sync") => {
            let call = syncs.fetch_add(1, Ordering::SeqCst);
            match sync {
                Sync::Absent => Reply::json(404, "{}"),
                Sync::Status(status) => Reply::json(status, "{}"),
                Sync::FirstUnauthorized if call == 0 => Reply::json(401, "{}"),
                Sync::Normal | Sync::FirstUnauthorized => Reply::json(200, &body),
            }
        }
        _ => Reply::json(404, "{}"),
    })
}

fn token(request: &Request, hash: &str, key: &str, totp: bool, mode: Mode) -> Reply {
    match mode {
        Mode::TooMany => return Reply::json(429, "{}"),
        Mode::Status(status) => return Reply::json(status, "{}"),
        Mode::Html => return Reply::text(200, "text/html", "<html>sign in</html>"),
        Mode::WrongPassword => return Reply::json(400, r#"{"error":"invalid_grant"}"#),
        Mode::OldClient => {
            return Reply::json(400, r#"{"error":"invalid_client_version"}"#);
        }
        Mode::OtherProvider => {
            return Reply::json(
                400,
                r#"{"error":"invalid_grant","TwoFactorProviders":["1"]}"#,
            );
        }
        Mode::Normal | Mode::OtherKey => {}
    }
    if request.form_value("grant_type").as_deref() == Some("refresh_token") {
        return Reply::json(
            200,
            &json!({
                "access_token": REFRESHED_ACCESS, "refresh_token": REFRESHED_REFRESH,
                "expires_in": 7200, "token_type": "Bearer",
            })
            .to_string(),
        );
    }
    if request.form_value("password").as_deref() != Some(hash) {
        return Reply::json(400, r#"{"error":"invalid_grant"}"#);
    }
    if totp {
        match request.form_value("twoFactorToken") {
            None => {
                return Reply::json(
                    400,
                    r#"{"error":"invalid_grant","TwoFactorProviders":["0"],"TwoFactorProviders2":{"0":null}}"#,
                );
            }
            Some(code)
                if code != CODE
                    || request.form_value("twoFactorProvider").as_deref() != Some("0") =>
            {
                return Reply::json(
                    400,
                    r#"{"error":"invalid_grant","message":"Invalid TOTP code"}"#,
                );
            }
            Some(_) => {}
        }
    }
    Reply::json(
        200,
        &json!({
            "access_token": ACCESS, "refresh_token": REFRESH, "expires_in": 7200,
            "token_type": "Bearer", "Key": key, "Kdf": 0,
        })
        .to_string(),
    )
}

struct World {
    agent: RealAgent,
    home: StateHome,
    mock: Mock,
    account: Account,
}

impl World {
    /// The PBKDF2 account, with TOTP.
    fn pbkdf2(mode: Mode) -> Self {
        Self::pbkdf2_syncing(mode, Sync::Normal)
    }

    fn pbkdf2_syncing(mode: Mode, sync: Sync) -> Self {
        let account = vectors::pbkdf2();
        let other = vectors::argon2id().protected_key;
        let mock = server_syncing(&account, &other, true, mode, sync);
        Self::with(account, mock)
    }

    /// The Argon2id account, without a second factor.
    fn argon2id(mode: Mode) -> Self {
        Self::argon2id_syncing(mode, Sync::Normal)
    }

    fn argon2id_syncing(mode: Mode, sync: Sync) -> Self {
        let account = vectors::argon2id();
        let other = vectors::pbkdf2().protected_key;
        let mock = server_syncing(&account, &other, false, mode, sync);
        Self::with(account, mock)
    }

    fn with(account: Account, mock: Mock) -> Self {
        Self::waiting(account, mock, tyr_store::LOCK_WAIT)
    }

    /// The Argon2id account with 300 ms as the agent's bound of the state lock.
    fn impatient() -> Self {
        let account = vectors::argon2id();
        let other = vectors::pbkdf2().protected_key;
        let mock = server_syncing(&account, &other, false, Mode::Normal, Sync::Normal);
        Self::waiting(account, mock, std::time::Duration::from_millis(300))
    }

    fn waiting(account: Account, mock: Mock, wait: std::time::Duration) -> Self {
        let home = StateHome::new();
        Self {
            agent: RealAgent::start_waiting(&home, wait),
            home,
            mock,
            account,
        }
    }

    fn run(&self, args: &[&str], env: &[(&str, &str)], stdin: &str) -> Output {
        tyr_stdin(
            &self.agent.sock(),
            self.home.path(),
            args,
            env,
            stdin.as_bytes(),
        )
    }

    /// `auth login` with the server and email of the account, `--json`, and `extra` flags.
    fn login(&self, extra: &[&str], stdin: &str) -> Output {
        let url = self.mock.http_url();
        let mut args = vec!["auth", "login", "--json", "--server", &url];
        args.extend(["--email", &self.account.email]);
        args.extend(extra);
        self.run(&args, &[], stdin)
    }

    fn password_stdin(&self, with_code: bool) -> String {
        if with_code {
            format!("{}\n{CODE}\n", self.account.password)
        } else {
            format!("{}\n", self.account.password)
        }
    }

    fn vault_state(&self) -> String {
        let out = self.run(&["vault", "status", "--json"], &[], "");
        assert_eq!(out.status.code(), Some(0));
        json_of(&out.stdout)["state"].as_str().unwrap().to_owned()
    }

    fn state_file(&self, name: &str) -> PathBuf {
        self.home.state_dir().join(name)
    }

    fn session_exists(&self) -> bool {
        self.state_file("session.json").exists()
    }
}

fn mode_of(path: &Path) -> u32 {
    fs::metadata(path).unwrap().permissions().mode() & 0o777
}

#[test]
fn a_totp_account_logs_in_with_the_password_and_the_code_on_stdin() {
    let world = World::pbkdf2(Mode::Normal);
    let out = world.login(&["--password-stdin"], &world.password_stdin(true));
    assert_eq!(
        out.status.code(),
        Some(0),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(world.vault_state(), "unlocked");
    let status = world.run(&["auth", "status", "--json"], &[], "");
    let status = json_of(&status.stdout);
    assert_eq!(status["logged_in"], true);
    assert_eq!(status["email"], world.account.email.as_str());
    for name in ["account.json", "session.json"] {
        assert_eq!(mode_of(&world.state_file(name)), 0o600, "{name}");
    }
    assert_eq!(mode_of(&world.home.state_dir()), 0o700);
    let session = fs::read_to_string(world.state_file("session.json")).unwrap();
    assert!(session.contains(REFRESH));
    assert!(!session.contains(ACCESS), "no access token on disk");
    // The grant without a code, then, once the code is known, the whole sign-in again: the grant
    // without a code and the grant with it, the two with the same device (contracts section 10).
    let grants: Vec<Request> = world
        .mock
        .requests()
        .into_iter()
        .filter(|request| request.path == "/identity/connect/token")
        .collect();
    assert_eq!(grants.len(), 3);
    assert_eq!(
        grants[1].form_value("deviceIdentifier"),
        grants[2].form_value("deviceIdentifier")
    );
    assert_eq!(grants[1].form_value("twoFactorToken"), None);
    assert_eq!(
        grants[2].form_value("twoFactorToken").as_deref(),
        Some(CODE)
    );
}

#[test]
fn an_argon2id_account_without_a_second_factor_logs_in() {
    let world = World::argon2id(Mode::Normal);
    let out = world.login(&["--password-stdin"], &world.password_stdin(false));
    assert_eq!(
        out.status.code(),
        Some(0),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(world.vault_state(), "unlocked");
    let grants = world
        .mock
        .requests()
        .iter()
        .filter(|request| request.path == "/identity/connect/token")
        .count();
    assert_eq!(grants, 1, "no second request without a second factor");
}

fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs()
}

fn count_of(world: &World, path: &str) -> usize {
    world
        .mock
        .requests()
        .iter()
        .filter(|request| request.path.starts_with(path))
        .count()
}

#[test]
fn the_json_is_the_full_document_for_both_accounts() {
    for world in [World::argon2id(Mode::Normal), World::pbkdf2(Mode::Normal)] {
        let totp = world.account.email == vectors::pbkdf2().email;
        let before = now();
        let out = world.login(&["--password-stdin"], &world.password_stdin(totp));
        let after = now();
        assert_eq!(
            out.status.code(),
            Some(0),
            "{}",
            String::from_utf8_lossy(&out.stderr)
        );
        let document = json_of(&out.stdout);
        assert_valid("auth_login", &document);
        assert_eq!(document["logged_in"], true);
        assert_eq!(document["state"], "unlocked");
        assert_eq!(document["items"], fixture::KEPT_ITEMS);
        assert_eq!(document["folders"], fixture::KEPT_FOLDERS);
        let synced_at = tyr_vault_domain::SyncTime::parse(document["synced_at"].as_str().unwrap())
            .unwrap()
            .unix_secs();
        assert!((before..=after).contains(&synced_at), "{synced_at}");
        assert_eq!(out.stderr, [] as [u8; 0]);
    }
}

#[test]
fn the_human_line_names_the_email_and_the_counts() {
    let world = World::argon2id(Mode::Normal);
    let url = world.mock.http_url();
    let out = world.run(
        &[
            "auth",
            "login",
            "--server",
            &url,
            "--email",
            &world.account.email,
            "--password-stdin",
        ],
        &[],
        &world.password_stdin(false),
    );
    assert_eq!(out.status.code(), Some(0));
    assert_eq!(
        String::from_utf8(out.stdout).unwrap(),
        format!("logged in as {}, 2 items, 1 folder\n", world.account.email)
    );
}

#[test]
fn the_first_sync_uses_the_grants_access_token_without_a_refresh() {
    let world = World::argon2id(Mode::Normal);
    let out = world.login(&["--password-stdin"], &world.password_stdin(false));
    assert_eq!(out.status.code(), Some(0));
    let requests = world.mock.requests();
    let syncs: Vec<&Request> = requests
        .iter()
        .filter(|request| request.path.starts_with("/api/sync"))
        .collect();
    assert_eq!(syncs.len(), 1);
    assert_eq!(
        syncs[0].header("authorization"),
        Some(format!("Bearer {ACCESS}").as_str())
    );
    let grants = requests
        .iter()
        .filter(|request| request.path == "/identity/connect/token")
        .count();
    assert_eq!(grants, 1, "the sign-in grant only: no refresh");
    let cache = world.state_file("vault.json");
    assert_eq!(mode_of(&cache), 0o600);
    let session = fs::read_to_string(world.state_file("session.json")).unwrap();
    assert!(session.contains(REFRESH));
}

#[test]
fn a_cache_of_version_3_left_from_before_the_login_is_replaced_by_the_first_sync() {
    let world = World::argon2id(Mode::Normal);
    world.home.ensure_dir();
    let old = r#"{"version":3,"synced_at":"2020-01-01T00:00:00Z","user_id":null,"folders":[],"ciphers":[{"id":"LEFTOVER-MARKER"}]}"#;
    fs::write(world.state_file("vault.json"), old).unwrap();
    let out = world.login(&["--password-stdin"], &world.password_stdin(false));
    assert_eq!(
        out.status.code(),
        Some(0),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let text = fs::read_to_string(world.state_file("vault.json")).unwrap();
    assert!(
        !text.contains("LEFTOVER-MARKER"),
        "the old cache survived the login"
    );
    let document: Value = serde_json::from_str(&text).unwrap();
    assert_eq!(document["version"], 3);
    assert_eq!(
        document["ciphers"].as_array().unwrap().len(),
        fixture::CIPHERS
    );
}

#[test]
fn a_401_on_the_first_sync_refreshes_once_and_retries_once() {
    let world = World::argon2id_syncing(Mode::Normal, Sync::FirstUnauthorized);
    let out = world.login(&["--password-stdin"], &world.password_stdin(false));
    assert_eq!(
        out.status.code(),
        Some(0),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert_valid("auth_login", &json_of(&out.stdout));
    assert_eq!(count_of(&world, "/api/sync"), 2);
    assert_eq!(count_of(&world, "/identity/connect/token"), 2);
    let requests = world.mock.requests();
    let syncs: Vec<&Request> = requests
        .iter()
        .filter(|request| request.path.starts_with("/api/sync"))
        .collect();
    assert_eq!(
        syncs[1].header("authorization"),
        Some(format!("Bearer {REFRESHED_ACCESS}").as_str())
    );
    let session = fs::read_to_string(world.state_file("session.json")).unwrap();
    assert!(session.contains(REFRESHED_REFRESH));
}

const FIRST_SYNC_MESSAGE: &str = "logged in, but the first sync failed. Run: tyr vault sync";

#[test]
fn a_failed_first_sync_keeps_the_login_and_drops_the_old_cache() {
    let cases: [(Sync, &str); 3] = [
        (Sync::Status(500), "sync_failed"),
        (Sync::Absent, "sync_failed"),
        (Sync::Status(429), "rate_limited"),
    ];
    for (sync, code) in cases {
        let world = World::argon2id_syncing(Mode::Normal, sync);
        // A cache from before the login must not survive a failed first sync.
        world.home.ensure_dir();
        fs::write(world.state_file("vault.json"), b"{}").unwrap();
        let out = world.login(&["--password-stdin"], &world.password_stdin(false));
        assert_error(&out, code);
        assert_eq!(out.status.code(), Some(7), "{sync:?}");
        assert_eq!(out.stdout, [] as [u8; 0], "{sync:?}");
        assert_eq!(error_of(&out)["error"]["message"], FIRST_SYNC_MESSAGE);
        assert!(!world.state_file("vault.json").exists(), "{sync:?}");
        assert!(world.session_exists(), "{sync:?}: the login is kept");
        assert_eq!(world.vault_state(), "unlocked", "{sync:?}");
        let status = world.run(&["auth", "status", "--json"], &[], "");
        assert_eq!(json_of(&status.stdout)["logged_in"], true);
    }
}

#[test]
fn after_a_failed_first_sync_vault_sync_succeeds_once_the_server_recovers() {
    // The first sync gets a 500; the next request gets the body.
    let account = vectors::argon2id();
    let syncs = Arc::new(AtomicUsize::new(0));
    let body = fixture::body_with_profile_key(Some(&account.protected_key));
    let hash = account.hash_base64.clone();
    let kdf = kdf_json(&account);
    let key = account.protected_key.clone();
    let counter = Arc::clone(&syncs);
    let mock = Mock::start(move |request: &Request| match request.path.as_str() {
        "/identity/accounts/prelogin" => Reply::json(200, &kdf),
        "/identity/connect/token" => token(request, &hash, &key, false, Mode::Normal),
        path if path.starts_with("/api/sync") => {
            if counter.fetch_add(1, Ordering::SeqCst) == 0 {
                Reply::json(500, "{}")
            } else {
                Reply::json(200, &body)
            }
        }
        _ => Reply::json(404, "{}"),
    });
    let world = World::with(account, mock);
    let out = world.login(&["--password-stdin"], &world.password_stdin(false));
    assert_eq!(out.status.code(), Some(7));
    let out = world.run(&["vault", "sync", "--json"], &[], "");
    assert_eq!(
        out.status.code(),
        Some(0),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(world.state_file("vault.json").exists());
}

#[test]
fn each_failure_leaves_no_session_and_a_locked_agent() {
    let cases: [(Mode, bool, &str, i32, &str); 10] = [
        (
            Mode::OldClient,
            false,
            "PASSWORD\n",
            1,
            "client_version_refused",
        ),
        (Mode::WrongPassword, true, "password\n", 5, "wrong_password"),
        (Mode::Normal, true, "WRONG\n123456\n", 5, "wrong_password"),
        (
            Mode::Normal,
            true,
            "PASSWORD\n000000\n",
            5,
            "wrong_totp_code",
        ),
        (
            Mode::OtherProvider,
            true,
            "PASSWORD\n123456\n",
            5,
            "unsupported_two_factor",
        ),
        (Mode::TooMany, false, "PASSWORD\n", 7, "rate_limited"),
        (
            Mode::Status(500),
            false,
            "PASSWORD\n",
            7,
            "server_unreachable",
        ),
        (
            Mode::Status(404),
            false,
            "PASSWORD\n",
            7,
            "server_unreachable",
        ),
        (Mode::Html, false, "PASSWORD\n", 7, "server_unreachable"),
        (Mode::OtherKey, false, "PASSWORD\n", 1, "internal"),
    ];
    for (mode, totp, stdin, exit, code) in cases {
        let world = if totp {
            World::pbkdf2(mode)
        } else {
            World::argon2id(mode)
        };
        let stdin = stdin
            .replace("PASSWORD", &world.account.password)
            .replace("WRONG", "not the password");
        let out = world.login(&["--password-stdin"], &stdin);
        assert_error(&out, code);
        assert_eq!(out.status.code(), Some(exit), "{mode:?}");
        assert!(!world.session_exists(), "{mode:?}");
        assert!(
            !world.state_file("account.json").exists(),
            "{mode:?}: nothing was written"
        );
        assert_eq!(world.vault_state(), "locked", "{mode:?}");
    }
}

#[test]
fn nothing_listening_is_server_unreachable() {
    let account = vectors::argon2id();
    let port = {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        listener.local_addr().unwrap().port()
    };
    let world = World::with(account, server(&vectors::pbkdf2(), "", false, Mode::Normal));
    let url = format!("http://127.0.0.1:{port}");
    let out = world.run(
        &[
            "auth",
            "login",
            "--json",
            "--server",
            &url,
            "--email",
            &world.account.email,
            "--password-stdin",
        ],
        &[],
        &world.password_stdin(false),
    );
    assert_error(&out, "server_unreachable");
    assert_eq!(out.status.code(), Some(7));
    assert!(!world.session_exists());
    assert_eq!(world.vault_state(), "locked");
}

#[test]
fn no_agent_is_exit_11_before_any_input_or_network() {
    let world = World::argon2id(Mode::Normal);
    let url = world.mock.http_url();
    let out = tyr_stdin(
        no_socket(),
        world.home.path(),
        &[
            "auth",
            "login",
            "--json",
            "--server",
            &url,
            "--email",
            &world.account.email,
            "--password-stdin",
        ],
        &[],
        b"",
    );
    assert_error(&out, "agent_unavailable");
    assert_eq!(out.status.code(), Some(11));
    assert!(world.mock.requests().is_empty());
    assert_eq!(world.mock.connections(), 0);
    assert!(!world.state_file("account.json").exists());
}

#[test]
fn an_agent_of_another_version_is_exit_12() {
    let world = World::argon2id(Mode::Normal);
    let dir = scratch();
    let fake = fake_agent(&dir, 1);
    let url = world.mock.http_url();
    let out = tyr_stdin(
        &dir.join("agent.sock"),
        world.home.path(),
        &[
            "auth",
            "login",
            "--json",
            "--server",
            &url,
            "--email",
            &world.account.email,
            "--password-stdin",
        ],
        &[],
        b"",
    );
    assert_error(&out, "agent_version_mismatch");
    assert_eq!(out.status.code(), Some(12));
    assert!(world.mock.requests().is_empty());
    drop(fake);
}

#[test]
fn already_logged_in_is_exit_2() {
    let world = World::argon2id(Mode::Normal);
    world.home.seed_logged_in();
    let out = world.login(&["--password-stdin"], &world.password_stdin(false));
    assert_error(&out, "already_logged_in");
    assert_eq!(out.status.code(), Some(2));
    assert!(world.mock.requests().is_empty());
}

#[test]
fn a_first_login_needs_a_server_and_the_server_must_be_acceptable() {
    let world = World::argon2id(Mode::Normal);
    // Without --server: the agent decides it, before any password is asked.
    let out = tyr_stdin(
        &world.agent.sock(),
        world.home.path(),
        &[
            "auth",
            "login",
            "--json",
            "--email",
            &world.account.email,
            "--password-stdin",
        ],
        &[],
        b"",
    );
    assert_error(&out, "usage");
    assert_eq!(
        error_of(&out)["error"]["message"],
        "--server is required on the first login. Run: tyr auth login --help"
    );
    assert_eq!(out.status.code(), Some(2));

    for url in [
        "http://192.0.2.1",
        "http://example.test",
        "ftp://vault.example.test",
        "vault",
    ] {
        let out = tyr_stdin(
            no_socket(),
            world.home.path(),
            &[
                "auth",
                "login",
                "--json",
                "--server",
                url,
                "--password-stdin",
            ],
            &[],
            b"",
        );
        assert_error(&out, "usage");
        assert_eq!(out.status.code(), Some(2), "{url}");
        let text = String::from_utf8_lossy(&out.stderr);
        assert!(!text.contains(url), "the value is not echoed");
    }
    let out = tyr_stdin(
        no_socket(),
        world.home.path(),
        &[
            "auth",
            "login",
            "--json",
            "--server",
            "https://vault.example.test",
            "--email",
            "no-at-sign",
        ],
        &[],
        b"",
    );
    assert_error(&out, "usage");
    assert!(!String::from_utf8_lossy(&out.stderr).contains("no-at-sign"));
}

#[test]
fn input_that_cannot_be_asked_is_exit_10() {
    let world = World::argon2id(Mode::Normal);
    let url = world.mock.http_url();
    // No --email on a first login: not asked on the terminal under --password-stdin.
    let out = world.run(
        &[
            "auth",
            "login",
            "--json",
            "--server",
            &url,
            "--password-stdin",
        ],
        &[],
        &world.password_stdin(false),
    );
    assert_error(&out, "prompt_required");
    assert_eq!(out.status.code(), Some(10));
    // Or under --no-prompt.
    let out = world.run(
        &["auth", "login", "--json", "--no-prompt", "--server", &url],
        &[],
        "",
    );
    assert_error(&out, "prompt_required");
    // Without --password-stdin, with --no-prompt, and the email given.
    let out = world.run(
        &[
            "auth",
            "login",
            "--json",
            "--no-prompt",
            "--server",
            &url,
            "--email",
            &world.account.email,
        ],
        &[],
        "",
    );
    assert_error(&out, "prompt_required");
    assert_eq!(out.status.code(), Some(10));
    assert!(world.mock.requests().is_empty());

    // A code is wanted but stdin has one line.
    let world = World::pbkdf2(Mode::Normal);
    let out = world.login(&["--password-stdin"], &world.password_stdin(false));
    assert_error(&out, "prompt_required");
    assert_eq!(out.status.code(), Some(10));
    assert!(!world.session_exists());
    assert_eq!(world.vault_state(), "locked");
}

#[test]
fn logout_then_login_reuses_the_account_and_the_device() {
    let world = World::argon2id(Mode::Normal);
    let out = world.login(&["--password-stdin"], &world.password_stdin(false));
    assert_eq!(out.status.code(), Some(0));
    let out = world.run(&["auth", "logout", "--json"], &[], "");
    assert_eq!(out.status.code(), Some(0));
    assert!(!world.session_exists());
    // No other flag: the server and the email are the stored ones.
    let out = world.run(
        &["auth", "login", "--json", "--password-stdin"],
        &[],
        &world.password_stdin(false),
    );
    assert_eq!(
        out.status.code(),
        Some(0),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(world.vault_state(), "unlocked");
    let devices: Vec<String> = world
        .mock
        .requests()
        .iter()
        .filter(|request| request.path == "/identity/connect/token")
        .map(|request| request.form_value("deviceIdentifier").unwrap())
        .collect();
    assert_eq!(devices.len(), 2);
    assert_eq!(devices[0], devices[1]);
    assert_eq!(devices[0].len(), 36);
}

#[test]
fn a_ca_file_must_be_a_pem_file_with_a_certificate() {
    let world = World::argon2id(Mode::Normal);
    let dir = scratch();
    let empty = dir.join("empty.pem");
    fs::write(&empty, "").unwrap();
    for path in ["/nonexistent/ca.pem", empty.to_str().unwrap()] {
        let out = world.login(
            &["--password-stdin", "--ca-file", path],
            &world.password_stdin(false),
        );
        assert_error(&out, "usage");
        assert_eq!(out.status.code(), Some(2));
        assert_eq!(
            error_of(&out)["error"]["message"],
            "--ca-file must be a PEM file with at least one certificate. Run: tyr auth login --help"
        );
    }
    assert!(world.mock.requests().is_empty());
    fs::remove_dir_all(dir).ok();
}

#[test]
fn secrets_have_no_flag_and_no_environment_variable() {
    let world = World::argon2id(Mode::Normal);
    let url = world.mock.http_url();
    for flag in ["--password", "--totp", "--token", "--master-password"] {
        let out = world.run(
            &[
                "auth",
                "login",
                "--json",
                "--server",
                &url,
                flag,
                "SYNTHETIC-TYPED-x91",
            ],
            &[],
            "",
        );
        assert_error(&out, "usage");
        let all = [out.stdout.as_slice(), out.stderr.as_slice()].concat();
        assert!(
            !String::from_utf8_lossy(&all).contains("SYNTHETIC-TYPED"),
            "{flag}"
        );
    }
    // The environment changes nothing: with --no-prompt the password is still not available.
    let out = world.run(
        &[
            "auth",
            "login",
            "--json",
            "--no-prompt",
            "--server",
            &url,
            "--email",
            &world.account.email,
        ],
        &[
            ("TYR_PASSWORD", "SYNTHETIC-ENV-x91"),
            ("TYR_MASTER_PASSWORD", "SYNTHETIC-ENV-x91"),
            ("BW_PASSWORD", "SYNTHETIC-ENV-x91"),
        ],
        "",
    );
    assert_error(&out, "prompt_required");
    assert!(world.mock.requests().is_empty());
}

#[test]
fn no_secret_reaches_the_output_or_the_files_except_the_refresh_token() {
    for (json, trace) in [
        (true, None),
        (false, None),
        (true, Some("trace")),
        (false, Some("trace")),
    ] {
        let world = World::pbkdf2(Mode::Normal);
        let url = world.mock.http_url();
        let mut args = vec![
            "auth",
            "login",
            "--server",
            &url,
            "--email",
            &world.account.email,
            "--password-stdin",
        ];
        if json {
            args.push("--json");
        }
        let env: Vec<(&str, &str)> = trace.map(|level| ("TYR_LOG", level)).into_iter().collect();
        let out = world.run(&args, &env, &world.password_stdin(true));
        assert_eq!(out.status.code(), Some(0));
        let secrets = [
            world.account.password.as_str(),
            world.account.hash_base64.as_str(),
            ACCESS,
            REFRESH,
            CODE,
        ];
        let printed = [out.stdout.as_slice(), out.stderr.as_slice()].concat();
        let printed = String::from_utf8_lossy(&printed);
        for secret in secrets {
            assert!(
                !printed.contains(secret),
                "json={json} trace={trace:?}: {secret}"
            );
        }
        for name in ["account.json", "session.json", "vault.json"] {
            let content = fs::read_to_string(world.state_file(name)).unwrap();
            for secret in secrets {
                // The six digits of the code are also the fixture's revision date fraction.
                if name == "vault.json" && secret == CODE {
                    continue;
                }
                let allowed = name == "session.json" && secret == REFRESH;
                assert_eq!(content.contains(secret), allowed, "{name}: {secret}");
            }
            if name == "vault.json" {
                for plaintext in fixture::plaintexts() {
                    assert!(!content.contains(&plaintext), "vault.json holds plaintext");
                }
            }
        }
    }
}

#[test]
fn rate_limited_and_cancelled_render_valid_error_documents() {
    let world = World::argon2id(Mode::TooMany);
    let out = world.login(&["--password-stdin"], &world.password_stdin(false));
    assert_error(&out, "rate_limited");
    assert_eq!(out.status.code(), Some(7));
    assert_eq!(
        error_of(&out)["error"]["message"],
        "the server is limiting sign-in attempts. Wait a minute, then run: tyr auth login"
    );

    // Ctrl-C at a prompt cannot be typed through a pipe: the rendering is the same function
    // the binary calls.
    let mut stderr = Vec::new();
    assert_eq!(report(&CliError::cancelled(), true, &mut stderr), 130);
    let document: Value = json_of(&stderr);
    assert_valid("error", &document);
    assert_eq!(document, example("error-exit-130-cancelled"));
}

impl World {
    /// A login that owns what it needs, to run on another thread: `--password-stdin`, `--json`,
    /// the lock wait of `env`.
    fn login_owned(
        &self,
        with_code: bool,
        env: &'static [(&'static str, &'static str)],
    ) -> impl FnOnce() -> Output + Send + use<> {
        let url = self.mock.http_url();
        let email = self.account.email.clone();
        let sock = self.agent.sock();
        let home = self.home.path().to_owned();
        let stdin = self.password_stdin(with_code);
        move || {
            tyr_stdin(
                &sock,
                &home,
                &[
                    "auth",
                    "login",
                    "--json",
                    "--password-stdin",
                    "--server",
                    &url,
                    "--email",
                    &email,
                ],
                env,
                stdin.as_bytes(),
            )
        }
    }
}

#[test]
fn a_login_that_meets_a_held_lock_gives_the_agent_nothing_and_writes_nothing() {
    let world = World::impatient();
    let guard = world.home.hold_lock();
    let out = world.login_owned(false, &LONG_LOCK_WAIT)();
    assert_eq!(out.status.code(), Some(18));
    assert_error(&out, "state_busy");
    assert!(!world.session_exists());
    assert!(!world.state_file("account.json").exists());
    assert_eq!(world.vault_state(), "locked");
    assert_eq!(count_of(&world, "/api/sync"), 0);
    drop(guard);
    // Run again, unchanged: it now logs in.
    let out = world.login_owned(false, &LONG_LOCK_WAIT)();
    assert_eq!(out.status.code(), Some(0));
}

#[test]
fn a_login_waits_for_a_holder_and_the_holders_agent_key_is_untouched_meanwhile() {
    let world = World::argon2id(Mode::Normal);
    let guard = world.home.hold_lock();
    let run = world.login_owned(false, &LONG_LOCK_WAIT);
    let handle = std::thread::spawn(run);
    std::thread::sleep(std::time::Duration::from_millis(600));
    assert!(!handle.is_finished(), "it did not wait for the lock");
    // The holder's `encrypt` still runs under the old key: the agent got nothing yet.
    assert_eq!(world.vault_state(), "locked");
    assert!(!world.session_exists());
    drop(guard);
    let out = handle.join().unwrap();
    assert_eq!(out.status.code(), Some(0));
    assert_eq!(world.vault_state(), "unlocked");
}

#[test]
fn a_second_login_that_waited_behind_a_first_is_already_logged_in_and_changes_nothing() {
    let world = World::argon2id(Mode::Normal);
    let guard = world.home.hold_lock();
    let run = world.login_owned(false, &LONG_LOCK_WAIT);
    let handle = std::thread::spawn(run);
    std::thread::sleep(std::time::Duration::from_millis(600));
    // The first login finishes while the second waits: its files are on disk.
    world.home.seed_logged_in();
    let session = fs::read(world.state_file("session.json")).unwrap();
    let account = fs::read(world.state_file("account.json")).unwrap();
    drop(guard);
    let out = handle.join().unwrap();
    assert_error(&out, "already_logged_in");
    assert_eq!(out.status.code(), Some(2));
    assert_eq!(fs::read(world.state_file("session.json")).unwrap(), session);
    assert_eq!(fs::read(world.state_file("account.json")).unwrap(), account);
    assert_eq!(world.vault_state(), "locked", "nothing reached the agent");
}

#[test]
fn a_normal_login_does_not_wait_on_its_own_lock_for_the_first_sync() {
    // A bound of 300 ms: a first sync that took the lock again would be exit 18.
    let world = World::impatient();
    let out = world.login_owned(false, &LONG_LOCK_WAIT)();
    assert_eq!(
        out.status.code(),
        Some(0),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(count_of(&world, "/api/sync"), 1);
    // And the lock is free once the command ended.
    drop(world.home.hold_lock());
}

#[test]
fn a_code_for_an_account_that_wants_none_is_ignored() {
    let world = World::argon2id(Mode::Normal);
    let out = world.login(&["--password-stdin"], &world.password_stdin(true));
    assert_eq!(
        out.status.code(),
        Some(0),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let grants: Vec<Request> = world
        .mock
        .requests()
        .into_iter()
        .filter(|request| request.path == "/identity/connect/token")
        .collect();
    assert_eq!(grants.len(), 1);
    assert_eq!(grants[0].form_value("twoFactorToken"), None);
}

/// The check the CLI sends first: a login that is going to be refused reads no password, which an
/// empty stdin would turn into `prompt_required`.
#[test]
fn a_login_that_will_be_refused_asks_no_password() {
    let world = World::argon2id(Mode::Normal);
    let out = world.run(&["auth", "login", "--json", "--password-stdin"], &[], "");
    assert_error(&out, "usage");
    world.home.seed_logged_in();
    let out = world.login(&["--password-stdin"], "");
    assert_error(&out, "already_logged_in");
    assert!(world.mock.requests().is_empty());
}

#[test]
fn two_logins_at_once_give_one_session_written_once() {
    let world = World::argon2id(Mode::Normal);
    let first = std::thread::spawn(world.login_owned(false, &LONG_LOCK_WAIT));
    let second = world.login_owned(false, &LONG_LOCK_WAIT)();
    let outputs = [first.join().unwrap(), second];
    let succeeded = outputs.iter().filter(|out| out.status.success()).count();
    assert_eq!(succeeded, 1, "{outputs:?}");
    let refused = outputs.iter().find(|out| !out.status.success()).unwrap();
    assert_error(refused, "already_logged_in");
    assert!(world.session_exists());
}

#[test]
fn the_cli_needs_no_state_directory_of_its_own() {
    let world = World::argon2id(Mode::Normal);
    let url = world.mock.http_url();
    let elsewhere = world.home.path().join("nowhere");
    let run = |args: &[&str], stdin: &str| {
        tyr_stdin(&world.agent.sock(), &elsewhere, args, &[], stdin.as_bytes())
    };
    let login = run(
        &[
            "auth",
            "login",
            "--server",
            &url,
            "--email",
            &world.account.email,
            "--password-stdin",
        ],
        &world.password_stdin(false),
    );
    assert_eq!(
        login.status.code(),
        Some(0),
        "{}",
        String::from_utf8_lossy(&login.stderr)
    );
    assert_eq!(run(&["vault", "sync"], "").status.code(), Some(0));
    assert!(!elsewhere.exists(), "tyr created nothing");
}

#[test]
fn the_stamp_changes_at_every_sign_in_and_sign_out() {
    let world = World::argon2id(Mode::Normal);
    let stamp = || {
        let mut agent = tyr_agent_client::BlockingAgent::connect(&world.agent.sock()).unwrap();
        agent.status().unwrap().stamp
    };
    let login = || {
        let out = world.login(&["--password-stdin"], &world.password_stdin(false));
        assert_eq!(out.status.code(), Some(0));
    };
    assert_eq!(stamp(), None);
    login();
    let first = stamp().expect("a stamp");
    assert_eq!(
        world.run(&["auth", "logout"], &[], "").status.code(),
        Some(0)
    );
    assert_eq!(stamp(), None);
    login();
    assert_ne!(stamp().expect("a stamp"), first);
}

/// `TM-NET-4`: the CA file of the login is what the agent trusts; without it the server is not.
#[test]
fn a_private_ca_is_trusted_only_with_its_file() {
    let account = vectors::argon2id();
    let ca = tls::Ca::new();
    let kdf = kdf_json(&account);
    let hash = account.hash_base64.clone();
    let key = account.protected_key.clone();
    let body = fixture::body_with_profile_key(Some(&account.protected_key));
    let mock = Mock::start_with(
        tls::wrap(ca.server_config(&["127.0.0.1"])),
        move |request: &Request| match request.path.as_str() {
            "/identity/accounts/prelogin" => Reply::json(200, &kdf),
            "/identity/connect/token" => token(request, &hash, &key, false, Mode::Normal),
            path if path.starts_with("/api/sync") => Reply::json(200, &body),
            _ => Reply::json(404, "{}"),
        },
    );
    let url = format!("https://127.0.0.1:{}", mock.addr.port());
    let world = World::with(account, mock);
    let dir = scratch();
    let pem = dir.join("ca.pem");
    fs::write(&pem, ca.pem()).unwrap();
    let mut args = vec![
        "auth",
        "login",
        "--json",
        "--password-stdin",
        "--server",
        &url,
        "--email",
        &world.account.email,
    ];
    let password = world.password_stdin(false);
    let out = world.run(&args, &[], &password);
    assert_error(&out, "server_unreachable");
    assert!(!world.session_exists());
    args.extend(["--ca-file", pem.to_str().unwrap()]);
    let out = world.run(&args, &[], &password);
    assert_eq!(
        out.status.code(),
        Some(0),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    fs::remove_dir_all(dir).ok();
}

/// `TM-NET-3`: a redirect is not followed.
#[test]
fn a_redirect_is_not_followed() {
    let account = vectors::argon2id();
    let elsewhere = Mock::start(|_: &Request| Reply::json(200, "{}"));
    let target = format!("{}/identity/accounts/prelogin", elsewhere.http_url());
    let mock = Mock::start(move |_: &Request| Reply::redirect(302, &target));
    let world = World::with(account, mock);
    let out = world.login(&["--password-stdin"], &world.password_stdin(false));
    assert_error(&out, "server_unreachable");
    assert_eq!(elsewhere.connections(), 0);
}
