//! `tyr auth login` through the real binary, the real agent in process and a scripted mock of
//! the server. The accounts are the two of `vectors.json`; the mock checks the master password
//! hash against the vector and a fixed synthetic code for the TOTP account. Every test that can
//! reach a prompt passes `--password-stdin` or `--no-prompt`, so `/dev/tty` is never opened.
//! Synthetic values only (`TM-LEAK-7`).

#[path = "../../../../adapters/api/tests/support/mock.rs"]
mod mock;
#[path = "../../../../keyring/app/tests/support/mod.rs"]
mod vectors;

use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::Output;
use std::sync::Arc;
use std::thread::{self, JoinHandle};
use std::time::Duration;

use serde_json::{Value, json};
use tokio::sync::oneshot;
// arch-lint: allow(allow-dep) reason="dev-dependency for the real-agent test; tyr-cli is kept clear of it by the cargo tree gate"
use tyr_agent_server::{TokioClock, bind};
// arch-lint: allow(allow-dep) reason="dev-dependency for the real-agent test; tyr-cli is kept clear of it by the cargo tree gate"
use tyr_keyring::Keyring;
// arch-lint: allow(allow-dep) reason="dev-dependency for the real-agent test; tyr-cli is kept clear of it by the cargo tree gate"
use tyr_keyring_domain::IdleTimeout;

use crate::harness::{
    StateHome, assert_error, assert_valid, error_of, example, fake_agent, json_of, no_socket,
    scratch, tyr_stdin,
};
use mock::{Mock, Reply, Request};
use vectors::{Account, Kdf};

const ACCESS: &str = "SYNTHETIC-ACCESS-TOKEN-1";
const REFRESH: &str = "SYNTHETIC-REFRESH-TOKEN-1";
const CODE: &str = "123456";

/// The real agent, serving on a scratch socket from a thread of this process.
struct RealAgent {
    dir: PathBuf,
    stop: Option<oneshot::Sender<()>>,
    thread: Option<JoinHandle<()>>,
}

impl RealAgent {
    fn start() -> Self {
        let dir = scratch();
        let sock = dir.join("agent.sock");
        let (stop, rx) = oneshot::channel::<()>();
        let (ready_tx, ready_rx) = std::sync::mpsc::channel();
        let thread = thread::spawn(move || {
            let runtime = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .unwrap();
            runtime.block_on(async {
                let keyring = Keyring::new(
                    IdleTimeout::new(Duration::from_mins(15)).unwrap(),
                    Arc::new(TokioClock),
                );
                let server = bind(&sock, keyring).await.unwrap();
                ready_tx.send(()).unwrap();
                server
                    .serve(async {
                        let _ = rx.await;
                    })
                    .await;
            });
        });
        ready_rx.recv().unwrap();
        Self {
            dir,
            stop: Some(stop),
            thread: Some(thread),
        }
    }

    fn sock(&self) -> PathBuf {
        self.dir.join("agent.sock")
    }
}

impl Drop for RealAgent {
    fn drop(&mut self) {
        if let Some(stop) = self.stop.take() {
            let _ = stop.send(());
        }
        if let Some(thread) = self.thread.take() {
            thread.join().unwrap();
        }
        fs::remove_dir_all(&self.dir).ok();
    }
}

/// What the mock does at the token endpoint.
#[derive(Debug, Clone, Copy)]
enum Mode {
    Normal,
    /// Every grant is a plain `400`.
    WrongPassword,
    /// A second factor is needed and TOTP is not offered.
    OtherProvider,
    TooMany,
    Status(u16),
    Html,
    /// The other account's protected key.
    OtherKey,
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
    let kdf = kdf_json(account);
    let hash = account.hash_base64.clone();
    let key = match mode {
        Mode::OtherKey => other_key.to_owned(),
        _ => account.protected_key.clone(),
    };
    Mock::start(move |request: &Request| match request.path.as_str() {
        "/identity/accounts/prelogin" => Reply::json(200, &kdf),
        "/identity/connect/token" => token(request, &hash, &key, totp, mode),
        _ => Reply::json(404, "{}"),
    })
}

fn token(request: &Request, hash: &str, key: &str, totp: bool, mode: Mode) -> Reply {
    match mode {
        Mode::TooMany => return Reply::json(429, "{}"),
        Mode::Status(status) => return Reply::json(status, "{}"),
        Mode::Html => return Reply::text(200, "text/html", "<html>sign in</html>"),
        Mode::WrongPassword => return Reply::json(400, r#"{"error":"invalid_grant"}"#),
        Mode::OtherProvider => {
            return Reply::json(
                400,
                r#"{"error":"invalid_grant","TwoFactorProviders":["1"]}"#,
            );
        }
        Mode::Normal | Mode::OtherKey => {}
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
        let account = vectors::pbkdf2();
        let mock = server(&account, &vectors::argon2id().protected_key, true, mode);
        Self::with(account, mock)
    }

    /// The Argon2id account, without a second factor.
    fn argon2id(mode: Mode) -> Self {
        let account = vectors::argon2id();
        let mock = server(&account, &vectors::pbkdf2().protected_key, false, mode);
        Self::with(account, mock)
    }

    fn with(account: Account, mock: Mock) -> Self {
        Self {
            agent: RealAgent::start(),
            home: StateHome::new(),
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
    // The two requests of the grant carry the same device, and the second the code.
    let grants: Vec<Request> = world
        .mock
        .requests()
        .into_iter()
        .filter(|request| request.path == "/identity/connect/token")
        .collect();
    assert_eq!(grants.len(), 2);
    assert_eq!(
        grants[0].form_value("deviceIdentifier"),
        grants[1].form_value("deviceIdentifier")
    );
    assert_eq!(
        grants[1].form_value("twoFactorToken").as_deref(),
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

#[test]
fn the_json_is_the_partial_document_and_the_human_line_names_the_email() {
    // The document does not validate against `$defs/auth_login` until #35 adds `items`,
    // `folders` and `synced_at`; this test asserts the two fields it has.
    let world = World::argon2id(Mode::Normal);
    let out = world.login(&["--password-stdin"], &world.password_stdin(false));
    assert_eq!(
        json_of(&out.stdout),
        json!({"logged_in": true, "state": "unlocked"})
    );
    assert_eq!(out.stderr, [] as [u8; 0]);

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
        format!("logged in as {}\n", world.account.email)
    );
}

#[test]
fn each_failure_leaves_no_session_and_a_locked_agent() {
    let cases: [(Mode, bool, &str, i32, &str); 9] = [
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
    let fake = fake_agent(&dir, 2);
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
    // Without --server, with the agent absent: the usage error comes before the agent.
    let out = tyr_stdin(
        no_socket(),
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
        for name in ["account.json", "session.json"] {
            let content = fs::read_to_string(world.state_file(name)).unwrap();
            for secret in secrets {
                let allowed = name == "session.json" && secret == REFRESH;
                assert_eq!(content.contains(secret), allowed, "{name}: {secret}");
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
    use tyr_cli::error::{CliError, report};
    let mut stderr = Vec::new();
    assert_eq!(report(&CliError::cancelled(), true, &mut stderr), 130);
    let document: Value = json_of(&stderr);
    assert_valid("error", &document);
    assert_eq!(document, example("error-exit-130-cancelled"));
}
