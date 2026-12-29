//! The client against the real agent server in this process, with the vectors of
//! `bitwarden-contracts/vectors.json` for both accounts at their full KDF parameters.
//!
//! This is the only place that pulls the server and the keyring into the client crate, and only as
//! dev-dependencies; Cargo and the `cargo tree` gate of `just rust-lint` guard `tyr-cli` against
//! them (`crate-layout.md` section 4, "Test-only edges").

#[path = "../../../keyring/app/tests/support/mod.rs"]
mod vectors;

/// The wiring of `tyr-agent-worker`, so that the agent in process is the one the binary builds
/// (`crate-layout.md` section 4).
// arch-lint: allow(allow-dep) reason="test-only edges; tyr-cli is kept clear of them by the cargo tree gate"
#[path = "../../../bin/tyr-agent-worker/src/wiring.rs"]
mod wiring;

use std::fs;
use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicU32, Ordering};
use std::time::Duration;

use tokio::sync::oneshot;
use tokio::task::JoinHandle;
use tyr_agent_client::{Agent, LockState, RequestError, SecretBytes, SignInFields};
use tyr_ipc::ErrorCode;
// arch-lint: allow(allow-dep) reason="dev-dependency for the real-agent test; tyr-cli is kept clear of it by the cargo tree gate"
use tyr_agent_server::{TokioClock, inherited};
// arch-lint: allow(allow-dep) reason="dev-dependency for the real-agent test; tyr-cli is kept clear of it by the cargo tree gate"
use tyr_keyring::Keyring;
// arch-lint: allow(allow-dep) reason="dev-dependency for the real-agent test; tyr-cli is kept clear of it by the cargo tree gate"
use tyr_keyring_domain::IdleTimeout;
// arch-lint: allow(allow-dep) reason="test-only edges; tyr-cli is kept clear of them by the cargo tree gate"
use tyr_store::{LOCK_WAIT, StateDir};
// arch-lint: allow(allow-dep) reason="test-only edges; tyr-cli is kept clear of them by the cargo tree gate"
use tyr_identity::LocalState;
// arch-lint: allow(allow-dep) reason="test-only edges; tyr-cli is kept clear of them by the cargo tree gate"
use tyr_identity_domain::Account as Stored;
// arch-lint: allow(allow-dep) reason="test-only edges; tyr-cli is kept clear of them by the cargo tree gate"
use tyr_identity_domain::DeviceId;
// arch-lint: allow(allow-dep) reason="test-only edges; tyr-cli is kept clear of them by the cargo tree gate"
use tyr_identity_domain::Email;
// arch-lint: allow(allow-dep) reason="test-only edges; tyr-cli is kept clear of them by the cargo tree gate"
use tyr_identity_domain::KdfParams;
// arch-lint: allow(allow-dep) reason="test-only edges; tyr-cli is kept clear of them by the cargo tree gate"
use tyr_identity_domain::ProtectedUserKey;
// arch-lint: allow(allow-dep) reason="test-only edges; tyr-cli is kept clear of them by the cargo tree gate"
use tyr_identity_domain::RefreshToken;
// arch-lint: allow(allow-dep) reason="test-only edges; tyr-cli is kept clear of them by the cargo tree gate"
use tyr_identity_domain::ServerUrl;
// arch-lint: allow(allow-dep) reason="test-only edges; tyr-cli is kept clear of them by the cargo tree gate"
use tyr_identity_domain::Session;
use vectors::Account;

struct Running {
    dir: PathBuf,
    sock: PathBuf,
    stop: oneshot::Sender<()>,
    task: JoinHandle<()>,
}

/// A running agent whose state holds a session of `account`, written before it starts: it reads
/// the files once.
async fn start(account: &Account) -> Running {
    static N: AtomicU32 = AtomicU32::new(0);
    let dir = std::env::temp_dir().join(format!(
        "tyr-real-{}-{}",
        std::process::id(),
        N.fetch_add(1, Ordering::Relaxed)
    ));
    fs::DirBuilder::new().mode(0o700).create(&dir).unwrap();
    fs::set_permissions(&dir, fs::Permissions::from_mode(0o700)).unwrap();
    seed(&dir, account);
    let sock = dir.join("agent.sock");
    let keyring = Keyring::new(
        IdleTimeout::new(Duration::from_mins(15)).unwrap(),
        Arc::new(TokioClock),
    );
    let wiring =
        wiring::Wiring::confined(Ok(StateDir::at(dir.join("state"))), LOCK_WAIT, "default");
    // arch-lint: allow(allow-dep) reason="test-only edge"
    let off = tyr_agent_server::Timings::off();
    // The listener and the file of the turn at the KDF are what a supervisor gives a worker.
    let listener = std::os::unix::net::UnixListener::bind(&sock).unwrap();
    let kdf = fs::File::create(dir.join("kdf")).unwrap();
    let server = inherited(listener, "default", keyring, wiring, off, kdf)
        .await
        .unwrap();
    let (stop, rx) = oneshot::channel::<()>();
    let task = tokio::spawn(server.serve(async {
        let _ = rx.await;
    }));
    Running {
        dir,
        sock,
        stop,
        task,
    }
}

impl Running {
    async fn finish(self) {
        let _ = self.stop.send(());
        self.task.await.unwrap();
        fs::remove_dir_all(&self.dir).unwrap();
    }
}

/// Write the account of `account` with a session in the state of the agent over `dir`.
fn seed(dir: &std::path::Path, account: &Account) {
    let mut state = StateDir::at(dir.join("state")).in_profiles("default");
    state.create().unwrap();
    state
        .save_account(&Stored {
            server: ServerUrl::parse("https://vault.example.test").unwrap(),
            email: Email::parse(&account.email).unwrap(),
            device_id: DeviceId::parse("0a1b2c3d-0000-4000-8000-0123456789ab").unwrap(),
            ca_file: None,
        })
        .unwrap();
    let kdf = match account.kdf {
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
        .save_session(&Session {
            refresh_token: RefreshToken::new("SYNTHETIC-REFRESH-TOKEN".to_owned()),
            kdf,
            protected_key: account.protected_key.parse::<ProtectedUserKey>().unwrap(),
        })
        .unwrap();
}

#[tokio::test]
async fn a_wrong_password_is_reported_as_the_agent_answered() {
    let account = vectors::pbkdf2();
    let running = start(&account).await;
    let mut agent = Agent::connect(&running.sock).await.unwrap();
    let stamp = agent.status().await.unwrap().stamp;
    let error = agent
        .unlock(
            &SecretBytes::new(b"not the password".to_vec()),
            stamp.as_deref(),
        )
        .await
        .unwrap_err();
    assert!(
        matches!(
            error,
            RequestError::Agent {
                code: ErrorCode::WrongPassword,
                ..
            }
        ),
        "{error}"
    );
    drop(agent);
    running.finish().await;
}

#[tokio::test]
async fn the_account_requests_answer_from_the_session_on_disk() {
    let account = vectors::pbkdf2();
    let running = start(&account).await;
    let mut agent = Agent::connect(&running.sock).await.unwrap();
    // Locked, and the account known, before any unlock.
    let status = agent.status().await.unwrap();
    assert!(status.logged_in && status.stamp.is_some());
    assert_eq!(status.state, LockState::Locked);
    let known = agent.account().await.unwrap();
    assert_eq!(known.email.as_deref(), Some(account.email.as_str()));
    assert_eq!(known.stamp, status.stamp);
    let refused = agent
        .check_sign_in(&SignInFields::default())
        .await
        .unwrap_err();
    assert!(
        matches!(
            refused,
            RequestError::Agent {
                code: ErrorCode::AlreadyLoggedIn,
                ..
            }
        ),
        "{refused}"
    );
    agent.sign_out().await.unwrap();
    let status = agent.status().await.unwrap();
    assert!(!status.logged_in && status.stamp.is_none());
    let gone = agent.sync().await.unwrap_err();
    assert!(
        matches!(
            gone,
            RequestError::Agent {
                code: ErrorCode::NotLoggedIn,
                ..
            }
        ),
        "{gone}"
    );
    // The stamp of before the sign-out unlocks nothing.
    let stale = agent
        .unlock(
            &SecretBytes::new(account.password.clone().into_bytes()),
            known.stamp.as_deref(),
        )
        .await
        .unwrap_err();
    assert!(
        matches!(
            stale,
            RequestError::Agent {
                code: ErrorCode::NotLoggedIn,
                ..
            }
        ),
        "{stale}"
    );
    drop(agent);
    running.finish().await;
}
