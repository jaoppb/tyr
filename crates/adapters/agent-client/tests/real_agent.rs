//! The client against the real agent server in this process, with the vectors of
//! `bitwarden-contracts/vectors.json` for both accounts at their full KDF parameters.
//!
//! This is the only place that pulls the server and the keyring into the client crate, and only as
//! dev-dependencies; Cargo and the `cargo tree` gate of `just rust-lint` guard `tyr-cli` against
//! them (`crate-layout.md` section 4, "Test-only edges").

#[path = "../../../keyring/app/tests/support/mod.rs"]
mod vectors;

use std::fs;
use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicU32, Ordering};
use std::time::Duration;

use tokio::sync::oneshot;
use tokio::task::JoinHandle;
use tyr_agent_client::{
    Agent, DecryptGroup, ItemAnswer, Kdf, LockState, RequestError, SecretBytes,
};
use tyr_ipc::ErrorCode;
// arch-lint: allow(allow-dep) reason="dev-dependency for the real-agent test; tyr-cli is kept clear of it by the cargo tree gate"
use tyr_agent_server::{TokioClock, bind};
// arch-lint: allow(allow-dep) reason="dev-dependency for the real-agent test; tyr-cli is kept clear of it by the cargo tree gate"
use tyr_keyring::Keyring;
// arch-lint: allow(allow-dep) reason="dev-dependency for the real-agent test; tyr-cli is kept clear of it by the cargo tree gate"
use tyr_keyring_domain::IdleTimeout;
use vectors::Account;

struct Running {
    dir: PathBuf,
    sock: PathBuf,
    stop: oneshot::Sender<()>,
    task: JoinHandle<()>,
}

async fn start() -> Running {
    static N: AtomicU32 = AtomicU32::new(0);
    let dir = std::env::temp_dir().join(format!(
        "tyr-real-{}-{}",
        std::process::id(),
        N.fetch_add(1, Ordering::Relaxed)
    ));
    fs::DirBuilder::new().mode(0o700).create(&dir).unwrap();
    fs::set_permissions(&dir, fs::Permissions::from_mode(0o700)).unwrap();
    let sock = dir.join("agent.sock");
    let keyring = Keyring::new(
        IdleTimeout::new(Duration::from_mins(15)).unwrap(),
        Arc::new(TokioClock),
    );
    let server = bind(&sock, keyring).await.unwrap();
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
        fs::remove_dir(&self.dir).unwrap();
    }
}

const fn kdf(account: &Account) -> Kdf {
    match account.kdf {
        vectors::Kdf::Pbkdf2 { iterations } => Kdf::Pbkdf2 { iterations },
        vectors::Kdf::Argon2id {
            iterations,
            memory_mib,
            parallelism,
        } => Kdf::Argon2id {
            iterations,
            memory_mib,
            parallelism,
        },
    }
}

fn text(answer: &ItemAnswer) -> String {
    match answer {
        ItemAnswer::Value(value) => String::from_utf8(value.expose_bytes().to_vec()).unwrap(),
        ItemAnswer::Error(error) => panic!("an error result: {error:?}"),
    }
}

#[tokio::test]
async fn the_whole_session_works_for_both_accounts() {
    for account in [vectors::pbkdf2(), vectors::argon2id()] {
        let running = start().await;
        let mut agent = Agent::connect(&running.sock).await.unwrap();
        let password = SecretBytes::new(account.password.clone().into_bytes());

        let status = agent.status().await.unwrap();
        assert_eq!(status.state, LockState::Locked);
        assert_eq!(status.idle_timeout_secs, 900);

        let hash = agent
            .password_hash(&password, kdf(&account), &account.email)
            .await
            .unwrap();
        assert_eq!(hash.expose_str(), account.hash_base64, "{}", account.suffix);
        assert_eq!(agent.status().await.unwrap().state, LockState::Locked);

        agent
            .unlock(
                &password,
                kdf(&account),
                &account.email,
                &account.protected_key,
            )
            .await
            .unwrap();
        assert_eq!(agent.status().await.unwrap().state, LockState::Unlocked);

        let ciphers: Vec<String> = account.item_fields.iter().map(|f| f.1.clone()).collect();
        let groups = vec![
            DecryptGroup {
                item_key: None,
                items: vec![account.folder_cipher.clone()],
            },
            DecryptGroup {
                item_key: Some(account.wrapped_item_key.clone()),
                items: ciphers,
            },
        ];
        let results = agent.decrypt(&groups).await.unwrap();
        assert_eq!(text(&results[0][0]), account.folder_plain);
        for ((name, _, plain), answer) in account.item_fields.iter().zip(&results[1]) {
            assert_eq!(&text(answer), plain, "{name}");
        }

        agent.lock().await.unwrap();
        assert_eq!(agent.status().await.unwrap().state, LockState::Locked);
        let locked = agent.decrypt(&groups).await.unwrap_err();
        assert!(
            matches!(
                locked,
                RequestError::Agent {
                    code: ErrorCode::Locked,
                    ..
                }
            ),
            "{locked}"
        );
        drop(agent);
        running.finish().await;
    }
}

#[tokio::test]
async fn a_wrong_password_is_reported_as_the_agent_answered() {
    let account = vectors::pbkdf2();
    let running = start().await;
    let mut agent = Agent::connect(&running.sock).await.unwrap();
    let wrong = SecretBytes::new(b"not the password".to_vec());
    let error = agent
        .unlock(
            &wrong,
            kdf(&account),
            &account.email,
            &account.protected_key,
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
    assert_eq!(agent.status().await.unwrap().state, LockState::Locked);
    drop(agent);
    running.finish().await;
}

// Paused time: the clock only moves when the runtime is idle, so the 2 s client timeout cannot
// fire while the agent is busy decrypting, however loaded the machine is.
#[tokio::test(start_paused = true)]
async fn a_batch_over_one_mib_is_split_and_answered_in_order() {
    let account = vectors::argon2id();
    let running = start().await;
    let mut agent = Agent::connect(&running.sock).await.unwrap();
    let password = SecretBytes::new(account.password.clone().into_bytes());
    agent
        .unlock(
            &password,
            kdf(&account),
            &account.email,
            &account.protected_key,
        )
        .await
        .unwrap();
    // Valid cipherstrings, so the answers stay small: about 1.5 MiB of request in total.
    let name = &account.item_fields[0];
    let groups = vec![
        DecryptGroup {
            item_key: Some(account.wrapped_item_key.clone()),
            items: vec![name.1.clone(); 9_000],
        },
        DecryptGroup {
            item_key: None,
            items: vec![account.folder_cipher.clone(); 4_000],
        },
    ];
    let size: usize = groups
        .iter()
        .flat_map(|g| &g.items)
        .map(|i| i.len() + 3)
        .sum();
    assert!(size > tyr_ipc::MAX_LINE_BYTES, "{size}");
    let results = agent.decrypt(&groups).await.unwrap();
    assert_eq!(results[0].len(), 9_000);
    assert_eq!(results[1].len(), 4_000);
    assert!(results[0].iter().all(|answer| text(answer) == name.2));
    assert!(
        results[1]
            .iter()
            .all(|answer| text(answer) == account.folder_plain)
    );
    drop(agent);
    running.finish().await;
}
