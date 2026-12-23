//! The client against the real agent server in this process, with the vectors of
//! `bitwarden-contracts/vectors.json` for both accounts at their full KDF parameters.
//!
//! This is the only place that pulls the server and the keyring into the client crate, and only as
//! dev-dependencies; Cargo and the `cargo tree` gate of `just rust-lint` guard `tyr-cli` against
//! them (`crate-layout.md` section 4, "Test-only edges").

#[path = "../../../keyring/app/tests/support/mod.rs"]
mod vectors;

/// The wiring of `tyr-agent`, so that the agent in process is the one the binary builds
/// (`crate-layout.md` section 4).
// arch-lint: allow(allow-dep) reason="test-only edges; tyr-cli is kept clear of them by the cargo tree gate"
#[path = "../../../bin/tyr-agent/src/wiring.rs"]
mod wiring;

use std::fs;
use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicU32, Ordering};
use std::time::Duration;

use tokio::sync::oneshot;
use tokio::task::JoinHandle;
use tyr_agent_client::{
    Agent, DecryptGroup, EncryptGroupRef, EncryptItemRef, ItemAnswer, LockState, RequestError,
    SecretBytes, SignInFields,
};
use tyr_ipc::ErrorCode;
// arch-lint: allow(allow-dep) reason="dev-dependency for the real-agent test; tyr-cli is kept clear of it by the cargo tree gate"
use tyr_agent_server::{TokioClock, bind};
// arch-lint: allow(allow-dep) reason="dev-dependency for the real-agent test; tyr-cli is kept clear of it by the cargo tree gate"
use tyr_keyring::{Keyring, WallClock};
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

/// The wall clock of the agent in these tests: a fixed second, so that codes are known answers.
struct FixedWall;

impl WallClock for FixedWall {
    fn unix_secs(&self) -> Option<u64> {
        Some(1_700_000_000)
    }
}

struct Running {
    dir: PathBuf,
    sock: PathBuf,
    stop: oneshot::Sender<()>,
    task: JoinHandle<()>,
}

async fn start() -> Running {
    start_with(None).await
}

/// A running agent whose `encrypt` draws from `random`, when given.
async fn start_with(random: Option<Arc<vectors::ScriptedRandom>>) -> Running {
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
    )
    .with_wall_clock(Arc::new(FixedWall));
    let keyring = match random {
        Some(random) => keyring.with_random_source(random),
        None => keyring,
    };
    let wiring = wiring::Wiring::new(Ok(StateDir::at(dir.join("state"))), LOCK_WAIT);
    let server = bind(&sock, keyring, wiring).await.unwrap();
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
    let mut state = StateDir::at(dir.join("state"));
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

/// Seed `account` and unlock with `password` and the stamp of `status`.
async fn unlock_as(
    agent: &mut Agent,
    running: &std::path::Path,
    account: &Account,
    password: &str,
) -> Result<(), RequestError> {
    seed(running, account);
    let stamp = agent.status().await?.stamp;
    agent
        .unlock(
            &SecretBytes::new(password.as_bytes().to_vec()),
            stamp.as_deref(),
        )
        .await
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

        let status = agent.status().await.unwrap();
        assert_eq!(status.state, LockState::Locked);
        assert_eq!(status.idle_timeout_secs, 900);

        unlock_as(&mut agent, &running.dir, &account, &account.password)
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
async fn totp_gives_the_known_codes() {
    for (account, secret, expected) in [
        (vectors::pbkdf2(), None, ("324550", 30, 10)),
        (vectors::argon2id(), None, ("017492", 30, 10)),
    ] {
        let running = start().await;
        let mut agent = Agent::connect(&running.sock).await.unwrap();
        unlock_as(&mut agent, &running.dir, &account, &account.password)
            .await
            .unwrap();
        let totp_field: &str = secret.unwrap_or_else(|| {
            &account
                .item_fields
                .iter()
                .find(|field| field.0 == "totp_secret")
                .unwrap()
                .1
        });
        let answer = agent
            .totp(Some(&account.wrapped_item_key), totp_field)
            .await
            .unwrap();
        assert_eq!(
            (
                answer.code.expose_str(),
                answer.period,
                answer.remaining_secs
            ),
            expected,
            "{}",
            account.suffix
        );
        // The user-key path and the Steam form.
        let (user_key, steam) = if account.suffix == "pbkdf2" {
            (vectors::totp::PBKDF2_USER_KEY, vectors::totp::PBKDF2_STEAM)
        } else {
            (
                vectors::totp::ARGON2ID_USER_KEY,
                vectors::totp::ARGON2ID_STEAM,
            )
        };
        let by_user_key = agent.totp(None, user_key).await.unwrap();
        assert_eq!(by_user_key.code.expose_str(), expected.0);
        let steam_code = agent
            .totp(Some(&account.wrapped_item_key), steam)
            .await
            .unwrap();
        assert_eq!(steam_code.code.expose_str().len(), 5);
        // A secret that is not TOTP: the agent's refusal arrives as it answered, and the
        // connection stays usable.
        let refused = agent
            .totp(Some(&account.wrapped_item_key), &account.item_fields[2].1)
            .await
            .err()
            .unwrap();
        assert!(
            matches!(
                &refused,
                RequestError::Agent { code: ErrorCode::Unsupported, message, .. }
                    if message == "unsupported TOTP secret"
            ),
            "{refused}"
        );
        assert_eq!(agent.status().await.unwrap().state, LockState::Unlocked);
        drop(agent);
        running.finish().await;
    }
}

#[tokio::test]
async fn totp_on_a_locked_agent_is_locked() {
    let running = start().await;
    let mut agent = Agent::connect(&running.sock).await.unwrap();
    let error = agent
        .totp(None, vectors::totp::PBKDF2_USER_KEY)
        .await
        .err()
        .unwrap();
    assert!(
        matches!(
            error,
            RequestError::Agent {
                code: ErrorCode::Locked,
                ..
            }
        ),
        "{error}"
    );
    drop(agent);
    running.finish().await;
}

#[tokio::test]
async fn a_wrong_password_is_reported_as_the_agent_answered() {
    let account = vectors::pbkdf2();
    let running = start().await;
    let mut agent = Agent::connect(&running.sock).await.unwrap();
    let error = unlock_as(&mut agent, &running.dir, &account, "not the password")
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
    unlock_as(&mut agent, &running.dir, &account, &account.password)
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

fn ivs(vectors: &[vectors::EncryptVector]) -> Vec<Vec<u8>> {
    vectors.iter().map(|vector| vector.iv.clone()).collect()
}

async fn unlocked_agent(running: &Running, account: &Account) -> Agent {
    let mut agent = Agent::connect(&running.sock).await.unwrap();
    unlock_as(&mut agent, &running.dir, account, &account.password)
        .await
        .unwrap();
    agent
}

fn cipher_texts(group: &tyr_agent_client::EncryptGroupAnswer) -> Vec<&str> {
    group
        .results
        .iter()
        .map(|result| match result {
            tyr_agent_client::CipherAnswer::Cipher(text)
            | tyr_agent_client::CipherAnswer::Compared { cipher: text, .. } => text.as_str(),
            tyr_agent_client::CipherAnswer::Error(error) => panic!("an error result: {error:?}"),
        })
        .collect()
}

fn encrypt_group<'a>(
    item_key: Option<&'a str>,
    new_item_key: bool,
    values: &[&'a [u8]],
) -> EncryptGroupRef<'a> {
    EncryptGroupRef {
        item_key,
        new_item_key,
        items: values
            .iter()
            .map(|value| EncryptItemRef {
                value,
                totp: false,
                same_as: None,
            })
            .collect(),
    }
}

#[tokio::test(start_paused = true)]
async fn encrypt_gives_the_vector_cipherstrings_and_a_new_key_that_decrypt_accepts() {
    for account in [vectors::pbkdf2(), vectors::argon2id()] {
        let mut draws = ivs(&account.encrypt_user);
        draws.extend(ivs(&account.encrypt_item));
        draws.extend([
            account.wrap.item_key.clone(),
            account.wrap.iv.clone(),
            vec![0x42; 16],
        ]);
        let random = vectors::ScriptedRandom::new(draws);
        let running = start_with(Some(Arc::clone(&random))).await;
        let mut agent = unlocked_agent(&running, &account).await;

        let user: Vec<&[u8]> = account
            .encrypt_user
            .iter()
            .map(|v| v.plaintext.as_slice())
            .collect();
        let item: Vec<&[u8]> = account
            .encrypt_item
            .iter()
            .map(|v| v.plaintext.as_slice())
            .collect();
        let answer = agent
            .encrypt(&[
                encrypt_group(None, false, &user),
                encrypt_group(Some(&account.wrapped_item_key), false, &item),
                encrypt_group(None, true, &[b"fresh"]),
            ])
            .await
            .unwrap();
        let expected_user: Vec<&str> = account
            .encrypt_user
            .iter()
            .map(|v| v.cipherstring.as_str())
            .collect();
        let expected_item: Vec<&str> = account
            .encrypt_item
            .iter()
            .map(|v| v.cipherstring.as_str())
            .collect();
        assert_eq!(cipher_texts(&answer.groups[0]), expected_user);
        assert_eq!(cipher_texts(&answer.groups[1]), expected_item);
        assert_eq!(
            answer.groups[2].item_key.as_deref(),
            Some(account.wrap.cipherstring.as_str())
        );

        // The new key and its value go back through `decrypt`.
        let back = agent
            .decrypt(&[DecryptGroup {
                item_key: answer.groups[2].item_key.clone(),
                items: cipher_texts(&answer.groups[2])
                    .iter()
                    .map(|c| (*c).to_owned())
                    .collect(),
            }])
            .await
            .unwrap();
        assert_eq!(text(&back[0][0]), "fresh");
        assert_eq!(random.left(), 0);
        drop(agent);
        running.finish().await;
    }
}

#[tokio::test(start_paused = true)]
async fn a_batch_too_large_by_request_or_by_answer_is_refused_and_the_connection_works() {
    let account = vectors::pbkdf2();
    let random = vectors::ScriptedRandom::new(vec![vec![0x01; 16]; 25_000]);
    let running = start_with(Some(Arc::clone(&random))).await;
    let mut agent = unlocked_agent(&running, &account).await;
    let big = vec![b'x'; 800_000];
    let empty: Vec<&[u8]> = vec![b""; 20_000];
    for batch in [
        encrypt_group(None, false, &[big.as_slice()]),
        encrypt_group(None, false, &empty),
    ] {
        let error = agent.encrypt(&[batch]).await.unwrap_err();
        assert!(matches!(error, RequestError::Oversized), "{error}");
    }
    assert_eq!(random.left(), 25_000, "the agent drew nothing");
    assert_eq!(agent.status().await.unwrap().state, LockState::Unlocked);
    drop(agent);
    running.finish().await;
}

#[tokio::test(start_paused = true)]
async fn encrypt_while_locked_is_a_locked_agent_error() {
    let running = start_with(Some(vectors::ScriptedRandom::new(vec![]))).await;
    let mut agent = Agent::connect(&running.sock).await.unwrap();
    let error = agent.encrypt(&[]).await.unwrap_err();
    assert!(
        matches!(
            error,
            RequestError::Agent {
                code: ErrorCode::Locked,
                ..
            }
        ),
        "{error}"
    );
    drop(agent);
    running.finish().await;
}

mod blocking {
    //! `BlockingAgent` as Vault's decrypt port, against the real agent. The agent runs on its own
    //! thread and runtime, because the blocking handle owns a runtime of its own.

    use std::sync::mpsc;
    use std::thread;

    use tyr_agent_client::BlockingAgent;
    use tyr_cipherstring::CipherString;
    use tyr_vault::{
        DecryptError, DecryptGroup as Group, Decryptor, EncryptError, EncryptField,
        EncryptFieldError, EncryptGroup, EncryptKey, Encryptor, FieldKind,
    };
    use tyr_vault_domain::Plaintext;

    use super::*;

    struct Served {
        sock: PathBuf,
        stop: mpsc::Sender<()>,
        thread: thread::JoinHandle<()>,
    }

    /// Serve an agent; unlocked with the account's key when `account` is given.
    fn serve(account: Option<&Account>) -> Served {
        serve_with(account, None)
    }

    /// As [`serve`], with the random source of `encrypt`.
    fn serve_with(
        account: Option<&Account>,
        random: Option<Arc<vectors::ScriptedRandom>>,
    ) -> Served {
        let unlock = account.cloned();
        let (stop, stopped) = mpsc::channel::<()>();
        let (ready, ready_rx) = mpsc::channel::<PathBuf>();
        let thread = thread::spawn(move || {
            let runtime = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .unwrap();
            runtime.block_on(async move {
                let running = start_with(random).await;
                if let Some(account) = unlock {
                    let mut agent = Agent::connect(&running.sock).await.unwrap();
                    unlock_as(&mut agent, &running.dir, &account, &account.password)
                        .await
                        .unwrap();
                }
                ready.send(running.sock.clone()).unwrap();
                tokio::task::spawn_blocking(move || stopped.recv().ok())
                    .await
                    .unwrap();
                running.finish().await;
            });
        });
        Served {
            sock: ready_rx.recv().unwrap(),
            stop,
            thread,
        }
    }

    impl Served {
        fn finish(self) {
            drop(self.stop);
            self.thread.join().unwrap();
        }
    }

    fn cs(text: &str) -> CipherString {
        text.parse().unwrap()
    }

    #[test]
    fn fields_come_back_in_the_callers_shape_for_both_accounts() {
        for account in [vectors::pbkdf2(), vectors::argon2id()] {
            let served = serve(Some(&account));
            let mut agent = BlockingAgent::connect(&served.sock).unwrap();
            assert_eq!(agent.status().unwrap().state, LockState::Unlocked);

            let folder = cs(&account.folder_cipher);
            let key = cs(&account.wrapped_item_key);
            let fields: Vec<CipherString> = account
                .item_fields
                .iter()
                .map(|field| cs(&field.1))
                .collect();
            // An item field under the user key is refused: a bad field keeps its place.
            let wrong = cs(&account.under_user_key_rejected);
            let groups = vec![
                Group {
                    item_key: None,
                    fields: vec![&folder, &wrong, &folder],
                },
                Group {
                    item_key: Some(&key),
                    fields: fields.iter().collect(),
                },
            ];
            let results = agent.decrypt(&groups).unwrap();
            assert_eq!(results.len(), 2);
            assert_eq!(results[0].len(), 3);
            let plain = account.folder_plain.as_str();
            assert_eq!(results[0][0].as_ref().unwrap().as_utf8(), Some(plain));
            assert!(results[0][1].is_err());
            assert_eq!(results[0][2].as_ref().unwrap().as_utf8(), Some(plain));
            assert_eq!(results[1].len(), account.item_fields.len());
            for (field, result) in account.item_fields.iter().zip(&results[1]) {
                assert_eq!(
                    result.as_ref().unwrap().as_utf8(),
                    Some(field.2.as_str()),
                    "{}",
                    field.0
                );
            }
            drop(agent);
            served.finish();
        }
    }

    #[test]
    fn a_locked_agent_is_locked() {
        let account = vectors::pbkdf2();
        let served = serve(None);
        let mut agent = BlockingAgent::connect(&served.sock).unwrap();
        assert_eq!(agent.status().unwrap().state, LockState::Locked);
        let folder = cs(&account.folder_cipher);
        let groups = vec![Group {
            item_key: None,
            fields: vec![&folder],
        }];
        assert_eq!(agent.decrypt(&groups).err().unwrap(), DecryptError::Locked);
        drop(agent);
        served.finish();
    }

    #[test]
    fn a_closed_connection_is_unavailable() {
        let account = vectors::pbkdf2();
        let served = serve(Some(&account));
        let mut agent = BlockingAgent::connect(&served.sock).unwrap();
        // Stopping the agent closes the connection.
        served.finish();
        let folder = cs(&account.folder_cipher);
        let groups = vec![Group {
            item_key: None,
            fields: vec![&folder],
        }];
        assert_eq!(
            agent.decrypt(&groups).err().unwrap(),
            DecryptError::Unavailable
        );
        assert!(agent.status().is_err());
    }

    #[test]
    fn the_blocking_agent_is_a_code_source_with_the_known_answers() {
        use tyr_vault::{CodeError, CodeSource};

        for (account, expected) in [
            (vectors::pbkdf2(), "324550"),
            (vectors::argon2id(), "017492"),
        ] {
            let served = serve(Some(&account));
            let mut agent = BlockingAgent::connect(&served.sock).unwrap();
            let key = cs(&account.wrapped_item_key);
            let totp = cs(&account
                .item_fields
                .iter()
                .find(|field| field.0 == "totp_secret")
                .unwrap()
                .1);
            let code =
                CodeSource::totp(&mut agent, Some(&key), tyr_vault::TotpSecret::Field(&totp))
                    .unwrap();
            assert_eq!(code.code.as_utf8(), Some(expected));
            assert_eq!((code.period, code.remaining_secs), (30, 10));

            // A secret that is not TOTP text: unsupported. A damaged one: undecryptable.
            let not_totp = cs(&account.item_fields[2].1);
            assert_eq!(
                CodeSource::totp(
                    &mut agent,
                    Some(&key),
                    tyr_vault::TotpSecret::Field(&not_totp)
                )
                .err(),
                Some(CodeError::Unsupported)
            );
            let hotp = cs(vectors::totp::PBKDF2_HOTP);
            if account.suffix == "pbkdf2" {
                assert_eq!(
                    CodeSource::totp(&mut agent, Some(&key), tyr_vault::TotpSecret::Field(&hotp))
                        .err(),
                    Some(CodeError::Unsupported)
                );
            }
            let wrong_key = cs(&account.under_user_key_rejected);
            assert_eq!(
                CodeSource::totp(&mut agent, None, tyr_vault::TotpSecret::Field(&wrong_key)).err(),
                Some(CodeError::Undecryptable)
            );
            drop(agent);
            served.finish();
        }
    }

    #[test]
    fn a_locked_or_closed_agent_is_locked_or_unavailable_as_a_code_source() {
        use tyr_vault::{CodeError, CodeSource};

        let account = vectors::pbkdf2();
        let secret = cs(vectors::totp::PBKDF2_USER_KEY);
        let served = serve(None);
        let mut agent = BlockingAgent::connect(&served.sock).unwrap();
        assert_eq!(
            CodeSource::totp(&mut agent, None, tyr_vault::TotpSecret::Field(&secret)).err(),
            Some(CodeError::Locked)
        );
        drop(agent);
        served.finish();

        let served = serve(Some(&account));
        let mut agent = BlockingAgent::connect(&served.sock).unwrap();
        served.finish();
        assert_eq!(
            CodeSource::totp(&mut agent, None, tyr_vault::TotpSecret::Field(&secret)).err(),
            Some(CodeError::Unavailable)
        );
    }

    fn field(text: &str, kind: FieldKind) -> (Plaintext, FieldKind) {
        (Plaintext::new(text.as_bytes().to_vec()), kind)
    }

    #[test]
    fn the_encryptor_port_gives_the_vectors_and_round_trips_through_the_decryptor() {
        for account in [vectors::pbkdf2(), vectors::argon2id()] {
            let mut draws = ivs(&account.encrypt_user);
            draws.extend([
                account.wrap.item_key.clone(),
                account.wrap.iv.clone(),
                vec![0x42; 16],
            ]);
            let served = serve_with(Some(&account), Some(vectors::ScriptedRandom::new(draws)));
            let mut agent = BlockingAgent::connect(&served.sock).unwrap();

            let plain: Vec<Plaintext> = account
                .encrypt_user
                .iter()
                .map(|v| Plaintext::new(v.plaintext.clone()))
                .collect();
            let fresh = Plaintext::new(b"fresh".to_vec());
            let answer = agent
                .encrypt(&[
                    EncryptGroup {
                        key: EncryptKey::User,
                        fields: plain
                            .iter()
                            .map(|value| EncryptField {
                                value,
                                kind: FieldKind::Plain,
                                same_as: None,
                            })
                            .collect(),
                    },
                    EncryptGroup {
                        key: EncryptKey::New,
                        fields: vec![EncryptField {
                            value: &fresh,
                            kind: FieldKind::Plain,
                            same_as: None,
                        }],
                    },
                ])
                .unwrap();
            for (vector, result) in account.encrypt_user.iter().zip(&answer[0].results) {
                assert_eq!(
                    result.as_ref().unwrap().to_wire(),
                    vector.cipherstring,
                    "{}",
                    vector.name
                );
            }
            assert!(answer[0].item_key.is_none());
            let wrapped = answer[1].item_key.clone().expect("the new key");
            assert_eq!(wrapped.to_wire(), account.wrap.cipherstring);
            let cipher = answer[1].results[0].clone().unwrap();
            // Encrypt, then decrypt through the two ports.
            let back = agent
                .decrypt(&[Group {
                    item_key: Some(&wrapped),
                    fields: vec![&cipher],
                }])
                .unwrap();
            assert_eq!(back[0][0].as_ref().unwrap().as_utf8(), Some("fresh"));
            drop(agent);
            served.finish();
        }
    }

    #[test]
    fn an_unsupported_totp_field_has_its_own_failure_and_the_others_succeed() {
        let account = vectors::pbkdf2();
        let served = serve_with(
            Some(&account),
            Some(vectors::ScriptedRandom::new(vec![vec![1; 16], vec![2; 16]])),
        );
        let mut agent = BlockingAgent::connect(&served.sock).unwrap();
        let fields = [
            field("JBSWY3DPEHPK3PXP", FieldKind::TotpSecret),
            field(
                "otpauth://hotp/x?secret=JBSWY3DPEHPK3PXP",
                FieldKind::TotpSecret,
            ),
            field("just a note", FieldKind::Plain),
        ];
        let answer = agent
            .encrypt(&[EncryptGroup {
                key: EncryptKey::User,
                fields: fields
                    .iter()
                    .map(|(value, kind)| EncryptField {
                        value,
                        kind: *kind,
                        same_as: None,
                    })
                    .collect(),
            }])
            .unwrap();
        assert!(answer[0].results[0].is_ok());
        assert_eq!(
            answer[0].results[1],
            Err(EncryptFieldError::UnsupportedTotp)
        );
        assert!(answer[0].results[2].is_ok());
        drop(agent);
        served.finish();
    }

    #[test]
    fn a_failed_supplied_key_fails_each_field_as_failed_not_as_a_totp_refusal() {
        let account = vectors::pbkdf2();
        let served = serve_with(Some(&account), Some(vectors::ScriptedRandom::new(vec![])));
        let mut agent = BlockingAgent::connect(&served.sock).unwrap();
        // A well-formed type 2 cipherstring that is not a wrapped item key: a MAC failure, which
        // the agent answers as `invalid_request`.
        let not_a_key = cs(&account.folder_cipher);
        let value = Plaintext::new(b"JBSWY3DPEHPK3PXP".to_vec());
        let answer = agent
            .encrypt(&[EncryptGroup {
                key: EncryptKey::Item(&not_a_key),
                fields: vec![EncryptField {
                    value: &value,
                    kind: FieldKind::TotpSecret,
                    same_as: None,
                }],
            }])
            .unwrap();
        assert_eq!(answer[0].results[0], Err(EncryptFieldError::Failed));
        drop(agent);
        served.finish();
    }

    #[test]
    fn encrypt_errors_map_as_decrypt_errors_do() {
        let value = Plaintext::new(b"a".to_vec());
        let groups = [EncryptGroup {
            key: EncryptKey::User,
            fields: vec![EncryptField {
                value: &value,
                kind: FieldKind::Plain,
                same_as: None,
            }],
        }];
        // Locked.
        let served = serve_with(None, Some(vectors::ScriptedRandom::new(vec![])));
        let mut agent = BlockingAgent::connect(&served.sock).unwrap();
        assert_eq!(agent.encrypt(&groups).err(), Some(EncryptError::Locked));
        drop(agent);
        served.finish();
        // A random failure is `internal`: failed.
        let account = vectors::pbkdf2();
        let served = serve_with(
            Some(&account),
            Some(vectors::ScriptedRandom::failing_at(vec![], 0)),
        );
        let mut agent = BlockingAgent::connect(&served.sock).unwrap();
        assert_eq!(agent.encrypt(&groups).err(), Some(EncryptError::Failed));
        drop(agent);
        served.finish();
        // The agent goes away: unavailable.
        let served = serve_with(Some(&account), Some(vectors::ScriptedRandom::new(vec![])));
        let mut agent = BlockingAgent::connect(&served.sock).unwrap();
        served.finish();
        assert_eq!(
            agent.encrypt(&groups).err(),
            Some(EncryptError::Unavailable)
        );
    }
}

// A batch of items whose URIs are over one line is split over several requests and the answers come
// back one per group, in order (`ipc-contract.md` section 6.8).
#[tokio::test(start_paused = true)]
async fn a_match_uri_batch_over_one_mib_is_split_and_answered_in_order() {
    use tyr_agent_client::{MatchEntry, MatchGroup};

    let account = vectors::argon2id();
    let running = start().await;
    let mut agent = Agent::connect(&running.sock).await.unwrap();
    unlock_as(&mut agent, &running.dir, &account, &account.password)
        .await
        .unwrap();
    let uri = account
        .item_fields
        .iter()
        .find(|field| field.0 == "uri")
        .unwrap();
    // One item in five holds the real URI (exact rule); the rest hold text that is not a
    // cipherstring, so the answer is small and the request is about 1.6 MiB.
    let junk = "j".repeat(80);
    let groups: Vec<MatchGroup> = (0..14_000)
        .map(|n| MatchGroup {
            item_key: (n % 5 == 0).then(|| account.wrapped_item_key.clone()),
            uris: vec![MatchEntry {
                uri: if n % 5 == 0 {
                    uri.1.clone()
                } else {
                    junk.clone()
                },
                rule: Some(3),
            }],
            blob: None,
        })
        .collect();
    let size: usize = groups.iter().map(|g| g.uris[0].uri.len() + 30).sum();
    assert!(size > tyr_ipc::MAX_LINE_BYTES, "{size}");
    let answers = agent.match_uri(&uri.2, 0, &groups).await.unwrap();
    assert_eq!(answers.len(), 14_000);
    for (n, answer) in answers.iter().enumerate() {
        assert_eq!(answer.matched, n % 5 == 0, "{n}");
        assert_eq!(answer.unchecked, u64::from(n % 5 != 0), "{n}");
    }
    // One group that cannot fit a line alone is refused before anything is sent.
    let huge = vec![MatchGroup {
        item_key: None,
        uris: vec![MatchEntry {
            uri: "x".repeat(tyr_ipc::MAX_LINE_BYTES),
            rule: None,
        }],
        blob: None,
    }];
    assert!(matches!(
        agent.match_uri("x", 0, &huge).await,
        Err(tyr_agent_client::RequestError::Oversized)
    ));
    drop(agent);
    running.finish().await;
}

#[tokio::test]
async fn many_blobs_are_split_over_requests_and_answered_one_each_in_order() {
    let account = vectors::pbkdf2();
    let file: serde_json::Value = serde_json::from_str(include_str!(
        "../../../../docs/architecture/bitwarden-contracts/vectors.json"
    ))
    .unwrap();
    let case = |name: &str| {
        file["blob_cases"]
            .as_array()
            .unwrap()
            .iter()
            .find(|case| case["name"] == name)
            .unwrap()["inputs"]
            .clone()
    };
    let item = |name: &str| {
        let inputs = case(name);
        tyr_agent_client::OpenBlobItem {
            item_key: inputs["item_key"].as_str().map(str::to_owned),
            blob: tyr_agent_client::SealedBlob {
                wrapped_cek: inputs["wrapped_cek"].as_str().unwrap().to_owned(),
                envelope: inputs["envelope"].as_str().unwrap().to_owned(),
            },
            password: true,
            uris: true,
            notes: true,
        }
    };
    let running = start().await;
    let mut agent = Agent::connect(&running.sock).await.unwrap();
    unlock_as(&mut agent, &running.dir, &account, &account.password)
        .await
        .unwrap();
    let count = 2_000;
    let items: Vec<_> = (0..count)
        .map(|n| {
            item(if n % 7 == 0 {
                "negative_blob_flipped_tag"
            } else {
                "blob_login_item_key_pbkdf2"
            })
        })
        .collect();
    // Well over one line of 1 MiB.
    let size: usize = items.iter().map(|item| item.blob.envelope.len()).sum();
    assert!(size > tyr_ipc::MAX_LINE_BYTES, "{size}");
    let answers = agent.open_blobs(&items).await.unwrap();
    assert_eq!(answers.len(), count);
    for (n, answer) in answers.iter().enumerate() {
        let failed = matches!(answer, tyr_agent_client::BlobAnswer::Error(_));
        assert_eq!(failed, n % 7 == 0, "{n}");
    }
    drop(agent);
    running.finish().await;
}

#[tokio::test]
async fn the_account_requests_answer_from_the_session_on_disk() {
    let account = vectors::pbkdf2();
    let running = start().await;
    seed(&running.dir, &account);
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
