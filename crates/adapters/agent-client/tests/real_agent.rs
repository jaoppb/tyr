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
use tyr_keyring::{Keyring, WallClock};
// arch-lint: allow(allow-dep) reason="dev-dependency for the real-agent test; tyr-cli is kept clear of it by the cargo tree gate"
use tyr_keyring_domain::IdleTimeout;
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
async fn totp_gives_the_known_codes_and_the_capability_is_reported() {
    for (account, secret, expected) in [
        (vectors::pbkdf2(), None, ("324550", 30, 10)),
        (vectors::argon2id(), None, ("017492", 30, 10)),
    ] {
        let running = start().await;
        let mut agent = Agent::connect(&running.sock).await.unwrap();
        assert_eq!(agent.capabilities(), ["totp", "uri-match"]);
        assert!(agent.supports_uri_match());
        assert!(agent.supports_totp());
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
                RequestError::Agent { code: ErrorCode::Unsupported, message }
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

mod blocking {
    //! `BlockingAgent` as Vault's decrypt port, against the real agent. The agent runs on its own
    //! thread and runtime, because the blocking handle owns a runtime of its own.

    use std::sync::mpsc;
    use std::thread;

    use tyr_agent_client::BlockingAgent;
    use tyr_cipherstring::CipherString;
    use tyr_vault::{DecryptError, DecryptGroup as Group, Decryptor};

    use super::*;

    struct Served {
        sock: PathBuf,
        stop: mpsc::Sender<()>,
        thread: thread::JoinHandle<()>,
    }

    /// Serve an agent; unlocked with the account's key when `account` is given.
    fn serve(account: Option<&Account>) -> Served {
        let unlock = account.map(|a| {
            (
                a.password.clone(),
                kdf(a),
                a.email.clone(),
                a.protected_key.clone(),
            )
        });
        let (stop, stopped) = mpsc::channel::<()>();
        let (ready, ready_rx) = mpsc::channel::<PathBuf>();
        let thread = thread::spawn(move || {
            let runtime = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .unwrap();
            runtime.block_on(async move {
                let running = start().await;
                if let Some((password, kdf, email, key)) = unlock {
                    let mut agent = Agent::connect(&running.sock).await.unwrap();
                    agent
                        .unlock(&SecretBytes::new(password.into_bytes()), kdf, &email, &key)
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
            assert!(agent.supports_totp());
            let key = cs(&account.wrapped_item_key);
            let totp = cs(&account
                .item_fields
                .iter()
                .find(|field| field.0 == "totp_secret")
                .unwrap()
                .1);
            let code = CodeSource::totp(&mut agent, Some(&key), &totp).unwrap();
            assert_eq!(code.code.as_utf8(), Some(expected));
            assert_eq!((code.period, code.remaining_secs), (30, 10));

            // A secret that is not TOTP text: unsupported. A damaged one: undecryptable.
            let not_totp = cs(&account.item_fields[2].1);
            assert_eq!(
                CodeSource::totp(&mut agent, Some(&key), &not_totp).err(),
                Some(CodeError::Unsupported)
            );
            let hotp = cs(vectors::totp::PBKDF2_HOTP);
            if account.suffix == "pbkdf2" {
                assert_eq!(
                    CodeSource::totp(&mut agent, Some(&key), &hotp).err(),
                    Some(CodeError::Unsupported)
                );
            }
            let wrong_key = cs(&account.under_user_key_rejected);
            assert_eq!(
                CodeSource::totp(&mut agent, None, &wrong_key).err(),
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
            CodeSource::totp(&mut agent, None, &secret).err(),
            Some(CodeError::Locked)
        );
        drop(agent);
        served.finish();

        let served = serve(Some(&account));
        let mut agent = BlockingAgent::connect(&served.sock).unwrap();
        served.finish();
        assert_eq!(
            CodeSource::totp(&mut agent, None, &secret).err(),
            Some(CodeError::Unavailable)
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
    assert!(agent.supports_uri_match());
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
    }];
    assert!(matches!(
        agent.match_uri("x", 0, &huge).await,
        Err(tyr_agent_client::RequestError::Oversized)
    ));
    drop(agent);
    running.finish().await;
}
