//! The server of one profile over its socket, with a scripted world (`ipc-contract.md` section
//! 6.1, `local-state.md` sections 2.1 and 6): the row of `profiles`, a state that cannot be used,
//! and the sign-in that creates the profile. The clock is paused; every wait is for what is
//! expected and has a bound.

mod common;

use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::{Duration, Instant};

use base64ct::{Base64, Encoding};
use common::scripted::{Fetch, LIMIT, Scripted, World, bounded, paused};
use common::{Client, keyring, scratch, serve_on, vectors};
use serde_json::{Value, json};
use tokio::sync::oneshot;
use tokio::task::JoinHandle;
use tyr_agent_server::{StateProbe, Timings};
use tyr_vault::{ConnectError, NotificationTiming, ServerFailure, SyncTiming};

struct Agent {
    client: Client,
    sock: std::path::PathBuf,
    name: &'static str,
    probe: StateProbe,
    stop: oneshot::Sender<()>,
    task: JoinHandle<()>,
}

impl Agent {
    /// The server of the profile `name` over `world`.
    async fn start(name: &'static str, world: &Arc<World>, timings: Timings) -> Self {
        let sock = scratch().join("agent.sock");
        let backend = Scripted::of([(name, Arc::clone(world))]);
        let server = bounded(serve_on(&sock, name, keyring(), backend, timings)).await;
        let probe = server.probe();
        let (stop, rx) = oneshot::channel::<()>();
        let task = tokio::spawn(server.serve(async {
            let _ = rx.await;
        }));
        let client = bounded(Client::greeted(&sock)).await;
        Self {
            client,
            sock,
            name,
            probe,
            stop,
            task,
        }
    }

    async fn ask(&mut self, request: &Value) -> Value {
        bounded(self.client.ask(&request.to_string())).await
    }

    async fn request(&mut self, kind: &str) -> Value {
        self.ask(&json!({"id": 1, "type": kind, "profile": self.name}))
            .await
    }

    async fn status(&mut self) -> Value {
        self.request("status").await["ok"].clone()
    }

    async fn list(&mut self) -> Value {
        self.ask(&json!({"id": 1, "type": "profiles"})).await
    }

    /// The row of the list, `null` when the profile does not exist.
    async fn row(&mut self) -> Value {
        self.list().await["ok"]["profiles"][0].clone()
    }

    async fn sign_out_all(&mut self) -> Value {
        self.ask(&json!({"id": 4, "type": "sign-out", "all": true}))
            .await
    }

    async fn sign_in(&mut self, password: &str) -> Value {
        let request = sign_in_request(self.name, password);
        self.ask(&request).await
    }

    async fn until(&mut self, expected: impl Fn(&Value) -> bool) {
        let started = Instant::now();
        loop {
            let status = self.status().await;
            if expected(&status) {
                return;
            }
            assert!(started.elapsed() < LIMIT, "still {status}");
            tokio::task::yield_now().await;
            std::thread::sleep(Duration::from_millis(1));
        }
    }

    async fn finish(self) {
        drop(self.client);
        let _ = self.stop.send(());
        bounded(self.task).await.unwrap();
    }
}

fn sign_in_request(profile: &str, password: &str) -> Value {
    let account = vectors::pbkdf2();
    json!({"id": 2, "type": "sign-in", "profile": profile,
        "server": format!("https://{profile}.example.test"), "email": account.email,
        "password": Base64::encode_string(password.as_bytes())})
}

fn password() -> String {
    vectors::pbkdf2().password
}

fn code(answer: &Value) -> &str {
    answer["error"]["code"]
        .as_str()
        .unwrap_or_else(|| panic!("no error in {answer}"))
}

fn ok(answer: &Value) {
    assert!(answer["ok"].is_object(), "{answer}");
}

const HOURLY: SyncTiming = SyncTiming {
    interval: Duration::from_hours(1),
    retry_min: Duration::from_mins(1),
    retry_max: Duration::from_hours(1),
};

#[test]
fn the_row_says_what_fails_and_clears_it() {
    paused(async {
        let work = World::named("work", true);
        work.plan(&[Fetch::Fail(ServerFailure::Unreachable); 64]);
        work.refusals
            .lock()
            .unwrap()
            .extend([ConnectError::Unavailable; 64]);
        let timings = Timings {
            sync: HOURLY,
            periodic: true,
            notifications: Some(NotificationTiming {
                debounce: Duration::from_secs(1),
                min_gap: Duration::from_secs(1),
                retry_min: Duration::from_hours(1),
                retry_max: Duration::from_hours(1),
            }),
        };
        let mut agent = Agent::start("work", &work, timings).await;
        agent
            .until(|s| {
                !s["background_sync"]["last_failure"].is_null()
                    && s["notifications"] == "unavailable"
            })
            .await;
        let failing = agent.row().await;
        assert_eq!(failing["sync_failure"]["kind"], "server_unreachable");
        assert_eq!(failing["sync_stopped"], false);
        assert_eq!(failing["notifications"], "unavailable");

        // A `sync` of any trigger that succeeds clears the failure; `status` keeps it.
        work.plan.lock().unwrap().clear();
        ok(&agent.request("sync").await);
        assert_eq!(agent.row().await["sync_failure"], Value::Null);
        assert!(!agent.status().await["background_sync"]["last_failure"].is_null());

        ok(&agent.request("sign-out").await);
        // It stays listed, as its server and email are kept.
        let gone = agent.row().await;
        assert_eq!(gone["logged_in"], false, "{gone}");
        for key in ["sync_failure", "sync_stopped", "notifications"] {
            assert_eq!(gone[key], Value::Null, "{key}");
        }
        agent.finish().await;
    });
}

#[test]
fn a_rejected_session_is_a_stopped_row_and_a_switch_is_no_failure() {
    paused(async {
        let work = World::named("work", true);
        work.rejected.store(true, Ordering::SeqCst);
        let mut agent = Agent::start("work", &work, Timings::off()).await;
        let row = agent.row().await;
        assert_eq!(row["sync_failure"], Value::Null);
        assert_eq!(row["sync_stopped"], false);
        assert_eq!(row["notifications"], "off");
        assert_eq!(code(&agent.request("sync").await), "session_expired");
        let stopped = agent.row().await;
        assert_eq!(stopped["sync_stopped"], true);
        assert_eq!(stopped["sync_failure"]["kind"], "session_expired");
        agent.finish().await;
    });
}

#[test]
fn a_broken_state_is_a_row_with_its_error_and_a_repair_needs_no_restart() {
    paused(async {
        let work = World::named("work", true);
        work.unsafe_state.store(true, Ordering::SeqCst);
        let mut agent = Agent::start("work", &work, Timings::off()).await;
        assert_eq!(
            agent.row().await,
            json!({"profile": "work", "logged_in": null, "server": null, "email": null,
                "state": null, "sync_failure": null, "sync_stopped": null, "notifications": null,
                "error": "state_unsafe"})
        );
        assert_eq!(code(&agent.request("status").await), "state_unsafe");
        // `lock` never needs the state.
        ok(&agent.request("lock").await);
        assert_eq!(code(&agent.sign_out_all().await), "state_unsafe");

        work.unsafe_state.store(false, Ordering::SeqCst);
        assert_eq!(agent.sign_out_all().await["ok"], json!({"signed_out": 1}));
        assert_eq!(code(&agent.sign_out_all().await), "not_logged_in");
        agent.finish().await;
    });
}

#[test]
fn a_new_name_appears_only_after_a_sign_in_that_succeeded() {
    paused(async {
        let home = World::named("home", false);
        let mut agent = Agent::start("home", &home, Timings::off()).await;
        let failed = agent.sign_in("not the password").await;
        assert!(failed["error"].is_object(), "{failed}");
        assert_eq!(agent.row().await, Value::Null);
        // A typo of a name never reports `locked`.
        assert_eq!(code(&agent.request("lock").await), "not_logged_in");
        assert_eq!(code(&agent.request("sync").await), "not_logged_in");
        assert_eq!(agent.status().await["logged_in"], false);
        assert!(!*home.account.lock().unwrap());

        let done = agent.sign_in(&password()).await;
        assert_eq!(done["ok"]["outcome"], "signed_in", "{done}");
        assert_eq!(agent.row().await["profile"], "home");
        assert!(agent.probe.holds_key());
        assert_eq!(code(&agent.sign_in(&password()).await), "already_logged_in");
        ok(&agent
            .ask(&json!({"id": 4, "type": "lock", "all": true}))
            .await);
        assert!(!agent.probe.holds_key());
        agent.finish().await;
    });
}

#[test]
fn of_two_sign_ins_of_a_new_name_one_wins() {
    paused(async {
        let home = World::named("home", false);
        let mut agent = Agent::start("home", &home, Timings::off()).await;
        let mut other = bounded(Client::greeted(&agent.sock)).await;
        let line = sign_in_request("home", &password()).to_string();
        other.send(&line).await;
        let first = agent.sign_in(&password()).await;
        let second = bounded(other.next()).await.unwrap();
        let mut outcomes = [&first, &second].map(|answer| {
            answer["ok"]["outcome"]
                .as_str()
                .or_else(|| answer["error"]["code"].as_str())
                .unwrap()
                .to_owned()
        });
        outcomes.sort();
        assert_eq!(outcomes, ["already_logged_in", "signed_in"]);
        agent.finish().await;
    });
}
