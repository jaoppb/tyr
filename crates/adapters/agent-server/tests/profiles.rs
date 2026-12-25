//! Two profiles and more at once, over the socket, with a scripted world each
//! (`ipc-contract.md` section 6.1, `local-state.md` sections 2.1 and 6). The clock is paused;
//! every wait is for what is expected and has a bound.

mod common;

use std::collections::BTreeMap;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::channel;
use std::time::{Duration, Instant};

use base64ct::{Base64, Encoding};
use common::scripted::{Fetch, LIMIT, Scripted, World, bounded, paused};
use common::{Client, keyring, scratch, vectors};
use serde_json::{Value, json};
use tokio::sync::oneshot;
use tokio::task::JoinHandle;
use tokio::time::advance;
use tyr_agent_server::{ProfileSettings, Settings, StateProbe, Timings, bind};
use tyr_keyring_domain::IdleTimeout;
use tyr_vault::{ConnectError, NotificationTiming, ServerFailure, Signal, SyncTiming};

struct Agent {
    client: Client,
    sock: std::path::PathBuf,
    probe: StateProbe,
    profiles_unsafe: Arc<AtomicBool>,
    stop: oneshot::Sender<()>,
    task: JoinHandle<()>,
}

impl Agent {
    async fn start(backend: Scripted, settings: impl Into<Settings> + Send) -> Self {
        let sock = scratch().join("agent.sock");
        let profiles_unsafe = Arc::clone(&backend.profiles_unsafe);
        let server = bounded(bind(&sock, keyring(), backend, settings))
            .await
            .unwrap();
        let probe = server.probe();
        let (stop, rx) = oneshot::channel::<()>();
        let task = tokio::spawn(server.serve(async {
            let _ = rx.await;
        }));
        let client = bounded(Client::greeted(&sock)).await;
        Self {
            client,
            sock,
            probe,
            profiles_unsafe,
            stop,
            task,
        }
    }

    async fn ask(&mut self, request: &Value) -> Value {
        bounded(self.client.ask(&request.to_string())).await
    }

    async fn request(&mut self, kind: &str, profile: &str) -> Value {
        self.ask(&json!({"id": 1, "type": kind, "profile": profile}))
            .await
    }

    async fn status(&mut self, profile: &str) -> Value {
        self.request("status", profile).await["ok"].clone()
    }

    async fn list(&mut self) -> Value {
        self.ask(&json!({"id": 1, "type": "profiles"})).await
    }

    async fn names(&mut self) -> Vec<String> {
        self.list().await["ok"]["profiles"]
            .as_array()
            .unwrap()
            .iter()
            .map(|row| row["profile"].as_str().unwrap().to_owned())
            .collect()
    }

    async fn unlock(&mut self, profile: &str) -> Value {
        let stamp = self.status(profile).await["stamp"].clone();
        let password = Base64::encode_string(vectors::pbkdf2().password.as_bytes());
        self.ask(
            &json!({"id": 3, "type": "unlock", "profile": profile, "password": password,
            "stamp": stamp}),
        )
        .await
    }

    async fn sign_in(&mut self, profile: &str, password: &str) -> Value {
        let request = sign_in_request(profile, password);
        self.ask(&request).await
    }

    async fn until(&mut self, profile: &str, expected: impl Fn(&Value) -> bool) {
        let started = Instant::now();
        loop {
            let status = self.status(profile).await;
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

/// `default` and `work`, both signed in.
fn two() -> (Arc<World>, Arc<World>, Scripted) {
    let default = World::new(true);
    let work = World::named("work", true);
    let backend = Scripted::of([
        ("default", Arc::clone(&default)),
        ("work", Arc::clone(&work)),
    ]);
    (default, work, backend)
}

#[test]
fn a_server_that_never_answers_one_profile_delays_nothing_of_another() {
    paused(async {
        let (default, work, backend) = two();
        // Held until the end of the test: `work` waits for its token.
        let (release, gate) = channel::<()>();
        *work.gate.lock().unwrap() = Some(gate);
        let mut agent = Agent::start(backend, Timings::off()).await;
        let mut stuck = bounded(Client::greeted(&agent.sock)).await;
        stuck
            .send(r#"{"id":9,"type":"sync","profile":"work"}"#)
            .await;
        while work.refreshes.load(Ordering::SeqCst) == 0 {
            tokio::task::yield_now().await;
        }

        ok(&agent.request("sync", "default").await);
        assert_eq!(default.fetches(), 1);
        ok(&agent.unlock("default").await);
        ok(&agent.request("lock", "default").await);
        ok(&agent.request("lock", "work").await);
        ok(&agent.unlock("work").await);
        ok(&agent.request("sign-out", "default").await);
        assert_eq!(work.fetches(), 0, "still waiting");

        release.send(()).unwrap();
        ok(&bounded(stuck.next()).await.unwrap());
        agent.finish().await;
    });
}

#[test]
fn a_sign_out_of_one_leaves_the_other_as_it_was() {
    paused(async {
        let (default, work, backend) = two();
        let mut agent = Agent::start(backend, Timings::off()).await;
        ok(&agent.unlock("default").await);
        ok(&agent.unlock("work").await);
        let before = agent.status("default").await;
        assert_ne!(before["stamp"], agent.status("work").await["stamp"]);

        ok(&agent.request("sign-out", "work").await);
        assert!(!agent.probe.holds_key_of("work"));
        assert!(agent.probe.holds_key_of("default"));
        assert!(!*work.session.lock().unwrap());
        assert!(*default.session.lock().unwrap());
        assert_eq!(agent.status("default").await, before);
        ok(&agent.request("sync", "default").await);
        assert_eq!(code(&agent.request("sync", "work").await), "not_logged_in");
        // It stays listed, as its server and email are kept.
        let list = agent.list().await;
        assert_eq!(list["ok"]["final"], true);
        assert_eq!(list["ok"]["profiles"][1]["logged_in"], false, "{list}");
        assert_eq!(list["ok"]["profiles"][0]["state"], "unlocked", "{list}");
        agent.finish().await;
    });
}

#[test]
fn the_stamp_of_one_profile_is_not_the_stamp_of_another() {
    paused(async {
        let (_default, _work, backend) = two();
        let mut agent = Agent::start(backend, Timings::off()).await;
        let stamp = agent.status("default").await["stamp"].clone();
        let answer = agent
            .ask(&json!({"id": 3, "type": "unlock", "profile": "work",
                "password": Base64::encode_string(password().as_bytes()), "stamp": stamp}))
            .await;
        assert_eq!(code(&answer), "not_logged_in");
        assert_eq!(answer["error"]["detail"], "account_changed");
        assert!(!agent.probe.holds_key_of("work"));
        agent.finish().await;
    });
}

#[test]
fn each_profile_has_its_idle_timeout_and_its_key_goes_alone() {
    paused(async {
        let (_default, _work, backend) = two();
        let settings = Settings {
            timings: Timings::off(),
            profiles: BTreeMap::from([(
                "work".to_owned(),
                ProfileSettings {
                    idle_timeout: IdleTimeout::new(Duration::from_secs(60)).unwrap(),
                    timings: Timings::off(),
                },
            )]),
        };
        let mut agent = Agent::start(backend, settings).await;
        ok(&agent.unlock("default").await);
        ok(&agent.unlock("work").await);
        assert_eq!(agent.status("work").await["idle_timeout_secs"], 60);
        assert_eq!(agent.status("default").await["idle_timeout_secs"], 900);
        advance(Duration::from_secs(61)).await;
        agent.until("work", |s| s["state"] == "locked").await;
        assert!(!agent.probe.holds_key_of("work"));
        assert!(agent.probe.holds_key_of("default"));
        agent.finish().await;
    });
}

#[test]
fn a_rejected_session_and_an_unsafe_state_stay_with_their_profile() {
    paused(async {
        let (_default, work, backend) = two();
        let sync = SyncTiming {
            interval: Duration::from_hours(1),
            retry_min: Duration::from_mins(1),
            retry_max: Duration::from_hours(1),
        };
        work.rejected.store(true, Ordering::SeqCst);
        let mut agent = Agent::start(
            backend,
            Timings {
                sync,
                periodic: true,
                notifications: None,
            },
        )
        .await;
        agent
            .until("work", |s| s["background_sync"]["state"] == "stopped")
            .await;
        agent
            .until("default", |s| {
                !s["background_sync"]["last_success"].is_null()
            })
            .await;
        assert_eq!(
            agent.status("default").await["background_sync"]["state"],
            "on"
        );
        agent.finish().await;
    });
}

const HOURLY: SyncTiming = SyncTiming {
    interval: Duration::from_hours(1),
    retry_min: Duration::from_mins(1),
    retry_max: Duration::from_hours(1),
};

/// The row of `profile` in the list.
async fn row(agent: &mut Agent, profile: &str) -> Value {
    let list = agent.list().await;
    list["ok"]["profiles"]
        .as_array()
        .unwrap()
        .iter()
        .find(|row| row["profile"] == profile)
        .unwrap_or_else(|| panic!("no {profile} in {list}"))
        .clone()
}

#[test]
fn one_list_tells_the_failing_profile_from_the_healthy_one() {
    paused(async {
        let (_default, work, backend) = two();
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
        let mut agent = Agent::start(backend, timings).await;
        agent
            .until("work", |s| {
                !s["background_sync"]["last_failure"].is_null()
                    && s["notifications"] == "unavailable"
            })
            .await;
        agent
            .until("default", |s| {
                !s["background_sync"]["last_success"].is_null() && s["notifications"] == "connected"
            })
            .await;
        let healthy = row(&mut agent, "default").await;
        assert_eq!(healthy["sync_failure"], Value::Null);
        assert_eq!(healthy["sync_stopped"], false);
        assert_eq!(healthy["notifications"], "connected");
        let failing = row(&mut agent, "work").await;
        assert_eq!(failing["sync_failure"]["kind"], "server_unreachable");
        assert_eq!(failing["sync_stopped"], false);
        assert_eq!(failing["notifications"], "unavailable");

        // A `sync` of any trigger that succeeds clears the failure; `status` keeps it.
        work.plan.lock().unwrap().clear();
        ok(&agent.request("sync", "work").await);
        assert_eq!(row(&mut agent, "work").await["sync_failure"], Value::Null);
        assert!(!agent.status("work").await["background_sync"]["last_failure"].is_null());

        ok(&agent.request("sign-out", "work").await);
        let gone = row(&mut agent, "work").await;
        for key in ["sync_failure", "sync_stopped", "notifications"] {
            assert_eq!(gone[key], Value::Null, "{key}");
        }
        agent.finish().await;
    });
}

#[test]
fn a_rejected_session_is_a_stopped_row_and_a_switch_is_no_failure() {
    paused(async {
        let (_default, work, backend) = two();
        work.rejected.store(true, Ordering::SeqCst);
        let mut agent = Agent::start(backend, Timings::off()).await;
        for profile in ["default", "work"] {
            let row = row(&mut agent, profile).await;
            assert_eq!(row["sync_failure"], Value::Null);
            assert_eq!(row["sync_stopped"], false);
            assert_eq!(row["notifications"], "off");
        }
        assert_eq!(
            code(&agent.request("sync", "work").await),
            "session_expired"
        );
        let stopped = row(&mut agent, "work").await;
        assert_eq!(stopped["sync_stopped"], true);
        assert_eq!(stopped["sync_failure"]["kind"], "session_expired");
        assert_eq!(row(&mut agent, "default").await["sync_stopped"], false);
        agent.finish().await;
    });
}

#[test]
fn a_broken_profile_is_a_row_with_its_error_and_the_others_work() {
    paused(async {
        let (_default, work, backend) = two();
        work.unsafe_state.store(true, Ordering::SeqCst);
        let mut agent = Agent::start(backend, Timings::off()).await;
        let list = agent.list().await;
        assert_eq!(
            list["ok"]["profiles"][1],
            json!({"profile": "work", "logged_in": null, "server": null, "email": null,
                "state": null, "sync_failure": null, "sync_stopped": null, "notifications": null,
                "error": "state_unsafe"})
        );
        ok(&agent.unlock("default").await);
        assert_eq!(code(&agent.request("status", "work").await), "state_unsafe");
        // `lock` never needs the state.
        ok(&agent.request("lock", "work").await);
        let out = agent
            .ask(&json!({"id": 4, "type": "sign-out", "all": true}))
            .await;
        assert_eq!(code(&out), "state_unsafe", "one could not be signed out");
        assert!(!agent.probe.holds_key_of("default"), "every key went");
        assert_eq!(agent.status("default").await["logged_in"], false);

        // A repair is picked up with no restart.
        work.unsafe_state.store(false, Ordering::SeqCst);
        let out = agent
            .ask(&json!({"id": 4, "type": "sign-out", "all": true}))
            .await;
        assert_eq!(out["ok"], json!({"signed_out": 1}));
        let out = agent
            .ask(&json!({"id": 4, "type": "sign-out", "all": true}))
            .await;
        assert_eq!(code(&out), "not_logged_in");
        agent.finish().await;
    });
}

#[test]
fn a_defect_above_the_profiles_is_the_answer_of_the_list_and_of_sign_out_all() {
    paused(async {
        let (default, _work, backend) = two();
        backend.profiles_unsafe.store(true, Ordering::SeqCst);
        let mut agent = Agent::start(backend, Timings::off()).await;
        assert_eq!(code(&agent.list().await), "state_unsafe");
        assert_eq!(code(&agent.request("status", "work").await), "state_unsafe");
        ok(&agent.unlock("default").await);
        // The agent holds no `work`, and reads nothing to say so.
        assert_eq!(code(&agent.request("lock", "work").await), "not_logged_in");
        let out = agent
            .ask(&json!({"id": 4, "type": "sign-out", "all": true}))
            .await;
        assert_eq!(code(&out), "state_unsafe");
        assert!(!*default.session.lock().unwrap(), "what it could, it did");

        agent.profiles_unsafe.store(false, Ordering::SeqCst);
        assert_eq!(agent.names().await, ["default", "work"]);
        agent.finish().await;
    });
}

#[test]
fn lock_names_a_profile_the_agent_holds_and_all_drops_every_key() {
    paused(async {
        let (_default, _work, backend) = two();
        let mut agent = Agent::start(backend, Timings::off()).await;
        assert_eq!(code(&agent.request("lock", "wrok").await), "not_logged_in");
        assert_eq!(code(&agent.request("sync", "wrok").await), "not_logged_in");
        assert_eq!(agent.status("wrok").await["logged_in"], false);
        ok(&agent.unlock("default").await);
        ok(&agent.unlock("work").await);
        ok(&agent
            .ask(&json!({"id": 4, "type": "lock", "all": true}))
            .await);
        assert!(!agent.probe.holds_key_of("default"));
        assert!(!agent.probe.holds_key_of("work"));
        assert_eq!(agent.names().await, ["default", "work"], "a typo made none");
        agent.finish().await;
    });
}

#[test]
fn a_notification_syncs_its_own_profile_only() {
    paused(async {
        let (default, work, backend) = two();
        let timings = Timings {
            notifications: Some(NotificationTiming {
                debounce: Duration::from_secs(1),
                min_gap: Duration::from_secs(1),
                retry_min: Duration::from_secs(5),
                retry_max: Duration::from_secs(60),
            }),
            ..Timings::off()
        };
        let mut agent = Agent::start(backend, timings).await;
        agent
            .until("default", |s| s["notifications"] == "connected")
            .await;
        agent
            .until("work", |s| s["notifications"] == "connected")
            .await;
        // The sync each new connection counts for.
        advance(Duration::from_secs(2)).await;
        let started = Instant::now();
        while default.fetches() < 1 || work.fetches() < 1 {
            assert!(started.elapsed() < LIMIT);
            tokio::task::yield_now().await;
        }
        advance(Duration::from_secs(2)).await;
        let before = (default.fetches(), work.fetches());
        work.say(Signal::Changed);
        while work.fetches() == before.1 {
            assert!(started.elapsed() < LIMIT);
            agent.status("work").await;
            advance(Duration::from_secs(1)).await;
        }
        assert_eq!(default.fetches(), before.0);
        agent.finish().await;
    });
}

#[test]
fn a_new_name_appears_only_after_a_sign_in_that_succeeded() {
    paused(async {
        let default = World::new(false);
        let home = World::named("home", false);
        let backend = Scripted::of([("default", default), ("home", Arc::clone(&home))]);
        let mut agent = Agent::start(backend, Timings::off()).await;
        let failed = agent.sign_in("home", "not the password").await;
        assert!(failed["error"].is_object(), "{failed}");
        assert_eq!(agent.names().await, Vec::<String>::new());
        assert_eq!(code(&agent.request("lock", "home").await), "not_logged_in");
        assert!(!*home.account.lock().unwrap());

        let done = agent.sign_in("home", &password()).await;
        assert_eq!(done["ok"]["outcome"], "signed_in", "{done}");
        assert_eq!(agent.names().await, ["home"]);
        assert!(agent.probe.holds_key_of("home"));
        assert_eq!(
            code(&agent.sign_in("home", &password()).await),
            "already_logged_in"
        );
        agent.finish().await;
    });
}

#[test]
fn of_two_sign_ins_of_a_new_name_one_wins() {
    paused(async {
        let backend = Scripted::of([
            ("default", World::new(false)),
            ("home", World::named("home", false)),
        ]);
        let mut agent = Agent::start(backend, Timings::off()).await;
        let mut other = bounded(Client::greeted(&agent.sock)).await;
        let line = sign_in_request("home", &password()).to_string();
        other.send(&line).await;
        let first = agent.sign_in("home", &password()).await;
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

#[test]
fn eight_profiles_exist_at_most() {
    paused(async {
        let names = ["a1", "a2", "a3", "a4", "a5", "a6"];
        let mut worlds = BTreeMap::from([("default".to_owned(), World::new(true))]);
        for name in names {
            worlds.insert(name.to_owned(), World::named(name, true));
        }
        for name in ["y1", "y2"] {
            worlds.insert(name.to_owned(), World::named(name, false));
        }
        let new = [Arc::clone(&worlds["y1"]), Arc::clone(&worlds["y2"])];
        let backend = Scripted {
            worlds,
            profiles_unsafe: Arc::default(),
        };
        let mut agent = Agent::start(backend, Timings::off()).await;
        assert_eq!(agent.names().await.len(), 7);

        let mut other = bounded(Client::greeted(&agent.sock)).await;
        let line = sign_in_request("y2", &password()).to_string();
        other.send(&line).await;
        let first = agent.sign_in("y1", &password()).await;
        let second = bounded(other.next()).await.unwrap();
        let admitted = [&first, &second]
            .iter()
            .filter(|answer| answer["ok"]["outcome"] == "signed_in")
            .count();
        assert_eq!(admitted, 1, "{first} {second}");
        let refused = if first["error"].is_object() {
            &first
        } else {
            &second
        };
        assert_eq!(refused["error"]["detail"], "too_many_profiles");
        let written = new
            .iter()
            .filter(|world| *world.account.lock().unwrap())
            .count();
        assert_eq!(written, 1, "the other wrote nothing");
        assert_eq!(agent.names().await.len(), 8);

        // The check refuses the ninth before a password is asked.
        let check = agent
            .ask(
                &json!({"id": 5, "type": "sign-in", "profile": "z", "check": true,
                "server": "https://z.example.test", "email": "user@example.test"}),
            )
            .await;
        assert_eq!(check["error"]["detail"], "too_many_profiles", "{check}");
        agent.finish().await;
    });
}

#[test]
fn more_than_eight_on_disk_leaves_the_last_names_out() {
    paused(async {
        let mut worlds = BTreeMap::from([("default".to_owned(), World::new(true))]);
        for name in ["b1", "b2", "b3", "b4", "b5", "b6", "b7", "b8", "b9"] {
            worlds.insert(name.to_owned(), World::named(name, true));
        }
        let backend = Scripted {
            worlds,
            profiles_unsafe: Arc::default(),
        };
        let mut agent = Agent::start(backend, Timings::off()).await;
        assert_eq!(
            agent.names().await,
            ["b1", "b2", "b3", "b4", "b5", "b6", "b7", "default"]
        );
        ok(&agent.unlock("b7").await);
        assert_eq!(code(&agent.request("sync", "b8").await), "not_logged_in");
        agent.finish().await;
    });
}
