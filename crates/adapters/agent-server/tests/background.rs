//! The periodic sync (`cli-surface.md` sections 9.3 and 9.5) over the socket, with a scripted wall
//! clock, tokio's paused monotonic clock and a scripted server. The timing rules themselves are
//! event tests of the scheduler (`src/scheduler/tests.rs`); these tests show that the agent drives
//! it. They wait for what they expect, never for a length of time, and every wait has a bound.

mod common;

use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::sync::mpsc::channel;
use std::time::{Duration, Instant};

use base64ct::{Base64, Encoding};
use common::scripted::{Fetch, LIMIT, START, Scripted, World, bounded, paused};
use common::{Client, keyring, scratch, vectors};
use serde_json::{Value, json};
use tokio::sync::oneshot;
use tokio::task::JoinHandle;
use tokio::time::advance;
use tyr_agent_server::Timings;
use tyr_vault::{ConnectError, NotificationTiming, ServerFailure, Signal, SyncTiming};
use tyr_vault_domain::SyncTime;

const HOUR: Duration = Duration::from_hours(1);
const MINUTE: Duration = Duration::from_mins(1);

const TIMING: SyncTiming = SyncTiming {
    interval: HOUR,
    retry_min: MINUTE,
    retry_max: HOUR,
};

struct Agent {
    world: Arc<World>,
    sock: std::path::PathBuf,
    client: Client,
    stop: oneshot::Sender<()>,
    task: JoinHandle<()>,
}

impl Agent {
    async fn start(world: Arc<World>, timing: Option<SyncTiming>) -> Self {
        let off = Timings::off();
        let timings = timing.map_or(off, |sync| Timings {
            sync,
            periodic: true,
            ..off
        });
        Self::start_with(world, timings).await
    }

    async fn start_with(world: Arc<World>, timings: Timings) -> Self {
        let sock = scratch().join("agent.sock");
        let server = bounded(common::serve_on(
            &sock,
            "default",
            keyring(),
            Scripted::new(Arc::clone(&world)),
            timings,
        ))
        .await;
        let (stop, rx) = oneshot::channel::<()>();
        let task = tokio::spawn(server.serve(async {
            let _ = rx.await;
        }));
        let client = bounded(Client::greeted(&sock)).await;
        Self {
            world,
            sock,
            client,
            stop,
            task,
        }
    }

    /// Both clocks move on by `by`.
    async fn pass(&self, by: Duration) {
        self.world.wall.fetch_add(by.as_secs(), Ordering::SeqCst);
        advance(by).await;
    }

    async fn ask(&mut self, line: &str) -> Value {
        bounded(self.client.ask(line)).await
    }

    async fn status(&mut self) -> Value {
        self.ask(r#"{"id":1,"type":"status"}"#).await["ok"].clone()
    }

    async fn sync_answer(&mut self) -> Value {
        self.ask(r#"{"id":2,"type":"sync"}"#).await
    }

    /// Ask for the status until it is as `expected`.
    async fn status_when(&mut self, expected: impl Fn(&Value) -> bool) -> Value {
        let started = Instant::now();
        loop {
            let status = self.status().await;
            if expected(&status) {
                return status;
            }
            assert!(started.elapsed() < LIMIT, "still {status}");
            tokio::task::yield_now().await;
            std::thread::sleep(Duration::from_millis(1));
        }
    }

    /// The status once a background run succeeded at `offset` seconds.
    async fn synced_at(&mut self, offset: u64) -> Value {
        let at = stamp(offset);
        self.status_when(|status| status["background_sync"]["last_success"] == at.as_str())
            .await
    }

    async fn finish(self) {
        drop(self.client);
        let _ = self.stop.send(());
        bounded(self.task).await.unwrap();
    }
}

fn stamp(offset: u64) -> String {
    SyncTime::from_unix_secs(START + offset)
        .unwrap()
        .to_rfc3339()
}

#[test]
fn a_session_syncs_at_start_and_then_each_interval_while_locked() {
    paused(async {
        let mut agent = Agent::start(World::new(true), Some(TIMING)).await;
        let status = agent.synced_at(0).await;
        assert_eq!(status["state"], "locked");
        assert_eq!(
            status["background_sync"],
            json!({"state": "on", "last_success": stamp(0), "last_failure": null})
        );
        agent.pass(HOUR).await;
        agent.synced_at(3600).await;
        agent.pass(HOUR).await;
        agent.synced_at(7200).await;
        assert_eq!(agent.world.fetches(), 3);
        assert_eq!(agent.world.saves.load(Ordering::SeqCst), 3);
        agent.finish().await;
    });
}

#[test]
fn with_no_session_nothing_runs_until_a_sign_in_and_a_sign_out_stops_it() {
    paused(async {
        let mut agent = Agent::start(World::new(false), Some(TIMING)).await;
        agent.pass(HOUR * 3).await;
        assert_eq!(agent.status().await["background_sync"]["state"], "off");
        assert_eq!(agent.world.fetches(), 0);

        let account = vectors::pbkdf2();
        let sign_in = json!({"id": 3, "type": "sign-in", "server": "https://vault.example.test",
            "email": account.email, "password": Base64::encode_string(account.password.as_bytes())});
        let answer = agent.ask(&sign_in.to_string()).await;
        assert_eq!(answer["ok"]["sync"]["items"], 0, "{answer}");
        assert_eq!(agent.world.fetches(), 1, "the first sync of the sign-in");
        assert_eq!(agent.status().await["background_sync"]["state"], "on");
        agent.pass(HOUR).await;
        agent.synced_at(4 * 3600).await;
        assert_eq!(agent.world.fetches(), 2, "the timer of the new session");

        let out = agent.ask(r#"{"id":4,"type":"sign-out"}"#).await;
        assert!(out["ok"].is_object(), "{out}");
        agent.pass(HOUR * 3).await;
        let status = agent.status().await;
        assert_eq!(
            status["background_sync"],
            json!({"state": "off", "last_success": null, "last_failure": null})
        );
        assert_eq!(agent.world.fetches(), 2);
        agent.finish().await;
    });
}

#[test]
fn a_switched_off_timer_never_runs_and_a_command_still_syncs() {
    paused(async {
        let mut agent = Agent::start(World::new(true), None).await;
        agent.pass(HOUR * 30).await;
        assert!(agent.sync_answer().await["ok"].is_object());
        assert_eq!(agent.world.fetches(), 1, "the command's only");
        assert_eq!(agent.status().await["background_sync"]["state"], "off");
        agent.finish().await;
    });
}

#[test]
fn a_failed_background_sync_keeps_the_cache_and_is_reported() {
    paused(async {
        let world = World::new(true);
        *world.snapshot.lock().unwrap() = Some(SyncTime::EPOCH);
        world.plan(&[Fetch::Fail(ServerFailure::Unreachable)]);
        let mut agent = Agent::start(world, Some(TIMING)).await;
        let status = agent
            .status_when(|status| !status["background_sync"]["last_failure"].is_null())
            .await;
        assert_eq!(
            status["background_sync"]["last_failure"],
            json!({"at": stamp(0), "kind": "server_unreachable"})
        );
        assert_eq!(status["background_sync"]["state"], "on");
        assert_eq!(
            status["last_sync"], "1970-01-01T00:00:00Z",
            "the cache stays"
        );
        agent.pass(MINUTE).await;
        agent.synced_at(60).await;
        agent.finish().await;
    });
}

async fn assert_stopped(mut agent: Agent) {
    let status = agent
        .status_when(|status| status["background_sync"]["state"] == "stopped")
        .await;
    let fetches = agent.world.fetches();
    assert_eq!(
        status["background_sync"]["last_failure"]["kind"],
        "session_expired"
    );
    assert_eq!(
        status["last_sync"], "1970-01-01T00:00:00Z",
        "cache readable"
    );
    agent.pass(HOUR * 48).await;
    assert_eq!(
        agent.sync_answer().await["error"]["code"],
        "session_expired"
    );
    assert!(agent.world.fetches() <= fetches + 1, "the command's only");
    agent.finish().await;
}

#[test]
fn a_rejected_refresh_token_stops_until_the_next_sign_in() {
    paused(async {
        let world = World::new(true);
        *world.snapshot.lock().unwrap() = Some(SyncTime::EPOCH);
        world.rejected.store(true, Ordering::SeqCst);
        assert_stopped(Agent::start(world, Some(TIMING)).await).await;
    });
}

#[test]
fn a_changed_account_key_stops_until_the_next_sign_in() {
    paused(async {
        let world = World::new(true);
        *world.snapshot.lock().unwrap() = Some(SyncTime::EPOCH);
        world.plan(&[Fetch::KeyChanged, Fetch::KeyChanged]);
        assert_stopped(Agent::start(world, Some(TIMING)).await).await;
    });
}

#[test]
fn a_sync_that_became_due_across_a_suspend_runs_within_a_minute() {
    paused(async {
        let mut agent = Agent::start(World::new(true), Some(TIMING)).await;
        agent.synced_at(0).await;
        // Two hours asleep: the wall clock moves, the monotonic one does not.
        agent.world.wall.fetch_add(7200, Ordering::SeqCst);
        advance(MINUTE).await;
        agent.synced_at(7200).await;
        assert_eq!(agent.world.fetches(), 2);
        agent.finish().await;
    });
}

/// `local-state.md` section 8.2: a profile in the error mode syncs nothing and nothing retries
/// while nobody asks; the request that finds it repaired loads it and starts its background work.
#[test]
fn an_unsafe_state_syncs_nothing_until_a_request_finds_it_repaired() {
    paused(async {
        let world = World::new(true);
        world.unsafe_state.store(true, Ordering::SeqCst);
        let mut agent = Agent::start(world, Some(TIMING)).await;
        agent.pass(HOUR).await;
        let refused = agent.ask(r#"{"id":1,"type":"status"}"#).await;
        assert_eq!(refused["error"]["code"], "state_unsafe");
        assert_eq!(agent.world.fetches(), 0, "no request");

        agent.world.unsafe_state.store(false, Ordering::SeqCst);
        agent.pass(HOUR).await;
        assert_eq!(agent.world.fetches(), 0, "nobody asked");
        assert_eq!(agent.status().await["logged_in"], true);
        agent.synced_at(2 * 3600).await;
        assert_eq!(agent.world.fetches(), 1, "the background work started");
        agent.finish().await;
    });
}

const HINTS: NotificationTiming = NotificationTiming {
    debounce: Duration::from_secs(2),
    min_gap: Duration::from_secs(30),
    retry_min: Duration::from_secs(5),
    retry_max: Duration::from_mins(5),
};

/// The channel on, the periodic sync off, so that only a notification syncs.
const fn channel_only() -> Timings {
    Timings {
        notifications: Some(HINTS),
        ..Timings::off()
    }
}

impl Agent {
    async fn channel_is(&mut self, state: &str) {
        self.status_when(|status| status["notifications"] == state)
            .await;
    }

    /// Let time pass until the server saw `count` fetches.
    async fn fetched(&self, count: usize) {
        let started = Instant::now();
        while self.world.fetches() < count {
            assert!(
                started.elapsed() < LIMIT,
                "{} fetches",
                self.world.fetches()
            );
            self.pass(Duration::from_secs(1)).await;
            std::thread::sleep(Duration::from_millis(1));
        }
    }
}

#[test]
fn a_session_holds_the_channel_and_each_connection_and_change_syncs() {
    paused(async {
        let mut agent = Agent::start_with(World::new(true), channel_only()).await;
        agent.channel_is("connected").await;
        agent.fetched(1).await;
        agent.world.say(Signal::Changed);
        agent.fetched(2).await;
        agent.world.say(Signal::OwnChange);
        agent.pass(Duration::from_mins(2)).await;
        assert_eq!(agent.status().await["notifications"], "connected");
        assert_eq!(agent.world.fetches(), 2, "an own write syncs nothing");
        agent.world.say(Signal::Dropped);
        agent.fetched(3).await;
        assert_eq!(agent.world.connects(), 2);
        agent.finish().await;
    });
}

#[test]
fn an_unavailable_channel_is_retried_and_no_command_fails() {
    paused(async {
        let world = World::new(true);
        world
            .refusals
            .lock()
            .unwrap()
            .extend([ConnectError::Unavailable; 3]);
        let mut agent = Agent::start_with(world, channel_only()).await;
        agent.channel_is("unavailable").await;
        assert!(agent.sync_answer().await["ok"].is_object());
        let started = Instant::now();
        while agent.world.connects() < 4 {
            assert!(started.elapsed() < LIMIT);
            agent.pass(Duration::from_secs(5)).await;
            std::thread::sleep(Duration::from_millis(1));
        }
        agent.channel_is("connected").await;
        agent.finish().await;
    });
}

#[test]
fn a_sign_in_opens_it_and_a_sign_out_closes_it() {
    paused(async {
        let mut agent = Agent::start_with(World::new(false), channel_only()).await;
        assert_eq!(agent.status().await["notifications"], "off");
        let account = vectors::pbkdf2();
        let sign_in = json!({"id": 3, "type": "sign-in", "server": "https://vault.example.test",
            "email": account.email, "password": Base64::encode_string(account.password.as_bytes())});
        assert!(agent.ask(&sign_in.to_string()).await["ok"].is_object());
        agent.channel_is("connected").await;
        agent.ask(r#"{"id":4,"type":"lock"}"#).await;
        assert_eq!(agent.status().await["notifications"], "connected");
        assert!(agent.ask(r#"{"id":5,"type":"sign-out"}"#).await["ok"].is_object());
        assert_eq!(agent.status().await["notifications"], "off");
        assert_eq!(agent.world.closed.load(Ordering::SeqCst), 1);
        agent.finish().await;
    });
}

#[test]
fn a_refused_token_is_renewed_once_and_a_refused_refresh_closes_it_and_stops() {
    paused(async {
        let world = World::new(true);
        world
            .refusals
            .lock()
            .unwrap()
            .push_back(ConnectError::Unauthorized);
        let mut agent = Agent::start_with(world, channel_only()).await;
        agent.channel_is("connected").await;
        assert_eq!(agent.world.connects(), 2, "once more");
        agent.finish().await;

        let world = World::new(true);
        world.rejected.store(true, Ordering::SeqCst);
        let mut agent = Agent::start_with(world, channel_only()).await;
        let status = agent
            .status_when(|status| {
                !status["background_sync"]["last_failure"].is_null()
                    && status["notifications"] == "off"
            })
            .await;
        assert_eq!(
            status["background_sync"]["last_failure"]["kind"],
            "session_expired"
        );
        assert_eq!(agent.world.connects(), 0);
        agent.finish().await;
    });
}

#[test]
fn a_rejected_sync_closes_the_channel() {
    paused(async {
        let world = World::new(true);
        world.plan(&[Fetch::KeyChanged, Fetch::KeyChanged]);
        let mut agent = Agent::start_with(world, channel_only()).await;
        agent.channel_is("connected").await;
        // The sync of the new connection: the server's account key is not the session's.
        agent.fetched(1).await;
        agent.channel_is("off").await;
        agent.finish().await;
    });
}

/// The sync and the channel ask for the token at once: the server sees one refresh, and both get
/// its token, or both its failure.
#[test]
fn a_sync_and_the_channel_share_one_refresh() {
    for rejected in [false, true] {
        paused(async move {
            let world = World::new(true);
            world.rejected.store(rejected, Ordering::SeqCst);
            let (release, gate) = channel();
            *world.gate.lock().unwrap() = Some(gate);
            let mut agent = Agent::start_with(world, channel_only()).await;
            let started = Instant::now();
            while agent.world.refreshes.load(Ordering::SeqCst) == 0 {
                assert!(started.elapsed() < LIMIT);
                std::thread::sleep(Duration::from_millis(1));
            }
            let mut other = bounded(Client::greeted(&agent.sock)).await;
            let sync = tokio::spawn(async move { other.ask(r#"{"id":2,"type":"sync"}"#).await });
            for _ in 0..50 {
                tokio::task::yield_now().await;
                std::thread::sleep(Duration::from_millis(5));
            }
            release.send(()).unwrap();
            let answer = bounded(sync).await.unwrap();
            if rejected {
                assert_eq!(answer["error"]["code"], "session_expired", "{answer}");
                assert_eq!(agent.world.connects(), 0);
            } else {
                assert!(answer["ok"].is_object(), "{answer}");
                agent.channel_is("connected").await;
            }
            assert_eq!(agent.world.refreshes.load(Ordering::SeqCst), 1);
            agent.finish().await;
        });
    }
}

#[test]
fn a_sign_out_during_a_refresh_leaves_no_channel() {
    paused(async {
        let world = World::new(true);
        let (release, gate) = channel();
        *world.gate.lock().unwrap() = Some(gate);
        let mut agent = Agent::start_with(world, channel_only()).await;
        let started = Instant::now();
        while agent.world.refreshes.load(Ordering::SeqCst) == 0 {
            assert!(started.elapsed() < LIMIT);
            std::thread::sleep(Duration::from_millis(1));
        }
        assert!(agent.ask(r#"{"id":4,"type":"sign-out"}"#).await["ok"].is_object());
        release.send(()).unwrap();
        assert_eq!(agent.status().await["notifications"], "off");
        assert_eq!(agent.world.connects(), 0);
        agent.finish().await;
    });
}

#[test]
fn a_token_refused_twice_is_an_unavailable_channel_and_not_a_rejected_session() {
    paused(async {
        let world = World::new(true);
        world
            .refusals
            .lock()
            .unwrap()
            .extend([ConnectError::Unauthorized; 2]);
        let mut agent = Agent::start_with(world, channel_only()).await;
        agent.channel_is("unavailable").await;
        assert_eq!(agent.world.connects(), 2, "no third try");
        assert_eq!(agent.world.refreshes.load(Ordering::SeqCst), 2);
        agent.finish().await;
    });
}
