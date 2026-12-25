//! The periodic sync (`cli-surface.md` sections 9.3 and 9.5) over the socket, with a scripted wall
//! clock, tokio's paused monotonic clock and a scripted server. The timing rules themselves are
//! event tests of the scheduler (`src/scheduler/tests.rs`); these tests show that the agent drives
//! it. They wait for what they expect, never for a length of time, and every wait has a bound.

mod common;

use std::collections::VecDeque;
use std::future::Future;
use std::panic::{AssertUnwindSafe, catch_unwind, resume_unwind};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::mpsc::{Receiver, Sender, channel};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use base64ct::{Base64, Encoding};
use common::{Client, keyring, scratch, vectors};
use serde_json::{Value, json};
use tokio::sync::oneshot;
use tokio::task::JoinHandle;
use tokio::time::advance;
use tyr_agent_server::{Backend, StampFailure, Timings, bind};
use tyr_cipherstring::CipherString;
use tyr_identity::{
    DeviceIds, Endpoint, GrantOutcome, LocalState, LockError, ServerAccess, ServerError,
    StateError, StateLock,
};
use tyr_identity_domain::{
    AccessToken, Account, CaFile, DeviceId, Email, Kdf, KdfParams, MasterPasswordHash,
    ProtectedUserKey, RefreshToken, ServerUrl, Session, TotpCode,
};
use tyr_vault::{
    AccessTokenSource, AccountKeyCheck, CipherRead, CipherReader, Clock, FetchError, Fetched,
    ServerFailure, SnapshotStore, StoreError, SyncTiming, TokenError, VaultServer,
};
use tyr_vault::{
    Applied, CipherAnswers, CipherEditor, CipherIds, CipherTargets, CipherUpdate, Closer,
    ConnectError, FolderReader, NotificationConnection, NotificationSource, NotificationTiming,
    Signal, StoredUri, TargetFacts, WriteFailure, WriteRequest, WriteServer,
};
use tyr_vault_domain::{Folder, ItemId, RawCipher, Snapshot, SyncTime};

const HOUR: Duration = Duration::from_hours(1);
const MINUTE: Duration = Duration::from_mins(1);
/// The bound of every wait, in real time: only a bug reaches it.
const LIMIT: Duration = Duration::from_secs(60);
const START: u64 = 1_768_473_000;

const TIMING: SyncTiming = SyncTiming {
    interval: HOUR,
    retry_min: MINUTE,
    retry_max: HOUR,
};

/// What one fetch does.
#[derive(Clone, Copy)]
enum Fetch {
    Ok,
    Fail(ServerFailure),
    /// The account key is no longer the session's.
    KeyChanged,
}

#[derive(Default)]
struct World {
    wall: AtomicU64,
    session: Mutex<bool>,
    account: Mutex<bool>,
    plan: Mutex<VecDeque<Fetch>>,
    /// Every refresh is rejected.
    rejected: AtomicBool,
    refreshes: AtomicUsize,
    /// The next refresh waits for this.
    gate: Mutex<Option<Receiver<()>>>,
    fetches: AtomicUsize,
    saves: AtomicUsize,
    snapshot: Mutex<Option<SyncTime>>,
    unsafe_state: AtomicBool,
    /// What the next connections answer; an empty plan connects.
    refusals: Mutex<VecDeque<ConnectError>>,
    connects: AtomicUsize,
    closed: AtomicUsize,
    /// Says something over the open connection.
    speaking: Mutex<Option<Sender<Signal>>>,
}

impl World {
    fn new(signed_in: bool) -> Arc<Self> {
        let world = Self::default();
        world.wall.store(START, Ordering::SeqCst);
        *world.session.lock().unwrap() = signed_in;
        *world.account.lock().unwrap() = signed_in;
        Arc::new(world)
    }

    fn fetches(&self) -> usize {
        self.fetches.load(Ordering::SeqCst)
    }

    fn connects(&self) -> usize {
        self.connects.load(Ordering::SeqCst)
    }

    fn say(&self, signal: Signal) {
        let speaking = self.speaking.lock().unwrap();
        speaking.as_ref().expect("connected").send(signal).unwrap();
    }

    fn plan(&self, fetches: &[Fetch]) {
        self.plan.lock().unwrap().extend(fetches);
    }

    fn check(&self) -> Result<(), StateError> {
        if self.unsafe_state.load(Ordering::SeqCst) {
            Err(StateError::Unsafe)
        } else {
            Ok(())
        }
    }
}

fn protected_key() -> ProtectedUserKey {
    vectors::pbkdf2().protected_key.parse().unwrap()
}

struct State(Arc<World>);

impl LocalState for State {
    fn load_account(&self) -> Result<Option<Account>, StateError> {
        self.0.check()?;
        Ok(self.0.account.lock().unwrap().then(|| Account {
            server: ServerUrl::parse("https://vault.example.test").unwrap(),
            email: Email::parse(&vectors::pbkdf2().email).unwrap(),
            device_id: DeviceId::parse("0a1b2c3d-0000-4000-8000-0123456789ab").unwrap(),
            ca_file: None,
        }))
    }
    fn load_session(&self) -> Result<Option<Session>, StateError> {
        self.0.check()?;
        let vectors::Kdf::Pbkdf2 { iterations } = vectors::pbkdf2().kdf else {
            panic!("not pbkdf2")
        };
        Ok(self.0.session.lock().unwrap().then(|| Session {
            refresh_token: RefreshToken::new("SYNTHETIC-REFRESH".to_owned()),
            kdf: KdfParams::Pbkdf2 { iterations },
            protected_key: protected_key(),
        }))
    }
    fn save_account(&mut self, _: &Account) -> Result<(), StateError> {
        *self.0.account.lock().unwrap() = true;
        Ok(())
    }
    fn save_session(&mut self, _: &Session) -> Result<(), StateError> {
        *self.0.session.lock().unwrap() = true;
        Ok(())
    }
    fn delete_session(&mut self) -> Result<(), StateError> {
        *self.0.session.lock().unwrap() = false;
        Ok(())
    }
}

struct Lock;

impl StateLock for Lock {
    type Guard = ();
    fn acquire(&self) -> Result<(), LockError> {
        Ok(())
    }
}

struct Server;

impl ServerAccess for Server {
    fn ca_file_usable(&self, _: &CaFile) -> bool {
        true
    }
    fn prelogin(&mut self, _: &Endpoint<'_>, _: &Email) -> Result<Kdf, ServerError> {
        let vectors::Kdf::Pbkdf2 { iterations } = vectors::pbkdf2().kdf else {
            panic!("not pbkdf2")
        };
        Ok(Kdf::Known(KdfParams::Pbkdf2 { iterations }))
    }
    fn password_grant(
        &mut self,
        _: &Endpoint<'_>,
        _: &Email,
        _: &MasterPasswordHash,
        _: &DeviceId,
        _: Option<&TotpCode>,
    ) -> Result<GrantOutcome, ServerError> {
        Ok(GrantOutcome::SignedIn {
            access_token: AccessToken::new("SYNTHETIC-ACCESS".to_owned()),
            refresh_token: RefreshToken::new("SYNTHETIC-REFRESH".to_owned()),
            protected_key: protected_key(),
        })
    }
    fn refresh(
        &mut self,
        _: &Endpoint<'_>,
        _: &RefreshToken,
    ) -> Result<(AccessToken, RefreshToken), ServerError> {
        Err(ServerError::Rejected)
    }
}

struct Devices;

impl DeviceIds for Devices {
    fn generate(&mut self) -> Result<DeviceId, StateError> {
        Ok(DeviceId::parse("0a1b2c3d-0000-4000-8000-0123456789ab").unwrap())
    }
}

struct Tokens(Arc<World>);

impl AccessTokenSource for Tokens {
    type Token = AccessToken;
    fn current(&mut self) -> Result<AccessToken, TokenError> {
        self.0.refreshes.fetch_add(1, Ordering::SeqCst);
        let gate = self.0.gate.lock().unwrap().take();
        if let Some(gate) = gate {
            // The test releases it, or is gone.
            gate.recv().ok();
        }
        if self.0.rejected.load(Ordering::SeqCst) {
            return Err(TokenError::SessionExpired);
        }
        Ok(AccessToken::new("SYNTHETIC-ACCESS".to_owned()))
    }
    fn renew(&mut self) -> Result<AccessToken, TokenError> {
        self.current()
    }
}

/// The vault and the account-key check of one run: the check sees what the fetch planned.
struct Vault(Arc<World>);

impl VaultServer<AccessToken> for Vault {
    fn fetch(&mut self, _: &AccessToken) -> Result<Fetched, FetchError> {
        self.0.fetches.fetch_add(1, Ordering::SeqCst);
        let next = self.0.plan.lock().unwrap().pop_front().unwrap_or(Fetch::Ok);
        let key = match next {
            Fetch::Fail(failure) => return Err(FetchError::Failure(failure)),
            Fetch::Ok => Some(vectors::pbkdf2().protected_key.parse().unwrap()),
            Fetch::KeyChanged => None,
        };
        Ok(Fetched {
            folders: Vec::new(),
            ciphers: Vec::new(),
            user_id: None,
            account_key: key,
            dropped: 0,
        })
    }
}

struct KeyCheck;

impl AccountKeyCheck for KeyCheck {
    fn is_current(&self, server_key: Option<&CipherString>) -> Result<bool, StoreError> {
        Ok(server_key.is_some())
    }
}

struct Reader;

impl CipherReader for Reader {
    fn read(&self, _: &RawCipher) -> CipherRead {
        unreachable!("the vault is empty")
    }
}

impl WriteServer<AccessToken> for Vault {
    fn send(&mut self, _: &AccessToken, _: &WriteRequest) -> Result<Applied, WriteFailure> {
        unreachable!("no write is sent")
    }
}

impl CipherIds for Reader {
    fn id(&self, _: &RawCipher) -> Option<ItemId> {
        None
    }
}

impl CipherTargets for Reader {
    fn facts(&self, _: &RawCipher) -> Option<TargetFacts> {
        None
    }
}

impl CipherEditor for Reader {
    fn has_unsupported_encryption(&self, _: &RawCipher) -> bool {
        false
    }
    fn stored_uris(&self, _: &RawCipher) -> Option<Vec<StoredUri>> {
        None
    }
    fn update_body(&self, _: &RawCipher, _: &CipherUpdate<'_>) -> Option<String> {
        None
    }
}

impl CipherAnswers for Reader {
    fn cipher(&self, _: &[u8]) -> Option<(ItemId, RawCipher)> {
        None
    }
}

impl FolderReader for Reader {
    fn folder(&self, _: &[u8]) -> Option<Folder> {
        None
    }
}

struct Cache(Arc<World>);

impl SnapshotStore for Cache {
    fn load(&self) -> Result<Option<Snapshot>, StoreError> {
        Ok(self.0.snapshot.lock().unwrap().map(|synced_at| Snapshot {
            synced_at,
            user_id: None,
            folders: Vec::new(),
            ciphers: Vec::new(),
        }))
    }
    fn save(&mut self, snapshot: &Snapshot) -> Result<(), StoreError> {
        self.0.saves.fetch_add(1, Ordering::SeqCst);
        *self.0.snapshot.lock().unwrap() = Some(snapshot.synced_at);
        Ok(())
    }
    fn delete(&mut self) -> Result<(), StoreError> {
        *self.0.snapshot.lock().unwrap() = None;
        Ok(())
    }
}

struct Wall(Arc<World>);

impl Clock for Wall {
    fn now(&self) -> SyncTime {
        SyncTime::from_unix_secs(self.0.wall.load(Ordering::SeqCst)).unwrap()
    }
}

struct Source(Arc<World>);

impl NotificationSource<AccessToken> for Source {
    type Connection = Open;
    fn connect(&self, _: &AccessToken) -> Result<Open, ConnectError> {
        self.0.connects.fetch_add(1, Ordering::SeqCst);
        let refusal = self.0.refusals.lock().unwrap().pop_front();
        if let Some(refusal) = refusal {
            return Err(refusal);
        }
        let (say, heard) = channel();
        *self.0.speaking.lock().unwrap() = Some(say);
        Ok(Open {
            world: Arc::clone(&self.0),
            heard,
        })
    }
}

struct Open {
    world: Arc<World>,
    heard: Receiver<Signal>,
}

impl NotificationConnection for Open {
    fn next(&mut self) -> Signal {
        self.heard.recv().unwrap_or(Signal::Dropped)
    }
    fn closer(&self) -> Closer {
        let world = Arc::clone(&self.world);
        Box::new(move || {
            world.closed.fetch_add(1, Ordering::SeqCst);
            world.speaking.lock().unwrap().take();
        })
    }
}

struct Scripted(Arc<World>);

impl Backend for Scripted {
    type State = State;
    type Lock = Lock;
    type Server = Server;
    type Devices = Devices;
    type Tokens<S: LocalState> = Tokens;
    type Vault = Vault;
    type Writer = Vault;
    type Notifications = Source;
    type KeyCheck = KeyCheck;
    type Reader = Reader;
    type Folders = Reader;
    type Snapshots = Cache;
    type Clock = Wall;

    fn state(&self) -> Result<State, StateError> {
        self.0.check()?;
        Ok(State(Arc::clone(&self.0)))
    }
    fn lock(&self) -> Result<Lock, StateError> {
        Ok(Lock)
    }
    fn sweep(&self) -> Result<(), StateError> {
        Ok(())
    }
    fn queue_wait(&self) -> Duration {
        Duration::from_secs(45)
    }
    fn server(&self) -> Server {
        Server
    }
    fn devices(&self) -> Devices {
        Devices
    }
    fn tokens<S: LocalState>(&self, _: S) -> Tokens {
        Tokens(Arc::clone(&self.0))
    }
    fn notifications(&self, _: &Account) -> Source {
        Source(Arc::clone(&self.0))
    }
    fn vault_server(&self, _: &Account) -> Vault {
        Vault(Arc::clone(&self.0))
    }
    fn writer(&self, _: &Account) -> Vault {
        Vault(Arc::clone(&self.0))
    }
    fn key_check(&self, _: &Session) -> KeyCheck {
        KeyCheck
    }
    fn reader(&self) -> Reader {
        Reader
    }
    fn folders(&self) -> Reader {
        Reader
    }
    fn snapshots(&self) -> Result<Cache, StateError> {
        self.0.check()?;
        Ok(Cache(Arc::clone(&self.0)))
    }
    fn clock(&self) -> Wall {
        Wall(Arc::clone(&self.0))
    }
    fn random_bytes(&self) -> Result<[u8; 16], StampFailure> {
        Ok([0; 16])
    }
}

/// Run a test on a paused clock. A thread of the agent that never ends does not keep a failed
/// test running.
fn paused(test: impl Future<Output = ()>) {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .start_paused(true)
        .build()
        .unwrap();
    let outcome = catch_unwind(AssertUnwindSafe(|| runtime.block_on(test)));
    runtime.shutdown_background();
    if let Err(panic) = outcome {
        resume_unwind(panic);
    }
}

/// `future`, or a failed test after [`LIMIT`] of real time, which the paused clock cannot give.
async fn bounded<T>(future: impl Future<Output = T>) -> T {
    let (late, deadline) = oneshot::channel::<()>();
    std::thread::spawn(move || {
        std::thread::sleep(LIMIT);
        // The wait is over long ago in a test that passes.
        late.send(()).ok();
    });
    tokio::select! {
        output = future => output,
        _ = deadline => panic!("nothing within {LIMIT:?}"),
    }
}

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
        let server = bounded(bind(
            &sock,
            keyring(),
            Scripted(Arc::clone(&world)),
            timings,
        ))
        .await
        .unwrap();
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
