//! The periodic sync (`cli-surface.md` sections 9.3 and 9.5) with a scripted wall clock, tokio's
//! paused monotonic clock and a scripted server: nothing here waits for real time to pass. The
//! settings are those of the defaults, and the jitter is zero.

mod common;

use std::collections::VecDeque;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::time::Duration;

use base64ct::{Base64, Encoding};
use common::{Client, keyring, scratch, vectors};
use serde_json::{Value, json};
use tokio::sync::oneshot;
use tokio::task::JoinHandle;
use tokio::time::advance;
use tyr_agent_server::{Backend, StampFailure, bind};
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
    Applied, CipherAnswers, CipherEditor, CipherIds, CipherTargets, CipherUpdate, FolderReader,
    StoredUri, TargetFacts, WriteFailure, WriteRequest, WriteServer,
};
use tyr_vault_domain::{Folder, ItemId, RawCipher, Snapshot, SyncTime};

const HOUR: Duration = Duration::from_hours(1);
const MINUTE: Duration = Duration::from_mins(1);
/// A minute short of the interval.
const SHORT: Duration = Duration::from_mins(59);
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
    fetches: AtomicUsize,
    saves: AtomicUsize,
    snapshot: Mutex<Option<SyncTime>>,
    unsafe_state: AtomicBool,
    closed: Mutex<bool>,
    opened: Condvar,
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

    fn plan(&self, fetches: &[Fetch]) {
        self.plan.lock().unwrap().extend(fetches);
    }

    /// Hold every fetch until [`Self::release`].
    fn hold(&self) {
        *self.closed.lock().unwrap() = true;
    }

    fn release(&self) {
        *self.closed.lock().unwrap() = false;
        self.opened.notify_all();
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
        let mut closed = self.0.closed.lock().unwrap();
        while *closed {
            closed = self.0.opened.wait(closed).unwrap();
        }
        drop(closed);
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

struct Scripted(Arc<World>);

impl Backend for Scripted {
    type State = State;
    type Lock = Lock;
    type Server = Server;
    type Devices = Devices;
    type Tokens<S: LocalState> = Tokens;
    type Vault = Vault;
    type Writer = Vault;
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
    fn tokens<S: LocalState>(&self, _: S, _: Option<AccessToken>) -> Tokens {
        Tokens(Arc::clone(&self.0))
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

/// Let the scheduler, the runs and the connections go on, without moving either clock.
async fn settle() {
    for _ in 0..200 {
        tokio::task::yield_now().await;
        std::thread::sleep(Duration::from_micros(100));
    }
}

struct Agent {
    world: Arc<World>,
    client: Client,
    stop: oneshot::Sender<()>,
    task: JoinHandle<()>,
}

impl Agent {
    async fn start(world: Arc<World>, timing: Option<SyncTiming>) -> Self {
        let sock = scratch().join("agent.sock");
        let server = bind(&sock, keyring(), Scripted(Arc::clone(&world)), timing)
            .await
            .unwrap();
        let (stop, rx) = oneshot::channel::<()>();
        let task = tokio::spawn(server.serve(async {
            let _ = rx.await;
        }));
        let client = Client::greeted(&sock).await;
        settle().await;
        Self {
            world,
            client,
            stop,
            task,
        }
    }

    /// Both clocks move on by `by`.
    async fn pass(&self, by: Duration) {
        self.world.wall.fetch_add(by.as_secs(), Ordering::SeqCst);
        advance(by).await;
        settle().await;
    }

    async fn status(&mut self) -> Value {
        let answer = self.client.ask(r#"{"id":1,"type":"status"}"#).await;
        answer["ok"].clone()
    }

    async fn sync_answer(&mut self) -> Value {
        self.client.ask(r#"{"id":2,"type":"sync"}"#).await
    }

    async fn finish(self) {
        self.world.release();
        drop(self.client);
        let _ = self.stop.send(());
        self.task.await.unwrap();
    }
}

fn stamp(offset: u64) -> String {
    SyncTime::from_unix_secs(START + offset)
        .unwrap()
        .to_rfc3339()
}

#[tokio::test(start_paused = true)]
async fn a_session_syncs_at_start_and_then_each_interval_while_locked() {
    let mut agent = Agent::start(World::new(true), Some(TIMING)).await;
    assert_eq!(agent.world.fetches(), 1, "at start");
    let status = agent.status().await;
    assert_eq!(status["state"], "locked");
    assert_eq!(
        status["background_sync"],
        json!({"state": "on", "last_success": stamp(0), "last_failure": null})
    );
    agent.pass(SHORT).await;
    assert_eq!(agent.world.fetches(), 1, "not before the interval");
    agent.pass(MINUTE).await;
    assert_eq!(agent.world.fetches(), 2);
    agent.pass(HOUR).await;
    assert_eq!(agent.world.fetches(), 3);
    assert_eq!(agent.world.saves.load(Ordering::SeqCst), 3);
    agent.finish().await;
}

#[tokio::test(start_paused = true)]
async fn with_no_session_nothing_runs_until_a_sign_in_and_a_sign_out_stops_it() {
    let mut agent = Agent::start(World::new(false), Some(TIMING)).await;
    agent.pass(HOUR * 3).await;
    assert_eq!(agent.world.fetches(), 0);
    assert_eq!(agent.status().await["background_sync"]["state"], "off");

    let account = vectors::pbkdf2();
    let sign_in = json!({"id": 3, "type": "sign-in", "server": "https://vault.example.test",
        "email": account.email, "password": Base64::encode_string(account.password.as_bytes())});
    let answer = agent.client.ask(&sign_in.to_string()).await;
    assert_eq!(answer["ok"]["sync"]["items"], 0, "{answer}");
    assert_eq!(agent.world.fetches(), 1, "the first sync of the sign-in");
    assert_eq!(agent.status().await["background_sync"]["state"], "on");
    agent.pass(HOUR).await;
    assert_eq!(agent.world.fetches(), 2, "the timer of the new session");

    let out = agent.client.ask(r#"{"id":4,"type":"sign-out"}"#).await;
    assert!(out["ok"].is_object(), "{out}");
    agent.pass(HOUR * 3).await;
    assert_eq!(agent.world.fetches(), 2);
    let status = agent.status().await;
    assert_eq!(
        status["background_sync"],
        json!({"state": "off", "last_success": null, "last_failure": null})
    );
    agent.finish().await;
}

#[tokio::test(start_paused = true)]
async fn a_switched_off_timer_never_runs_and_a_command_still_syncs() {
    let mut agent = Agent::start(World::new(true), None).await;
    agent.pass(HOUR * 30).await;
    assert_eq!(agent.world.fetches(), 0, "not even at start");
    assert!(agent.sync_answer().await["ok"].is_object());
    assert_eq!(agent.world.fetches(), 1);
    assert_eq!(agent.status().await["background_sync"]["state"], "off");
    agent.finish().await;
}

#[tokio::test(start_paused = true)]
async fn failures_back_off_keep_the_cache_and_are_reported_until_a_success() {
    let world = World::new(true);
    *world.snapshot.lock().unwrap() = Some(SyncTime::EPOCH);
    world.plan(&[Fetch::Fail(ServerFailure::Unreachable); 3]);
    let mut agent = Agent::start(world, Some(TIMING)).await;
    let status = agent.status().await;
    assert_eq!(
        status["background_sync"]["last_failure"],
        json!({"at": stamp(0), "kind": "server_unreachable"})
    );
    assert_eq!(
        status["last_sync"], "1970-01-01T00:00:00Z",
        "the cache stays"
    );
    assert_eq!(status["background_sync"]["state"], "on");

    for (wait, fetches) in [(MINUTE, 2), (MINUTE * 2, 3), (MINUTE * 4, 4)] {
        agent
            .pass(wait.checked_sub(Duration::from_secs(1)).unwrap())
            .await;
        assert_eq!(agent.world.fetches(), fetches - 1, "not before {wait:?}");
        agent.pass(Duration::from_secs(1)).await;
        assert_eq!(agent.world.fetches(), fetches, "after {wait:?}");
    }
    let status = agent.status().await;
    assert_eq!(status["background_sync"]["last_success"], stamp(420));
    assert_eq!(
        status["background_sync"]["last_failure"]["at"],
        stamp(180),
        "it stays reported after a success"
    );
    agent.pass(SHORT).await;
    assert_eq!(agent.world.fetches(), 4, "a success ends the backoff");
    agent.finish().await;
}

#[tokio::test(start_paused = true)]
async fn hours_offline_do_not_spin() {
    let world = World::new(true);
    world.plan(&[Fetch::Fail(ServerFailure::RateLimited); 100]);
    let agent = Agent::start(world, Some(TIMING)).await;
    for _ in 0..360 {
        agent.pass(MINUTE).await;
    }
    // 1, 2, 4, 8, 16, 32 and then one an hour.
    assert!(agent.world.fetches() <= 12, "{}", agent.world.fetches());
    agent.finish().await;
}

async fn assert_stopped(mut agent: Agent) {
    let fetches = agent.world.fetches();
    let status = agent.status().await;
    assert_eq!(status["background_sync"]["state"], "stopped");
    assert_eq!(
        status["background_sync"]["last_failure"]["kind"],
        "session_expired"
    );
    assert_eq!(
        status["last_sync"], "1970-01-01T00:00:00Z",
        "cache readable"
    );
    agent.pass(HOUR * 48).await;
    assert_eq!(agent.world.fetches(), fetches, "nothing runs any more");
    assert_eq!(
        agent.sync_answer().await["error"]["code"],
        "session_expired"
    );
    agent.finish().await;
}

#[tokio::test(start_paused = true)]
async fn a_rejected_refresh_token_stops_until_the_next_sign_in() {
    let world = World::new(true);
    *world.snapshot.lock().unwrap() = Some(SyncTime::EPOCH);
    world.rejected.store(true, Ordering::SeqCst);
    assert_stopped(Agent::start(world, Some(TIMING)).await).await;
}

#[tokio::test(start_paused = true)]
async fn a_changed_account_key_stops_until_the_next_sign_in() {
    let world = World::new(true);
    *world.snapshot.lock().unwrap() = Some(SyncTime::EPOCH);
    world.plan(&[Fetch::KeyChanged, Fetch::KeyChanged]);
    assert_stopped(Agent::start(world, Some(TIMING)).await).await;
}

#[tokio::test(start_paused = true)]
async fn a_command_joins_the_background_run_in_flight() {
    let world = World::new(true);
    world.hold();
    let mut agent = Agent::start(world, Some(TIMING)).await;
    assert_eq!(agent.world.fetches(), 1);
    agent.client.send(r#"{"id":2,"type":"sync"}"#).await;
    settle().await;
    assert_eq!(agent.world.fetches(), 1, "one run at a time");
    agent.world.release();
    let answer = agent.client.next().await.unwrap();
    assert!(answer["ok"].is_object(), "{answer}");
    assert_eq!(agent.world.fetches(), 1);
    assert_eq!(agent.world.saves.load(Ordering::SeqCst), 1);
    agent.finish().await;
}

#[tokio::test(start_paused = true)]
async fn a_tick_during_a_manual_sync_is_dropped_and_its_success_moves_the_timer() {
    let mut agent = Agent::start(World::new(true), Some(TIMING)).await;
    agent.pass(SHORT).await;
    agent.world.hold();
    agent.client.send(r#"{"id":2,"type":"sync"}"#).await;
    settle().await;
    assert_eq!(agent.world.fetches(), 2);
    agent.pass(MINUTE * 2).await;
    assert_eq!(agent.world.fetches(), 2, "the tick is dropped");
    agent.world.release();
    assert!(agent.client.next().await.unwrap()["ok"].is_object());
    settle().await;
    agent.pass(SHORT).await;
    assert_eq!(
        agent.world.fetches(),
        2,
        "an interval after the manual sync"
    );
    agent.pass(MINUTE).await;
    assert_eq!(agent.world.fetches(), 3);
    agent.finish().await;
}

#[tokio::test(start_paused = true)]
async fn a_failed_manual_sync_that_stood_for_a_tick_starts_the_backoff() {
    let mut agent = Agent::start(World::new(true), Some(TIMING)).await;
    agent.pass(SHORT).await;
    agent.world.hold();
    agent.world.plan(&[Fetch::Fail(ServerFailure::Unreachable)]);
    agent.client.send(r#"{"id":2,"type":"sync"}"#).await;
    settle().await;
    agent.pass(MINUTE * 2).await;
    agent.world.release();
    assert!(agent.client.next().await.unwrap()["error"].is_object());
    settle().await;
    agent.pass(MINUTE).await;
    assert_eq!(agent.world.fetches(), 3);
    let status = agent.status().await;
    assert_eq!(status["background_sync"]["last_failure"], Value::Null);
    agent.finish().await;
}

#[tokio::test(start_paused = true)]
async fn a_sync_that_became_due_across_a_suspend_runs_within_a_minute() {
    let agent = Agent::start(World::new(true), Some(TIMING)).await;
    // Two hours asleep: the wall clock moves, the monotonic one does not.
    agent.world.wall.fetch_add(7200, Ordering::SeqCst);
    advance(MINUTE).await;
    settle().await;
    assert_eq!(agent.world.fetches(), 2);
    agent.finish().await;
}

/// `local-state.md` section 8.2: a profile in the error mode syncs nothing and nothing retries
/// while nobody asks; the request that finds it repaired loads it and starts its background work.
#[tokio::test(start_paused = true)]
async fn an_unsafe_state_syncs_nothing_until_a_request_finds_it_repaired() {
    let world = World::new(true);
    world.unsafe_state.store(true, Ordering::SeqCst);
    let mut agent = Agent::start(world, Some(TIMING)).await;
    agent.pass(HOUR).await;
    assert_eq!(agent.world.fetches(), 0, "no request");
    let refused = agent.client.ask(r#"{"id":1,"type":"status"}"#).await;
    assert_eq!(refused["error"]["code"], "state_unsafe");

    agent.world.unsafe_state.store(false, Ordering::SeqCst);
    agent.pass(HOUR).await;
    assert_eq!(agent.world.fetches(), 0, "nobody asked");
    assert_eq!(agent.status().await["logged_in"], true);
    settle().await;
    assert_eq!(agent.world.fetches(), 1, "the background work started");
    agent.finish().await;
}
