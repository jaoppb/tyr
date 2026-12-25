//! A scripted world per profile: its files, its server and its notification channel, behind the
//! ports of the agent. Used with tokio's paused clock.

#![allow(dead_code, reason = "each test file uses a different part")]

use std::collections::{BTreeMap, VecDeque};
use std::future::Future;
use std::panic::{AssertUnwindSafe, catch_unwind, resume_unwind};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::mpsc::{Receiver, Sender, channel};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use tokio::sync::oneshot;
use tyr_agent_server::{Backend, StampFailure};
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
    ServerFailure, SnapshotStore, StoreError, TokenError, VaultServer,
};
use tyr_vault::{
    Applied, CipherAnswers, CipherEditor, CipherIds, CipherTargets, CipherUpdate, Closer,
    ConnectError, FolderReader, NotificationConnection, NotificationSource, Signal, StoredUri,
    TargetFacts, WriteFailure, WriteRequest, WriteServer,
};
use tyr_vault_domain::{Folder, ItemId, RawCipher, Snapshot, SyncTime};

use crate::common::vectors;

/// The bound of every wait, in real time: only a bug reaches it.
pub const LIMIT: Duration = Duration::from_secs(60);
pub const START: u64 = 1_768_473_000;

/// What one fetch does.
#[derive(Clone, Copy)]
pub enum Fetch {
    Ok,
    Fail(ServerFailure),
    /// The account key is no longer the session's.
    KeyChanged,
}

/// What the agent sees of one profile: its files and its server.
#[derive(Default)]
pub struct World {
    /// The host of the profile's server, which tells the worlds apart.
    pub host: String,
    pub wall: AtomicU64,
    pub session: Mutex<bool>,
    pub account: Mutex<bool>,
    pub plan: Mutex<VecDeque<Fetch>>,
    /// Every refresh is rejected.
    pub rejected: AtomicBool,
    pub refreshes: AtomicUsize,
    /// The next refresh waits for this.
    pub gate: Mutex<Option<Receiver<()>>>,
    pub fetches: AtomicUsize,
    pub saves: AtomicUsize,
    pub snapshot: Mutex<Option<SyncTime>>,
    pub unsafe_state: AtomicBool,
    /// What the next connections answer; an empty plan connects.
    pub refusals: Mutex<VecDeque<ConnectError>>,
    pub connects: AtomicUsize,
    pub closed: AtomicUsize,
    /// Says something over the open connection.
    pub speaking: Mutex<Option<Sender<Signal>>>,
}

impl World {
    pub fn new(signed_in: bool) -> Arc<Self> {
        Self::named("vault", signed_in)
    }

    pub fn named(name: &str, signed_in: bool) -> Arc<Self> {
        let world = Self {
            host: format!("https://{name}.example.test"),
            ..Self::default()
        };
        world.wall.store(START, Ordering::SeqCst);
        *world.session.lock().unwrap() = signed_in;
        *world.account.lock().unwrap() = signed_in;
        Arc::new(world)
    }

    pub fn fetches(&self) -> usize {
        self.fetches.load(Ordering::SeqCst)
    }

    pub fn connects(&self) -> usize {
        self.connects.load(Ordering::SeqCst)
    }

    pub fn say(&self, signal: Signal) {
        let speaking = self.speaking.lock().unwrap();
        speaking.as_ref().expect("connected").send(signal).unwrap();
    }

    pub fn plan(&self, fetches: &[Fetch]) {
        self.plan.lock().unwrap().extend(fetches);
    }

    pub fn check(&self) -> Result<(), StateError> {
        if self.unsafe_state.load(Ordering::SeqCst) {
            Err(StateError::Unsafe)
        } else {
            Ok(())
        }
    }
}

pub fn protected_key() -> ProtectedUserKey {
    vectors::pbkdf2().protected_key.parse().unwrap()
}

pub struct State(Arc<World>);

impl LocalState for State {
    fn load_account(&self) -> Result<Option<Account>, StateError> {
        self.0.check()?;
        Ok(self.0.account.lock().unwrap().then(|| Account {
            server: ServerUrl::parse(&self.0.host).unwrap(),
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

pub struct Lock;

impl StateLock for Lock {
    type Guard = ();
    fn acquire(&self) -> Result<(), LockError> {
        Ok(())
    }
}

pub struct Server;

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

pub struct Devices;

impl DeviceIds for Devices {
    fn generate(&mut self) -> Result<DeviceId, StateError> {
        Ok(DeviceId::parse("0a1b2c3d-0000-4000-8000-0123456789ab").unwrap())
    }
}

pub struct Tokens(Arc<World>);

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
pub struct Vault(Arc<World>);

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

pub struct KeyCheck;

impl AccountKeyCheck for KeyCheck {
    fn is_current(&self, server_key: Option<&CipherString>) -> Result<bool, StoreError> {
        Ok(server_key.is_some())
    }
}

pub struct Reader;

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

pub struct Cache(Arc<World>);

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

pub struct Wall(Arc<World>);

impl Clock for Wall {
    fn now(&self) -> SyncTime {
        SyncTime::from_unix_secs(self.0.wall.load(Ordering::SeqCst)).unwrap()
    }
}

pub struct Source(Arc<World>);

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

pub struct Open {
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

/// The backend over the worlds of the profiles.
pub struct Scripted {
    /// By profile name; `default` is one of them.
    pub worlds: BTreeMap<String, Arc<World>>,
    /// `profiles` cannot be used.
    pub profiles_unsafe: Arc<AtomicBool>,
}

impl Scripted {
    /// Only `default`, over `world`.
    pub fn new(world: Arc<World>) -> Self {
        Self::of([("default", world)])
    }

    pub fn of<const N: usize>(worlds: [(&str, Arc<World>); N]) -> Self {
        Self {
            worlds: worlds
                .into_iter()
                .map(|(name, world)| (name.to_owned(), world))
                .collect(),
            profiles_unsafe: Arc::default(),
        }
    }

    /// The world of a name, a fresh signed-out one for a name with none.
    fn world(&self, name: &str) -> Arc<World> {
        self.worlds
            .get(name)
            .map_or_else(|| World::named(name, false), Arc::clone)
    }

    fn at(&self, server: &str) -> Arc<World> {
        self.worlds
            .values()
            .find(|world| world.host == server)
            .map_or_else(|| World::new(false), Arc::clone)
    }
}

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

    fn profile_names(&self) -> Result<Vec<String>, StateError> {
        if self.profiles_unsafe.load(Ordering::SeqCst) {
            return Err(StateError::Unsafe);
        }
        Ok(self
            .worlds
            .iter()
            .filter(|(name, world)| *name != "default" && *world.account.lock().unwrap())
            .map(|(name, _)| name.clone())
            .collect())
    }
    fn create_profile(&self, _: &str) -> Result<(), StateError> {
        Ok(())
    }
    fn state(&self, profile: &str) -> Result<State, StateError> {
        let world = self.world(profile);
        world.check()?;
        Ok(State(world))
    }
    fn lock(&self) -> Result<Lock, StateError> {
        Ok(Lock)
    }
    fn sweep(&self, _: &str) -> Result<(), StateError> {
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
    fn tokens<S: LocalState>(&self, state: S) -> Tokens {
        let host = state
            .load_account()
            .ok()
            .flatten()
            .map(|account| account.server.as_str().to_owned());
        Tokens(self.at(host.as_deref().unwrap_or_default()))
    }
    fn notifications(&self, account: &Account) -> Source {
        Source(self.at(account.server.as_str()))
    }
    fn vault_server(&self, account: &Account) -> Vault {
        Vault(self.at(account.server.as_str()))
    }
    fn writer(&self, account: &Account) -> Vault {
        Vault(self.at(account.server.as_str()))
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
    fn snapshots(&self, profile: &str) -> Result<Cache, StateError> {
        let world = self.world(profile);
        world.check()?;
        Ok(Cache(world))
    }
    fn clock(&self) -> Wall {
        // The wall clock is one: that of `default`.
        Wall(self.world("default"))
    }
    fn random_bytes(&self) -> Result<[u8; 16], StampFailure> {
        // Distinct values, as a real source gives, with a jitter draw of zero in the first four.
        static DRAWN: AtomicU64 = AtomicU64::new(0);
        let mut bytes = [0; 16];
        bytes[8..].copy_from_slice(&DRAWN.fetch_add(1, Ordering::SeqCst).to_le_bytes());
        Ok(bytes)
    }
}

/// Run a test on a paused clock. A thread of the agent that never ends does not keep a failed
/// test running.
pub fn paused(test: impl Future<Output = ()>) {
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
pub async fn bounded<T>(future: impl Future<Output = T>) -> T {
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
