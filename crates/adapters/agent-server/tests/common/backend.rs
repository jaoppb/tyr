//! A backend with an account in memory and no server: the ports of the requests that these tests
//! drive. The requests that use the network are tested with the real adapters in `tyr-cli`.

use std::sync::{Arc, Mutex};
use std::time::Duration;

use tyr_agent_server::{Backend, StampFailure};
use tyr_cipherstring::CipherString;
use tyr_identity::{
    DeviceIds, Endpoint, GrantOutcome, LocalState, LockError, ServerAccess, ServerError,
    StateError, StateLock,
};
use tyr_identity_domain::{
    AccessToken, Account, CaFile, DeviceId, Email, Kdf, MasterPasswordHash, RefreshToken, Session,
    TotpCode,
};
use tyr_vault::{
    AccessTokenSource, AccountKeyCheck, Applied, CipherAnswers, CipherEditor, CipherIds,
    CipherRead, CipherReader, CipherTargets, CipherUpdate, Clock, Closer, ConnectError, FetchError,
    Fetched, FolderReader, NotificationConnection, NotificationSource, ServerFailure, Signal,
    SnapshotStore, StoreError, StoredUri, TargetFacts, TokenError, VaultServer, WriteFailure,
    WriteRequest, WriteServer,
};
use tyr_vault_domain::{Folder, ItemId, LoginItem, RawCipher, Snapshot, SyncTime};

/// The account and the session the agent finds, shared with the test.
pub type Store = Arc<Mutex<Option<(Account, Session)>>>;

/// The cache the agent finds: `None` while the vault was never synced.
pub type Vault = Arc<Mutex<Option<(Vec<Folder>, Vec<LoginItem>)>>>;

/// The fake backend.
pub struct Nothing(pub Store, pub Vault);

/// The cache and the reader of it: a stored cipher is the index of its item.
pub struct Cached(Vault);

pub struct Held(Store);

pub struct Empty;

impl LocalState for Held {
    fn load_account(&self) -> Result<Option<Account>, StateError> {
        Ok(self.0.lock().unwrap().as_ref().map(|held| held.0.clone()))
    }
    fn load_session(&self) -> Result<Option<Session>, StateError> {
        Ok(self.0.lock().unwrap().as_ref().map(|held| Session {
            refresh_token: RefreshToken::new(held.1.refresh_token.expose_str().to_owned()),
            kdf: held.1.kdf,
            protected_key: held.1.protected_key.clone(),
        }))
    }
    fn save_account(&mut self, _: &Account) -> Result<(), StateError> {
        Err(StateError::Io)
    }
    fn save_session(&mut self, _: &Session) -> Result<(), StateError> {
        Err(StateError::Io)
    }
    fn delete_session(&mut self) -> Result<(), StateError> {
        Err(StateError::Io)
    }
}

pub struct Free;

impl StateLock for Free {
    type Guard = ();
    fn acquire(&self) -> Result<(), LockError> {
        Ok(())
    }
}

pub struct NoServer;

impl ServerAccess for NoServer {
    fn ca_file_usable(&self, _: &CaFile) -> bool {
        false
    }
    fn prelogin(&mut self, _: &Endpoint<'_>, _: &Email) -> Result<Kdf, ServerError> {
        Err(ServerError::Unreachable)
    }
    fn password_grant(
        &mut self,
        _: &Endpoint<'_>,
        _: &Email,
        _: &MasterPasswordHash,
        _: &DeviceId,
        _: Option<&TotpCode>,
    ) -> Result<GrantOutcome, ServerError> {
        Err(ServerError::Unreachable)
    }
    fn refresh(
        &mut self,
        _: &Endpoint<'_>,
        _: &RefreshToken,
    ) -> Result<(AccessToken, RefreshToken), ServerError> {
        Err(ServerError::Unreachable)
    }
}

impl DeviceIds for Empty {
    fn generate(&mut self) -> Result<DeviceId, StateError> {
        Err(StateError::Io)
    }
}

impl AccessTokenSource for Empty {
    type Token = AccessToken;
    fn current(&mut self) -> Result<AccessToken, TokenError> {
        Err(TokenError::NotSignedIn)
    }
    fn renew(&mut self) -> Result<AccessToken, TokenError> {
        Err(TokenError::NotSignedIn)
    }
}

impl VaultServer<AccessToken> for NoServer {
    fn fetch(&mut self, _: &AccessToken) -> Result<Fetched, FetchError> {
        Err(FetchError::Failure(ServerFailure::Unreachable))
    }
}

impl AccountKeyCheck for Empty {
    fn is_current(&self, _: Option<&CipherString>) -> Result<bool, StoreError> {
        Ok(false)
    }
}

/// A channel that is never had.
pub struct NoChannel;

impl NotificationSource<AccessToken> for NoChannel {
    type Connection = Self;
    fn connect(&self, _: &AccessToken) -> Result<Self, ConnectError> {
        Err(ConnectError::Unavailable)
    }
}

impl NotificationConnection for NoChannel {
    fn next(&mut self) -> Signal {
        Signal::Dropped
    }
    fn closer(&self) -> Closer {
        Box::new(|| {})
    }
}

impl CipherReader for Cached {
    fn read(&self, cipher: &RawCipher) -> CipherRead {
        let index: usize = cipher.as_str().parse().unwrap();
        CipherRead::Login(self.0.lock().unwrap().as_ref().unwrap().1[index].clone())
    }
}

impl SnapshotStore for Cached {
    fn load(&self) -> Result<Option<Snapshot>, StoreError> {
        Ok(self
            .0
            .lock()
            .unwrap()
            .as_ref()
            .map(|(folders, items)| Snapshot {
                synced_at: SyncTime::EPOCH,
                user_id: None,
                folders: folders.clone(),
                ciphers: (0..items.len())
                    .map(|index| RawCipher::new(index.to_string()))
                    .collect(),
            }))
    }
    fn save(&mut self, _: &Snapshot) -> Result<(), StoreError> {
        Err(StoreError::Io)
    }
    fn delete(&mut self) -> Result<(), StoreError> {
        Ok(())
    }
}

impl WriteServer<AccessToken> for NoServer {
    fn send(&mut self, _: &AccessToken, _: &WriteRequest) -> Result<Applied, WriteFailure> {
        Err(WriteFailure::Unreachable)
    }
}

impl CipherIds for Cached {
    fn id(&self, _: &RawCipher) -> Option<ItemId> {
        None
    }
}

impl CipherTargets for Cached {
    fn facts(&self, _: &RawCipher) -> Option<TargetFacts> {
        None
    }
}

impl CipherEditor for Cached {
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

impl CipherAnswers for Cached {
    fn cipher(&self, _: &[u8]) -> Option<(ItemId, RawCipher)> {
        None
    }
}

impl FolderReader for Empty {
    fn folder(&self, _: &[u8]) -> Option<Folder> {
        None
    }
}

impl Clock for Empty {
    fn now(&self) -> SyncTime {
        SyncTime::EPOCH
    }
}

impl Backend for Nothing {
    type State = Held;
    type Lock = Free;
    type Server = NoServer;
    type Devices = Empty;
    type Tokens<S: LocalState> = Empty;
    type Vault = NoServer;
    type Writer = NoServer;
    type Notifications = NoChannel;
    type KeyCheck = Empty;
    type Reader = Cached;
    type Folders = Empty;
    type Snapshots = Cached;
    type Clock = Empty;

    fn profile_names(&self) -> Result<Vec<String>, StateError> {
        Ok(Vec::new())
    }
    fn create_profile(&self, _: &str) -> Result<(), StateError> {
        Ok(())
    }
    fn state(&self, _: &str) -> Result<Held, StateError> {
        Ok(Held(Arc::clone(&self.0)))
    }
    fn lock(&self) -> Result<Free, StateError> {
        Ok(Free)
    }
    fn sweep(&self, _: &str) -> Result<(), StateError> {
        Ok(())
    }
    fn queue_wait(&self) -> Duration {
        Duration::from_secs(45)
    }
    fn server(&self) -> NoServer {
        NoServer
    }
    fn devices(&self) -> Empty {
        Empty
    }
    fn tokens<S: LocalState>(&self, _: S) -> Empty {
        Empty
    }
    fn notifications(&self, _: &Account) -> NoChannel {
        NoChannel
    }
    fn vault_server(&self, _: &Account) -> NoServer {
        NoServer
    }
    fn writer(&self, _: &Account) -> NoServer {
        NoServer
    }
    fn key_check(&self, _: &Session) -> Empty {
        Empty
    }
    fn reader(&self) -> Cached {
        Cached(Arc::clone(&self.1))
    }
    fn folders(&self) -> Empty {
        Empty
    }
    fn snapshots(&self, _: &str) -> Result<Cached, StateError> {
        Ok(Cached(Arc::clone(&self.1)))
    }
    fn clock(&self) -> Empty {
        Empty
    }
    fn random_bytes(&self) -> Result<[u8; 16], StampFailure> {
        Ok([7; 16])
    }
}
