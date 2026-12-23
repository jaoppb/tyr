//! A backend with an account in memory and no server: the ports of the requests that these tests
//! drive. The requests that use the network are tested with the real adapters in `tyr-cli`.

use std::sync::{Arc, Mutex};

use tyr_agent_server::{Backend, StampFailure};
use tyr_cipherstring::CipherString;
use tyr_identity::{
    DeviceIds, Endpoint, GrantOutcome, LocalState, LockError, ServerAccess, ServerError,
    SignOutCleanup, StateError, StateLock,
};
use tyr_identity_domain::{
    AccessToken, Account, CaFile, DeviceId, Email, Kdf, MasterPasswordHash, RefreshToken, Session,
    TotpCode,
};
use tyr_vault::{
    AccessTokenSource, AccountKeyCheck, CipherRead, CipherReader, Clock, FetchError, Fetched,
    ServerFailure, SnapshotStore, StoreError, TokenError, VaultServer,
};
use tyr_vault_domain::{Folder, LoginItem, RawCipher, Snapshot, SyncTime};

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

impl SignOutCleanup for Empty {
    fn forget(&mut self) -> Result<(), StateError> {
        Ok(())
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
    type Cleanup = Empty;
    type Tokens = Empty;
    type Vault = NoServer;
    type KeyCheck = Empty;
    type Reader = Cached;
    type Snapshots = Cached;
    type Clock = Empty;

    fn state(&self) -> Result<Held, StateError> {
        Ok(Held(Arc::clone(&self.0)))
    }
    fn lock(&self) -> Result<Free, StateError> {
        Ok(Free)
    }
    fn server(&self) -> NoServer {
        NoServer
    }
    fn devices(&self) -> Empty {
        Empty
    }
    fn cleanup(&self) -> Result<Empty, StateError> {
        Ok(Empty)
    }
    fn tokens(&self, _: Option<AccessToken>) -> Result<Empty, StateError> {
        Ok(Empty)
    }
    fn vault_server(&self, _: &Account) -> NoServer {
        NoServer
    }
    fn key_check(&self, _: &Session) -> Empty {
        Empty
    }
    fn reader(&self) -> Cached {
        Cached(Arc::clone(&self.1))
    }
    fn snapshots(&self) -> Result<Cached, StateError> {
        Ok(Cached(Arc::clone(&self.1)))
    }
    fn clock(&self) -> Empty {
        Empty
    }
    fn random_bytes(&self) -> Result<[u8; 16], StampFailure> {
        Ok([7; 16])
    }
}
