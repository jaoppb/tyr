//! The ports of the agent's server over the adapters, and the glue between contexts that no
//! context owns (`bounded-contexts.md` section 2): the access-token source, the account-key check,
//! the clock and the sign-out cleanup.
//!
//! The test harnesses of `tyr` and `tyr-agent-client` compile this file with `#[path]`, so that
//! their agent in process is wired as the binary wires it (`crate-layout.md` section 4). It names
//! nothing of its own crate and builds from values, never from the environment.

use std::time::{Duration, SystemTime, UNIX_EPOCH};

use tyr_agent_server::{Backend, StampFailure};
use tyr_api::{HttpNotifications, HttpServer, HttpVault, HttpWriter, JsonFolderReader};
use tyr_cipher_json::JsonCipherReader;
use tyr_cipherstring::CipherString;
use tyr_identity::{LocalState, RefreshError, ServerError, StateError, refresh_session};
use tyr_identity_domain::{AccessToken, Account, Session};
use tyr_store::{RandomDeviceIds, StateDir, StateLocker};
use tyr_vault::{AccessTokenSource, AccountKeyCheck, Clock, ServerFailure, StoreError, TokenError};
use tyr_vault_domain::SyncTime;

/// The adapters of the agent over one state directory, which may be unusable: every request that
/// needs it then answers why.
pub struct Wiring {
    state_dir: Result<StateDir, StateError>,
    lock_wait: Duration,
    /// The one profile this wiring reaches; `None` in the one agent, which reaches every profile.
    own: Option<String>,
}

impl Wiring {
    /// The wiring over `state_dir`, a sync or a write waiting at most `lock_wait` for its turn.
    #[must_use]
    pub const fn new(state_dir: Result<StateDir, StateError>, lock_wait: Duration) -> Self {
        Self {
            state_dir,
            lock_wait,
            own: None,
        }
    }

    /// The wiring of a worker: `profiles/<profile>/` only, `default` included. It lists no
    /// profile, opens no other name and gives no `lock` (`ipc-contract.md` section 11).
    #[allow(dead_code, reason = "only the worker is confined to one profile")]
    #[must_use]
    pub fn confined(
        state_dir: Result<StateDir, StateError>,
        lock_wait: Duration,
        profile: &str,
    ) -> Self {
        Self {
            own: Some(profile.to_owned()),
            ..Self::new(state_dir, lock_wait)
        }
    }

    fn dir(&self) -> Result<StateDir, StateError> {
        self.state_dir.clone()
    }

    fn of(&self, profile: &str) -> Result<StateDir, StateError> {
        match &self.own {
            None => Ok(self.dir()?.profile(profile)),
            Some(own) if own == profile => Ok(self.dir()?.in_profiles(own)),
            Some(_) => Err(StateError::Unreadable),
        }
    }
}

const fn store_error(error: StateError) -> StoreError {
    match error {
        StateError::Unsafe => StoreError::Unsafe,
        StateError::Unreadable => StoreError::Unreadable,
        StateError::Io => StoreError::Io,
    }
}

const fn failure(error: ServerError) -> ServerFailure {
    match error {
        ServerError::RateLimited => ServerFailure::RateLimited,
        ServerError::Unreachable => ServerFailure::Unreachable,
        ServerError::Certificate => ServerFailure::Certificate,
        ServerError::Rejected | ServerError::ClientVersionRefused | ServerError::NotUnderstood => {
            ServerFailure::NotUnderstood
        }
    }
}

/// The access token for the vault, over Identity's `refresh_session`: a refresh rotates the stored
/// refresh token. The server keeps the token in memory and lets one refresh run at a time
/// (`local-state.md` section 6.6).
pub struct Tokens<S> {
    state: S,
    server: HttpServer,
}

impl<S: LocalState> Tokens<S> {
    fn refresh(&mut self) -> Result<AccessToken, TokenError> {
        refresh_session(&mut self.state, &mut self.server).map_err(|error| match error {
            RefreshError::NotSignedIn => TokenError::NotSignedIn,
            RefreshError::SessionExpired => TokenError::SessionExpired,
            RefreshError::Server(error) => TokenError::Server(failure(error)),
            RefreshError::State(error) => TokenError::State(store_error(error)),
        })
    }
}

impl<S: LocalState> AccessTokenSource for Tokens<S> {
    type Token = AccessToken;

    fn current(&mut self) -> Result<AccessToken, TokenError> {
        self.refresh()
    }

    fn renew(&mut self) -> Result<AccessToken, TokenError> {
        self.refresh()
    }
}

/// The server's account key must be the session's protected key, compared as wire text.
pub struct SessionKey(String);

impl AccountKeyCheck for SessionKey {
    fn is_current(&self, server_key: Option<&CipherString>) -> Result<bool, StoreError> {
        Ok(server_key.is_some_and(|key| key.to_wire() == self.0))
    }
}

/// The system clock, in whole seconds.
pub struct SystemClock;

impl Clock for SystemClock {
    fn now(&self) -> SyncTime {
        let secs = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |elapsed| elapsed.as_secs());
        // A clock past the year 9999 has no use here: it reads as the epoch, never as an error.
        // arch-lint: allow(no-silent-result-drop)
        SyncTime::from_unix_secs(secs).unwrap_or(SyncTime::EPOCH)
    }
}

impl Backend for Wiring {
    type State = StateDir;
    type Lock = StateLocker;
    type Server = HttpServer;
    type Devices = RandomDeviceIds;
    type Tokens<S: LocalState> = Tokens<S>;
    type Vault = HttpVault;
    type Writer = HttpWriter;
    type Notifications = HttpNotifications;
    type KeyCheck = SessionKey;
    type Reader = JsonCipherReader;
    type Folders = JsonFolderReader;
    type Snapshots = StateDir;
    type Clock = SystemClock;

    fn profile_names(&self) -> Result<Vec<String>, StateError> {
        if self.own.is_some() {
            return Ok(Vec::new());
        }
        self.dir()?.profile_names()
    }

    fn create_profile(&self, profile: &str) -> Result<(), StateError> {
        self.of(profile)?.create()
    }

    fn state(&self, profile: &str) -> Result<StateDir, StateError> {
        self.of(profile)
    }

    fn lock(&self) -> Result<StateLocker, StateError> {
        // The supervisor of a worker holds it.
        if self.own.is_some() {
            return Err(StateError::Unreadable);
        }
        // One try, held until the agent exits.
        Ok(StateLocker::new(self.dir()?, Duration::ZERO))
    }

    fn sweep(&self, profile: &str) -> Result<(), StateError> {
        self.of(profile)?.sweep()
    }

    fn queue_wait(&self) -> Duration {
        self.lock_wait
    }

    fn server(&self) -> HttpServer {
        HttpServer::new()
    }

    fn devices(&self) -> RandomDeviceIds {
        RandomDeviceIds
    }

    fn tokens<S: LocalState>(&self, state: S) -> Tokens<S> {
        Tokens {
            state,
            server: HttpServer::new(),
        }
    }

    fn notifications(&self, account: &Account) -> HttpNotifications {
        HttpNotifications::new(
            account.server.clone(),
            account.ca_file.clone(),
            account.device_id.clone(),
        )
    }

    fn vault_server(&self, account: &Account) -> HttpVault {
        HttpVault::new(account.server.clone(), account.ca_file.clone())
    }

    fn writer(&self, account: &Account) -> HttpWriter {
        HttpWriter::new(account.server.clone(), account.ca_file.clone())
    }

    fn key_check(&self, session: &Session) -> SessionKey {
        SessionKey(session.protected_key.to_wire())
    }

    fn reader(&self) -> JsonCipherReader {
        JsonCipherReader
    }

    fn folders(&self) -> JsonFolderReader {
        JsonFolderReader
    }

    fn snapshots(&self, profile: &str) -> Result<StateDir, StateError> {
        self.of(profile)
    }

    fn clock(&self) -> SystemClock {
        SystemClock
    }

    fn random_bytes(&self) -> Result<[u8; 16], StampFailure> {
        let mut bytes = [0; 16];
        tyr_random::fill(&mut bytes).map_err(|_| StampFailure)?;
        Ok(bytes)
    }
}
