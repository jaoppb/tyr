//! The ports the binary supplies to the server. The server calls the use cases itself: this trait
//! hands out ports, it does not hide a use case (`crate-layout.md` section 4).

use std::time::Duration;

use tyr_identity::{DeviceIds, LocalState, ServerAccess, StateError, StateLock};
use tyr_identity_domain::{AccessToken, Account, Session};
use tyr_vault::{
    AccessTokenSource, AccountKeyCheck, CipherAnswers, CipherEditor, CipherIds, CipherReader,
    CipherTargets, Clock, FolderReader, NotificationSource, SnapshotStore, VaultServer,
    WriteServer,
};

/// The random source could not supply bytes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StampFailure;

/// What the composition root wires. Everything that touches the state directory answers its
/// [`StateError`]: the directory may be unusable, and the request then says so.
pub trait Backend: Send + Sync + 'static {
    /// The account and the session on disk.
    type State: LocalState;
    /// The `flock` on the state directory, acquired without waiting.
    type Lock: StateLock<Guard: Send + 'static>;
    /// The server, for sign-in and token refresh.
    type Server: ServerAccess;
    /// New device identifiers.
    type Devices: DeviceIds;
    /// The refresh of the access token through `S`: every call of it asks the server.
    type Tokens<S: LocalState>: AccessTokenSource<Token = AccessToken>;
    /// The server, for the vault of one account.
    type Vault: VaultServer<AccessToken>;
    /// The server, for the writes of one account.
    type Writer: WriteServer<AccessToken>;
    /// The server's notification channel, for one account.
    type Notifications: NotificationSource<AccessToken>;
    /// Whether the server's account key is the session's.
    type KeyCheck: AccountKeyCheck;
    /// Reads and edits a stored cipher object, and a server's answer to a write.
    type Reader: CipherReader + CipherEditor + CipherAnswers + CipherIds + CipherTargets;
    /// Reads a folder of a server's answer.
    type Folders: FolderReader;
    /// Where the cache is kept.
    type Snapshots: SnapshotStore;
    /// The time of a sync.
    type Clock: Clock;

    /// The names of the directories of named profiles.
    ///
    /// # Errors
    ///
    /// [`StateError`] when they cannot be listed.
    fn profile_names(&self) -> Result<Vec<String>, StateError>;

    /// Create the directory of a profile that a sign-in was admitted to create.
    ///
    /// # Errors
    ///
    /// [`StateError`] when it cannot be created.
    fn create_profile(&self, profile: &str) -> Result<(), StateError>;

    /// The state of a profile.
    ///
    /// # Errors
    ///
    /// [`StateError`] when the directory cannot be used.
    fn state(&self, profile: &str) -> Result<Self::State, StateError>;

    /// The `flock`.
    ///
    /// # Errors
    ///
    /// [`StateError`] when the directory cannot be used.
    fn lock(&self) -> Result<Self::Lock, StateError>;

    /// Remove the temporary files a killed process left.
    ///
    /// # Errors
    ///
    /// [`StateError`] when the directory cannot be used.
    fn sweep(&self, profile: &str) -> Result<(), StateError>;

    /// How long a sync or a write waits for its turn (`local-state.md` section 6.4).
    fn queue_wait(&self) -> Duration;

    /// The server client of Identity.
    fn server(&self) -> Self::Server;

    /// The device identifiers.
    fn devices(&self) -> Self::Devices;

    /// The token refresh over `state`.
    fn tokens<S: LocalState>(&self, state: S) -> Self::Tokens<S>;

    /// The notification channel of `account`.
    fn notifications(&self, account: &Account) -> Self::Notifications;

    /// The vault of `account`.
    fn vault_server(&self, account: &Account) -> Self::Vault;

    /// The write server of `account`.
    fn writer(&self, account: &Account) -> Self::Writer;

    /// The account-key check of `session`.
    fn key_check(&self, session: &Session) -> Self::KeyCheck;

    /// The cipher reader.
    fn reader(&self) -> Self::Reader;

    /// The folder reader.
    fn folders(&self) -> Self::Folders;

    /// The cache of a profile.
    ///
    /// # Errors
    ///
    /// [`StateError`] when the directory cannot be used.
    fn snapshots(&self, profile: &str) -> Result<Self::Snapshots, StateError>;

    /// The clock of the sync.
    fn clock(&self) -> Self::Clock;

    /// 16 random bytes, for an account stamp and for the jitter of the timer.
    ///
    /// # Errors
    ///
    /// [`StampFailure`] when the source cannot supply them.
    fn random_bytes(&self) -> Result<[u8; 16], StampFailure>;
}
