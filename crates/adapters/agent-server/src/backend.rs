//! The ports the binary supplies to the server. The server calls the use cases itself: this trait
//! hands out ports, it does not hide a use case (`crate-layout.md` section 4).

use tyr_identity::{DeviceIds, LocalState, ServerAccess, SignOutCleanup, StateError, StateLock};
use tyr_identity_domain::{AccessToken, Account, Session};
use tyr_vault::{
    AccessTokenSource, AccountKeyCheck, CipherReader, Clock, SnapshotStore, VaultServer,
};

/// The random source could not supply bytes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StampFailure;

/// What the composition root wires. Everything that touches the state directory answers its
/// [`StateError`]: the directory may be unusable, and the request then says so.
pub trait Backend: Send + Sync + 'static {
    /// The account and the session on disk.
    type State: LocalState;
    /// The state lock.
    type Lock: StateLock<Guard: Send>;
    /// The server, for sign-in and token refresh.
    type Server: ServerAccess;
    /// New device identifiers.
    type Devices: DeviceIds;
    /// What a sign-out forgets besides the session.
    type Cleanup: SignOutCleanup;
    /// The access token of a sync.
    type Tokens: AccessTokenSource<Token = AccessToken>;
    /// The server, for the vault of one account.
    type Vault: VaultServer<AccessToken>;
    /// Whether the server's account key is the session's.
    type KeyCheck: AccountKeyCheck;
    /// Reads a stored cipher object.
    type Reader: CipherReader;
    /// Where the cache is kept.
    type Snapshots: SnapshotStore;
    /// The time of a sync.
    type Clock: Clock;

    /// The state.
    ///
    /// # Errors
    ///
    /// [`StateError`] when the directory cannot be used.
    fn state(&self) -> Result<Self::State, StateError>;

    /// The state lock.
    ///
    /// # Errors
    ///
    /// [`StateError`] when the directory cannot be used.
    fn lock(&self) -> Result<Self::Lock, StateError>;

    /// The server client of Identity.
    fn server(&self) -> Self::Server;

    /// The device identifiers.
    fn devices(&self) -> Self::Devices;

    /// What a sign-out forgets besides the session.
    ///
    /// # Errors
    ///
    /// [`StateError`] when the directory cannot be used.
    fn cleanup(&self) -> Result<Self::Cleanup, StateError>;

    /// A token source that holds `held`, or none.
    ///
    /// # Errors
    ///
    /// [`StateError`] when the directory cannot be used.
    fn tokens(&self, held: Option<AccessToken>) -> Result<Self::Tokens, StateError>;

    /// The vault of `account`.
    fn vault_server(&self, account: &Account) -> Self::Vault;

    /// The account-key check of `session`.
    fn key_check(&self, session: &Session) -> Self::KeyCheck;

    /// The cipher reader.
    fn reader(&self) -> Self::Reader;

    /// The cache.
    ///
    /// # Errors
    ///
    /// [`StateError`] when the directory cannot be used.
    fn snapshots(&self) -> Result<Self::Snapshots, StateError>;

    /// The clock of the sync.
    fn clock(&self) -> Self::Clock;

    /// 16 random bytes, for an account stamp and for the jitter of the timer.
    ///
    /// # Errors
    ///
    /// [`StampFailure`] when the source cannot supply them.
    fn random_bytes(&self) -> Result<[u8; 16], StampFailure>;
}
