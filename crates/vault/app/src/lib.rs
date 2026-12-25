//! Vault use cases and ports: sync the vault into the encrypted cache, list its items and
//! folders, select one item and read it or its TOTP code.
//!
//! Pure: no I/O. Every port is a blocking trait; the adapters (`tyr-api`, `tyr-store`) and the
//! composition root implement them. Vault names no Identity type: the access token is an opaque
//! associated type. No error carries data (`TM-LEAK-1`, `TM-LEAK-2`).

mod cache;
mod cipher;
mod decrypt;
mod encrypt;
mod folder;
mod get;
mod item_create;
mod item_delete;
mod item_edit;
mod item_repair;
mod list;
mod notify;
mod resolve;
mod schedule;
mod select;
mod totp;
mod uri;
mod uri_checksum;
mod write;
mod write_target;

pub use cache::{CipherIds, put_cipher, put_folder, remove_cipher, remove_folder};
pub use cipher::{CipherRead, CipherReader, Derived, NotUnderstood, derive_lenient, derive_strict};
pub use decrypt::{BlobRequest, DecryptError, DecryptGroup, Decryptor, FieldError, OpenedBlob};
pub use encrypt::{
    EncryptError, EncryptField, EncryptFieldError, EncryptGroup, EncryptKey, EncryptedGroup,
    Encryptor, FieldKind,
};
pub use folder::{
    After, Changed, Created, FolderError, FolderReader, FolderSelectError, SelectedWriteError,
    create_folder, create_request, delete_folder, delete_request, folder_body, folder_by_id,
    name_is_taken, rename_folder, rename_request, select_folder,
};
pub use get::{Field, GetError, ItemDetail, Want, get_item};
pub use item_create::{CipherAnswers, CreateError, CreatedItem, NewItem, NewUri, create_item};
pub use item_delete::{purge_item, restore_item, trash_item};
pub use item_edit::{
    Change, CipherEditor, CipherUpdate, EditError, EditedItem, ItemEdit, edit_item,
};
pub use item_repair::{Repair, RepairOutcome, RepairedItem, repair_items};
pub use list::{
    FolderList, FolderSummary, ItemFilter, ItemList, ItemSummary, ListError, LoadError,
    list_folders, list_items, load_view,
};
pub use notify::{Closer, ConnectError, NotificationConnection, NotificationSource, Signal};
pub use resolve::{
    Target, TargetError, delete_needs_key, delete_target, edit_target, restore_target,
};
pub use schedule::{
    Backoff, NotificationTiming, SyncSchedule, SyncTiming, WALL_CHECK, is_due, jittered,
};
pub use select::{
    Candidates, Matched, SelectError, Selection, Selector, find_candidates, select_all, select_id,
    select_item,
};
pub use totp::{CodeError, CodeSource, TotpCode, TotpError, TotpSecret, item_totp};
pub use uri::{DefaultMatch, MatchError, UriAnswer, UriGroup, UriMatcher, UriTarget};
pub use uri_checksum::{StoredChecksum, StoredUri};
pub use write::{Applied, Method, WriteError, WriteFailure, WriteRequest, WriteServer, send_write};
pub use write_target::{
    CipherFormat, CipherTargets, TargetFacts, WriteRefusal, WriteTarget, write_target,
};

use thiserror::Error;
use tyr_cipherstring::CipherString;
use tyr_vault_domain::{Folder, RawCipher, Snapshot, SyncTime, UserId};

/// Why a server call failed, classified by status and structure, never by message text.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
pub enum ServerFailure {
    /// The server answered `429`.
    #[error("the server is limiting requests")]
    RateLimited,
    /// A connection, name resolution or timeout failure.
    #[error("the server cannot be reached")]
    Unreachable,
    /// The server's certificate was not accepted, or the CA file is unusable.
    #[error("the server's certificate was not accepted")]
    Certificate,
    /// Any other answer.
    #[error("the server answered something not understood")]
    NotUnderstood,
}

/// Why the local state could not be used. Vault's own mirror of Identity's `StateError`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
pub enum StoreError {
    /// A directory or file has the wrong type, owner or permissions (`TM-DISK-5`, `TM-DISK-7`).
    #[error("the local state has unsafe ownership or permissions")]
    Unsafe,
    /// The content is not what `local-state.md` defines, or there is no usable directory.
    #[error("the local state is unreadable")]
    Unreadable,
    /// An I/O failure.
    #[error("the local state could not be read or written")]
    Io,
}

/// Why an access token could not be had.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
pub enum TokenError {
    /// There is no session.
    #[error("not signed in")]
    NotSignedIn,
    /// The server rejected the refresh token.
    #[error("the session expired")]
    SessionExpired,
    /// The server could not be used.
    #[error(transparent)]
    Server(ServerFailure),
    /// The state could not be used.
    #[error(transparent)]
    State(StoreError),
}

/// Where the access token comes from. Identity owns how one is obtained; the composition root
/// connects the two.
pub trait AccessTokenSource {
    /// The access token, opaque to Vault.
    type Token;

    /// The token in hand, or a new one when there is none.
    ///
    /// # Errors
    ///
    /// [`TokenError`].
    fn current(&mut self) -> Result<Self::Token, TokenError>;

    /// A new token, whatever is in hand.
    ///
    /// # Errors
    ///
    /// [`TokenError`].
    fn renew(&mut self) -> Result<Self::Token, TokenError>;
}

/// Why a fetch failed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
pub enum FetchError {
    /// The server answered `401`: the access token is no longer good.
    #[error("the access token was refused")]
    Unauthorized,
    /// Any other failure.
    #[error(transparent)]
    Failure(ServerFailure),
}

/// What a fetch brought: the folders `tyr` keeps, every cipher object as the server sent it, the
/// user, the account key and the count of folders that could not be held.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Fetched {
    /// The folders.
    pub folders: Vec<Folder>,
    /// Every cipher object, exactly as the server sent it.
    pub ciphers: Vec<RawCipher>,
    /// The user's identifier (`profile.id`), when usable.
    pub user_id: Option<UserId>,
    /// The protected user key of the account as the server reports it, when usable.
    pub account_key: Option<CipherString>,
    /// Folders left out because a field could not be held.
    pub dropped: u32,
}

/// The server, for the vault.
pub trait VaultServer<Token> {
    /// Fetch the vault.
    ///
    /// # Errors
    ///
    /// [`FetchError`].
    fn fetch(&mut self, token: &Token) -> Result<Fetched, FetchError>;
}

/// Whether the server's account key is the one of the session.
pub trait AccountKeyCheck {
    /// `true` when `server_key` is the session's protected key. `None` is not current.
    ///
    /// # Errors
    ///
    /// [`StoreError`] when the session cannot be read.
    fn is_current(&self, server_key: Option<&CipherString>) -> Result<bool, StoreError>;
}

/// Where the snapshot is kept.
pub trait SnapshotStore {
    /// The snapshot, or `None` when there is none.
    ///
    /// # Errors
    ///
    /// [`StoreError`] when the state is unsafe, unreadable or cannot be read.
    fn load(&self) -> Result<Option<Snapshot>, StoreError>;

    /// Replace the snapshot, atomically.
    ///
    /// # Errors
    ///
    /// [`StoreError`]; the previous snapshot is then as it was.
    fn save(&mut self, snapshot: &Snapshot) -> Result<(), StoreError>;

    /// Delete the snapshot. A missing one is fine.
    ///
    /// # Errors
    ///
    /// [`StoreError`] when it cannot be deleted.
    fn delete(&mut self) -> Result<(), StoreError>;
}

/// The time of the last sync, or `None` when there is no snapshot.
///
/// # Errors
///
/// [`StoreError`] when the snapshot is unsafe, unreadable or cannot be read.
pub fn last_sync(store: &impl SnapshotStore) -> Result<Option<SyncTime>, StoreError> {
    Ok(store.load()?.map(|snapshot| snapshot.synced_at))
}

/// The time.
pub trait Clock {
    /// Now, in whole seconds.
    fn now(&self) -> SyncTime;
}

/// What a sync did.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SyncReport {
    /// Login items in the read view (personal, untrashed).
    pub items: usize,
    /// Folders written.
    pub folders: usize,
    /// The time recorded in the snapshot.
    pub synced_at: SyncTime,
    /// Entries left out because a field could not be held.
    pub dropped: u32,
    /// Ciphers stored as one encrypted blob, kept and left out of the read view.
    pub blobs: u32,
}

/// Why a sync failed. Whatever the error, the previous snapshot is as it was.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
pub enum SyncError {
    /// There is no session.
    #[error("not signed in")]
    NotSignedIn,
    /// The session no longer matches the account.
    #[error("the session expired")]
    SessionExpired,
    /// The server answered `429`.
    #[error("the server is limiting requests")]
    RateLimited,
    /// The server cannot be reached.
    #[error("the server cannot be reached")]
    Unreachable,
    /// The server's certificate was not accepted.
    #[error("the server's certificate was not accepted")]
    Certificate,
    /// The sync failed in a way the user can only retry.
    #[error("the sync failed")]
    Failed,
    /// The state could not be used.
    #[error(transparent)]
    State(StoreError),
}

impl From<ServerFailure> for SyncError {
    fn from(failure: ServerFailure) -> Self {
        match failure {
            ServerFailure::RateLimited => Self::RateLimited,
            ServerFailure::Unreachable => Self::Unreachable,
            ServerFailure::Certificate => Self::Certificate,
            ServerFailure::NotUnderstood => Self::Failed,
        }
    }
}

impl From<TokenError> for SyncError {
    fn from(error: TokenError) -> Self {
        match error {
            TokenError::NotSignedIn => Self::NotSignedIn,
            TokenError::SessionExpired => Self::SessionExpired,
            TokenError::Server(failure) => failure.into(),
            TokenError::State(error) => Self::State(error),
        }
    }
}

/// Sync: fetch the vault, check the account key, derive the read view's counts, then replace the
/// snapshot.
///
/// A `401` renews the token once and fetches once more; a second `401` is
/// [`SyncError::Failed`], and there is never a third request (`bitwarden-contracts.md` section
/// 8). Saving is the last step, so any error leaves the previous snapshot as it was.
///
/// # Errors
///
/// [`SyncError`].
pub fn sync<T: AccessTokenSource>(
    tokens: &mut T,
    server: &mut impl VaultServer<T::Token>,
    key_check: &impl AccountKeyCheck,
    reader: &impl CipherReader,
    store: &mut impl SnapshotStore,
    clock: &impl Clock,
) -> Result<SyncReport, SyncError> {
    let token = tokens.current()?;
    let fetched = match server.fetch(&token) {
        Ok(fetched) => fetched,
        Err(FetchError::Failure(failure)) => return Err(failure.into()),
        Err(FetchError::Unauthorized) => {
            drop(token);
            let token = tokens.renew()?;
            match server.fetch(&token) {
                Ok(fetched) => fetched,
                Err(FetchError::Unauthorized) => return Err(SyncError::Failed),
                Err(FetchError::Failure(failure)) => return Err(failure.into()),
            }
        }
    };
    if !key_check
        .is_current(fetched.account_key.as_ref())
        .map_err(SyncError::State)?
    {
        return Err(SyncError::SessionExpired);
    }
    // A kept cipher with a field of the wrong type makes the sync fail (section 9.1).
    let derived = derive_strict(&fetched.ciphers, reader).map_err(|_| SyncError::Failed)?;
    let snapshot = Snapshot {
        synced_at: clock.now(),
        user_id: fetched.user_id,
        folders: fetched.folders,
        ciphers: fetched.ciphers,
    };
    store.save(&snapshot).map_err(|error| match error {
        StoreError::Io => SyncError::Failed,
        other => SyncError::State(other),
    })?;
    Ok(SyncReport {
        items: derived.items.len(),
        folders: snapshot.folder_count(),
        synced_at: snapshot.synced_at,
        dropped: fetched.dropped.saturating_add(derived.dropped),
        blobs: derived.blobs,
    })
}
