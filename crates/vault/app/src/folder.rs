//! The folder writes: today `folder create`; rename and delete add their functions here
//! (`cli-surface.md` sections 3.24 to 3.26, `bitwarden-contracts.md` section 21.12).
//!
//! Pure: the use case takes the ports of the seam (the cache, the agent behind
//! [`Decryptor`] and [`Encryptor`], the server, the tokens) and runs the steps that follow the
//! state lock: the name check against the cache just read, `encrypt`, the request, the cache
//! update. The check order before the lock, the lock and the re-read of the account belong to the
//! caller (`local-state.md` section 6).

use thiserror::Error;
use tyr_cipherstring::CipherString;
use tyr_vault_domain::{Folder, FolderId, Plaintext};

use crate::cache::put_folder;
use crate::{
    AccessTokenSource, Applied, DecryptError, DecryptGroup, Decryptor, EncryptError, EncryptField,
    EncryptGroup, EncryptKey, Encryptor, FieldError, FieldKind, Method, SnapshotStore, StoreError,
    WriteError, WriteRequest, WriteServer, send_write,
};

/// Why a folder write did not complete. No variant carries data.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
pub enum FolderError {
    /// There is no cache.
    #[error("the vault has not been synced")]
    NotSynced,
    /// A cached folder already has that name: nothing was sent.
    #[error("a folder with that name exists")]
    Exists,
    /// The key is locked.
    #[error("the vault is locked")]
    Locked,
    /// The key's keeper did not answer.
    #[error("the key's keeper is not available")]
    Unavailable,
    /// The key's keeper cannot encrypt.
    #[error("the key's keeper cannot encrypt")]
    Unsupported,
    /// The agent failed to decrypt or encrypt.
    #[error("the request to the key's keeper failed")]
    Failed,
    /// There is no session.
    #[error("not signed in")]
    NotSignedIn,
    /// The session expired.
    #[error("the session expired")]
    SessionExpired,
    /// The server rejected the change (JSON `400` or `422`): not applied. `synced` says whether
    /// the one ordinary sync of the command then succeeded.
    #[error("the server rejected the change")]
    Rejected {
        /// Whether the follow-up sync succeeded.
        synced: bool,
    },
    /// The server could not read the body: not applied, a bug of `tyr`.
    #[error("the server could not read the request")]
    Unreadable,
    /// `429`: nothing was applied.
    #[error("the server is limiting requests")]
    RateLimited,
    /// The server could not be reached: nothing was applied.
    #[error("the server cannot be reached")]
    Unreachable,
    /// The certificate was not accepted: nothing was sent.
    #[error("the server's certificate was not accepted")]
    Certificate,
    /// The write may have been applied; no sync was attempted.
    #[error("the outcome is unknown")]
    OutcomeUnknown,
    /// The state could not be used.
    #[error(transparent)]
    State(StoreError),
}

impl From<DecryptError> for FolderError {
    fn from(error: DecryptError) -> Self {
        match error {
            DecryptError::Locked => Self::Locked,
            DecryptError::Unavailable => Self::Unavailable,
            DecryptError::Failed => Self::Failed,
        }
    }
}

impl From<EncryptError> for FolderError {
    fn from(error: EncryptError) -> Self {
        match error {
            EncryptError::Locked => Self::Locked,
            EncryptError::Unavailable => Self::Unavailable,
            EncryptError::Unsupported => Self::Unsupported,
            EncryptError::TooLarge | EncryptError::Failed => Self::Failed,
        }
    }
}

/// What the server's answer to a folder write holds: the adapter that reads its JSON.
pub trait FolderReader {
    /// The folder object in `body` (`id`, `name`, `revisionDate`), or `None` when `body` is not
    /// one.
    fn folder(&self, body: &[u8]) -> Option<Folder>;
}

/// Whether a cached folder already has `name`: equal after `str::to_lowercase()`, no trimming, no
/// substring. A name that cannot be decrypted is not compared (`cli-surface.md` section 3.24).
///
/// # Errors
///
/// [`FolderError`] when the agent cannot decrypt.
pub fn name_is_taken(
    folders: &[Folder],
    name: &str,
    decryptor: &mut impl Decryptor,
) -> Result<bool, FolderError> {
    if folders.is_empty() {
        return Ok(false);
    }
    let groups = [DecryptGroup {
        item_key: None,
        fields: folders.iter().map(|folder| &folder.name).collect(),
    }];
    let answers = decryptor.decrypt(&groups)?;
    let wanted = name.to_lowercase();
    let first = answers.first().ok_or(FolderError::Failed)?;
    if first.len() != folders.len() {
        return Err(FolderError::Failed);
    }
    Ok(first.iter().any(|answer| {
        // A name that cannot be decrypted is not compared.
        match answer {
            Ok(plain) => plain
                .as_utf8()
                .is_some_and(|held| held.to_lowercase() == wanted),
            Err(FieldError) => false,
        }
    }))
}

/// Encrypt `name` under the user key: one group, one plain value.
fn encrypt_name(name: &str, encryptor: &mut impl Encryptor) -> Result<CipherString, FolderError> {
    let value = Plaintext::new(name.as_bytes().to_vec());
    let groups = [EncryptGroup {
        key: EncryptKey::User,
        fields: vec![EncryptField {
            value: &value,
            kind: FieldKind::Plain,
        }],
    }];
    let answers = encryptor.encrypt(&groups)?;
    answers
        .into_iter()
        .next()
        .and_then(|group| group.results.into_iter().next())
        .and_then(Result::ok)
        .ok_or(FolderError::Failed)
}

/// The body of a folder create or rename: `{"name": <cipherstring>}`. A cipherstring is Base64
/// text with `.` and `|`, so it needs no escaping.
#[must_use]
pub fn folder_body(name: &CipherString) -> String {
    format!(r#"{{"name":"{}"}}"#, name.to_wire())
}

/// The request of a folder create (`bitwarden-contracts.md` section 21.1).
#[must_use]
pub fn create_request(name: &CipherString) -> WriteRequest {
    WriteRequest {
        method: Method::Post,
        path: "/api/folders".to_owned(),
        body: Some(folder_body(name)),
    }
}

/// What a created folder left behind.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Created {
    /// The new folder's identifier; `None` when the server accepted the create with an answer
    /// that is not a folder object.
    pub id: Option<FolderId>,
    /// The server accepted the write but the cache could not be brought up to date: a warning,
    /// and the cache lags until the next sync (`local-state.md` section 7).
    pub cache_stale: bool,
}

impl From<WriteError> for FolderError {
    fn from(error: WriteError) -> Self {
        match error {
            WriteError::NotSignedIn => Self::NotSignedIn,
            WriteError::SessionExpired => Self::SessionExpired,
            WriteError::Rejected => Self::Rejected { synced: false },
            WriteError::Unreadable => Self::Unreadable,
            WriteError::RateLimited => Self::RateLimited,
            WriteError::Unreachable => Self::Unreachable,
            WriteError::Certificate => Self::Certificate,
            WriteError::OutcomeUnknown => Self::OutcomeUnknown,
            WriteError::State(error) => Self::State(error),
        }
    }
}

/// Create the folder `name`, under the state lock the caller holds.
///
/// The cache is read again here and the name checked against it ([`FolderError::Exists`], nothing
/// sent); then `encrypt`, the request, and the cache update: the folder object of the answer is
/// added to the folders, or, when the answer is not one, `resync` runs the ordinary sync. A
/// rejected write (`400` or `422` with a JSON error) applied nothing, runs `resync` too and fails
/// with [`FolderError::Rejected`]; an unknown outcome syncs nothing. `resync` says whether the sync
/// succeeded.
///
/// # Errors
///
/// [`FolderError`].
pub fn create_folder<T: AccessTokenSource, S: SnapshotStore, A: Decryptor + Encryptor>(
    name: &str,
    store: &mut S,
    agent: &mut A,
    tokens: &mut T,
    server: &mut impl WriteServer<T::Token>,
    reader: &impl FolderReader,
    resync: impl FnOnce() -> bool,
) -> Result<Created, FolderError> {
    let snapshot = store
        .load()
        .map_err(FolderError::State)?
        .ok_or(FolderError::NotSynced)?;
    if name_is_taken(&snapshot.folders, name, agent)? {
        return Err(FolderError::Exists);
    }
    let encrypted = encrypt_name(name, agent)?;
    let applied = match send_write(tokens, server, &create_request(&encrypted)) {
        Ok(applied) => applied,
        Err(WriteError::Rejected) => {
            return Err(FolderError::Rejected { synced: resync() });
        }
        Err(error) => return Err(error.into()),
    };
    Ok(settle(&applied, store, reader, resync))
}

/// The cache after an accepted write whose answer should be a folder object: patch it in, or
/// sync when the answer is something else, and say whether the cache is stale.
fn settle(
    applied: &Applied,
    store: &mut impl SnapshotStore,
    reader: &impl FolderReader,
    resync: impl FnOnce() -> bool,
) -> Created {
    match reader.folder(&applied.body) {
        Some(folder) => {
            let id = folder.id.clone();
            Created {
                id: Some(id),
                cache_stale: put_folder(store, folder).is_err(),
            }
        }
        None => Created {
            id: None,
            cache_stale: !resync(),
        },
    }
}
