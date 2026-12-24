//! `item edit`: the values to change, the encrypt call, the update and the cache
//! (`cli-surface.md` sections 3.19 and 3.21, `bitwarden-contracts.md` sections 21.4, 21.11 and
//! 21.14).
//!
//! Pure, as `item create` is: it runs the steps that follow the state lock and the selection, both
//! of which belong to the caller. The stored object stays opaque here; [`CipherEditor`] is the
//! adapter that knows its JSON. An update is never repeated.

use thiserror::Error;
use tyr_cipherstring::CipherString;
use tyr_vault_domain::{
    Content, Fields, FolderId, ItemId, LoginItem, Plaintext, RawCipher, UserId,
};

use crate::cache::put_cipher;
use crate::folder::{FolderError, FolderSelectError, select_folder};
use crate::uri_checksum::{Audit, audit, checksum_plaintext};
use crate::{
    AccessTokenSource, Applied, CipherAnswers, CipherIds, CipherRead, CipherReader, DecryptError,
    Decryptor, DefaultMatch, EncryptField, EncryptFieldError, EncryptGroup, EncryptKey, Encryptor,
    FieldKind, Method, NewUri, SnapshotStore, StoredUri, WriteError, WriteRequest, WriteServer,
    send_write,
};

/// What happens to one field.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Change<T> {
    /// Left as stored.
    #[default]
    Keep,
    /// Sent as `null`.
    Clear,
    /// Replaced.
    Set(T),
}

impl<T> Change<T> {
    /// Whether the field is left as stored.
    #[must_use]
    pub const fn is_keep(&self) -> bool {
        matches!(self, Self::Keep)
    }

    const fn value(&self) -> Option<&T> {
        match self {
            Self::Set(value) => Some(value),
            Self::Keep | Self::Clear => None,
        }
    }
}

/// The values of an edit. Every value is PRIVATE and the secrets are SECRET: nothing prints.
#[derive(Default)]
pub struct ItemEdit {
    /// The new name.
    pub name: Option<Plaintext>,
    /// The username.
    pub username: Change<Plaintext>,
    /// The password.
    pub password: Change<Plaintext>,
    /// The TOTP secret, trimmed.
    pub totp: Change<Plaintext>,
    /// The notes.
    pub notes: Change<Plaintext>,
    /// The folder, by name or ID, resolved against the cache read under the lock.
    pub folder: Change<String>,
    /// Empty the URI list before `add_uris`.
    pub clear_uris: bool,
    /// URIs to add after the stored ones.
    pub add_uris: Vec<NewUri>,
}

impl ItemEdit {
    /// Whether a new password is the only edit: nothing is sent when it equals the stored one.
    const fn only_password(&self) -> bool {
        matches!(self.password, Change::Set(_))
            && self.name.is_none()
            && self.username.is_keep()
            && self.totp.is_keep()
            && self.notes.is_keep()
            && self.folder.is_keep()
            && !self.clear_uris
            && self.add_uris.is_empty()
    }
}

/// The edit with every new value encrypted: what the adapter puts into the stored object.
pub struct CipherUpdate<'a> {
    /// The account's user id, sent as `encryptedFor`.
    pub user: &'a UserId,
    /// The new name.
    pub name: Option<CipherString>,
    /// The username.
    pub username: Change<CipherString>,
    /// The password; [`Change::Keep`] when the new one equals the stored one.
    pub password: Change<CipherString>,
    /// The TOTP secret.
    pub totp: Change<CipherString>,
    /// The notes.
    pub notes: Change<CipherString>,
    /// The folder.
    pub folder: Change<FolderId>,
    /// Empty the URI list before `add_uris`.
    pub clear_uris: bool,
    /// The URIs to add, each with its checksum and match rule.
    pub add_uris: Vec<(CipherString, CipherString, Option<DefaultMatch>)>,
    /// The checksums of stored entries that have none, by position in `login.uris`.
    pub checksums: Vec<(usize, CipherString)>,
    /// The time of the change (RFC 3339, UTC), for the password history.
    pub now: &'a str,
}

/// The adapter that edits the JSON of a stored cipher.
pub trait CipherEditor {
    /// Whether any string value of the object, at any depth and unmodelled ones included, has the
    /// shape of a cipherstring and is not type 2 (also `true` when the object cannot be read).
    fn has_unsupported_encryption(&self, cipher: &RawCipher) -> bool;

    /// The entries of `login.uris` that have a URI. `None` when the object cannot be read.
    fn stored_uris(&self, cipher: &RawCipher) -> Option<Vec<StoredUri>>;

    /// The body of the update (`bitwarden-contracts.md` section 21.4): the keys of the table,
    /// unedited values byte for byte, the old password moved to the history when it changes.
    /// `None` when the object cannot be read.
    fn update_body(&self, cipher: &RawCipher, update: &CipherUpdate<'_>) -> Option<String>;
}

/// Why an edit did not complete. No variant carries data.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum EditError {
    /// The folder could not be selected.
    #[error(transparent)]
    Select(#[from] FolderSelectError),
    /// The agent refused the TOTP secret: nothing was sent.
    #[error("unsupported TOTP secret")]
    TotpUnsupported,
    /// The write failed.
    #[error(transparent)]
    Write(#[from] FolderError),
}

impl From<crate::EncryptError> for EditError {
    fn from(error: crate::EncryptError) -> Self {
        Self::Write(error.into())
    }
}

/// What an edit left behind.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EditedItem {
    /// Whether anything was sent.
    pub changed: bool,
    /// Stored URIs left as they are because their checksum is wrong or they cannot be read.
    pub unverified_uris: usize,
    /// The server accepted the write but the cache could not be brought up to date.
    pub cache_stale: bool,
}

/// The values of an edit, encrypted, and whether the password equals the stored one.
struct Sealed {
    name: Option<CipherString>,
    username: Change<CipherString>,
    password: Change<CipherString>,
    totp: Change<CipherString>,
    notes: Change<CipherString>,
    /// Each added URI with its checksum.
    uris: Vec<(CipherString, CipherString)>,
    /// The checksums of stored entries, by position.
    checksums: Vec<(usize, CipherString)>,
    same_password: bool,
}

/// `change` with its value replaced by the next cipherstring.
fn sealed_as(
    change: &Change<Plaintext>,
    next: &mut impl FnMut() -> Result<CipherString, EditError>,
) -> Result<Change<CipherString>, EditError> {
    Ok(match change {
        Change::Keep => Change::Keep,
        Change::Clear => Change::Clear,
        Change::Set(_) => Change::Set(next()?),
    })
}

/// Encrypt every new value of `edit` and the checksums `stored` lacks in one group, under the item
/// key or the user key, comparing a new password with the stored one. No request is made when there
/// is no value to encrypt.
fn seal(
    edit: &ItemEdit,
    item: &LoginItem,
    held: &Fields,
    stored: &Audit,
    encryptor: &mut impl Encryptor,
) -> Result<Sealed, EditError> {
    let field = |value, kind, same_as| EncryptField {
        value,
        kind,
        same_as,
    };
    let mut fields = Vec::new();
    fields.extend(
        edit.name
            .as_ref()
            .map(|value| field(value, FieldKind::Plain, None)),
    );
    fields.extend(
        edit.username
            .value()
            .map(|value| field(value, FieldKind::Plain, None)),
    );
    let password_at = edit.password.value().map(|value| {
        fields.push(field(value, FieldKind::Plain, held.password.as_ref()));
        fields.len() - 1
    });
    fields.extend(
        edit.totp
            .value()
            .map(|value| field(value, FieldKind::TotpSecret, None)),
    );
    fields.extend(
        edit.notes
            .value()
            .map(|value| field(value, FieldKind::Plain, None)),
    );
    let added: Vec<Plaintext> = edit
        .add_uris
        .iter()
        .map(|uri| checksum_plaintext(&uri.uri))
        .collect();
    for (uri, checksum) in edit.add_uris.iter().zip(&added) {
        fields.push(field(&uri.uri, FieldKind::Plain, None));
        fields.push(field(checksum, FieldKind::Plain, None));
    }
    fields.extend(
        stored
            .missing
            .iter()
            .map(|(_, checksum)| field(checksum, FieldKind::Plain, None)),
    );

    let (mut results, same_password) = if fields.is_empty() {
        (Vec::new().into_iter(), false)
    } else {
        let key = item
            .item_key
            .as_ref()
            .map_or(EncryptKey::User, EncryptKey::Item);
        let group = encryptor
            .encrypt(&[EncryptGroup { key, fields }])?
            .into_iter()
            .next()
            .ok_or(FolderError::Failed)?;
        let same = password_at.is_some_and(|at| group.same.contains(&at));
        (group.results.into_iter(), same)
    };
    let mut next = || match results.next() {
        Some(Ok(cipher)) => Ok(cipher),
        Some(Err(EncryptFieldError::UnsupportedTotp)) => Err(EditError::TotpUnsupported),
        Some(Err(EncryptFieldError::Failed)) | None => Err(FolderError::Failed.into()),
    };
    Ok(Sealed {
        name: edit.name.as_ref().map(|_| next()).transpose()?,
        username: sealed_as(&edit.username, &mut next)?,
        password: sealed_as(&edit.password, &mut next)?,
        totp: sealed_as(&edit.totp, &mut next)?,
        notes: sealed_as(&edit.notes, &mut next)?,
        uris: edit
            .add_uris
            .iter()
            .map(|_| Ok((next()?, next()?)))
            .collect::<Result<_, EditError>>()?,
        checksums: stored
            .missing
            .iter()
            .map(|(at, _)| Ok((*at, next()?)))
            .collect::<Result<_, EditError>>()?,
        same_password,
    })
}

/// Edit the item `id`, under the state lock the caller holds. The caller has selected it and
/// found no refusal against the cache it read under this lock.
///
/// `now` is the time of the change, for the password history. An edit of the password alone to
/// the stored value sends nothing. The answer's cipher object replaces the cached one; when it is
/// not one the ordinary sync runs through `resync`. A rejected write applied nothing, runs
/// `resync` too and fails with [`FolderError::Rejected`]; an unknown outcome syncs nothing and is
/// never repeated.
///
/// # Errors
///
/// [`EditError`].
#[allow(clippy::too_many_arguments)] // the ports of the write seam
pub fn edit_item<T: AccessTokenSource, S: SnapshotStore, A: Decryptor + Encryptor>(
    id: &ItemId,
    edit: ItemEdit,
    now: &str,
    store: &mut S,
    agent: &mut A,
    tokens: &mut T,
    server: &mut impl WriteServer<T::Token>,
    adapter: &(impl CipherReader + CipherEditor + CipherAnswers + CipherIds),
    resync: impl FnOnce() -> bool,
) -> Result<EditedItem, EditError> {
    let snapshot = store
        .load()
        .map_err(FolderError::State)?
        .ok_or(FolderError::NotSynced)?;
    let user = snapshot.user_id.as_ref().ok_or(FolderError::NotSynced)?;
    let cipher = snapshot
        .ciphers
        .iter()
        .find(|held| adapter.id(held).as_ref() == Some(id))
        .ok_or(FolderError::Failed)?;
    let CipherRead::Login(item) = adapter.read(cipher) else {
        return Err(FolderError::Failed.into());
    };
    // A blob cipher is never written: a body would replace it (`bitwarden-contracts.md` 22.5).
    let Content::Fields(held) = &item.content else {
        return Err(FolderError::Failed.into());
    };
    let folder = match &edit.folder {
        Change::Keep => Change::Keep,
        Change::Clear => Change::Clear,
        Change::Set(selector) => Change::Set(select_folder(&snapshot.folders, selector, agent)?),
    };
    // With the list emptied there is no stored entry to look at.
    let stored = if edit.clear_uris {
        Audit::default()
    } else {
        let entries = adapter.stored_uris(cipher).ok_or(FolderError::Failed)?;
        audit(item.item_key.as_ref(), &entries, agent).map_err(|error| match error {
            DecryptError::Locked => FolderError::Locked,
            DecryptError::Unavailable => FolderError::Unavailable,
            DecryptError::Failed => FolderError::Failed,
        })?
    };
    let unverified_uris = stored.unverified;
    let sealed = seal(&edit, &item, held, &stored, agent)?;
    if sealed.same_password && edit.only_password() && sealed.checksums.is_empty() {
        return Ok(EditedItem {
            changed: false,
            unverified_uris,
            cache_stale: false,
        });
    }
    let password = if sealed.same_password {
        Change::Keep
    } else {
        sealed.password
    };
    let update = CipherUpdate {
        user,
        name: sealed.name,
        username: sealed.username,
        password,
        totp: sealed.totp,
        notes: sealed.notes,
        folder,
        clear_uris: edit.clear_uris,
        add_uris: sealed
            .uris
            .into_iter()
            .zip(&edit.add_uris)
            .map(|((uri, checksum), added)| (uri, checksum, added.rule))
            .collect(),
        checksums: sealed.checksums,
        now,
    };
    let body = adapter
        .update_body(cipher, &update)
        .ok_or(FolderError::Failed)?;
    // The plaintext is wiped as soon as the body is made (`TM-MEM-12`).
    drop(edit);
    let cache_stale = send_update(id, body, store, tokens, server, adapter, resync)?;
    Ok(EditedItem {
        changed: true,
        unverified_uris,
        cache_stale,
    })
}

/// Send one update of the item `id` and bring the cache up to date; whether that failed. A
/// rejected update applied nothing and runs `resync`.
pub fn send_update<T: AccessTokenSource>(
    id: &ItemId,
    body: String,
    store: &mut impl SnapshotStore,
    tokens: &mut T,
    server: &mut impl WriteServer<T::Token>,
    adapter: &(impl CipherAnswers + CipherIds),
    resync: impl FnOnce() -> bool,
) -> Result<bool, FolderError> {
    let request = WriteRequest {
        method: Method::Put,
        path: format!("/api/ciphers/{}", id.as_str()),
        body: Some(body),
    };
    let applied = match send_write(tokens, server, &request) {
        Ok(applied) => applied,
        Err(WriteError::Rejected) => return Err(FolderError::Rejected { synced: resync() }),
        Err(error) => return Err(error.into()),
    };
    Ok(settle(&applied, store, adapter, resync))
}

/// Bring the cache up to date; whether that failed.
fn settle(
    applied: &Applied,
    store: &mut impl SnapshotStore,
    answers: &(impl CipherAnswers + CipherIds),
    resync: impl FnOnce() -> bool,
) -> bool {
    match answers.cipher(&applied.body) {
        Some((id, raw)) => put_cipher(store, answers, &id, raw).is_err(),
        None => !resync(),
    }
}
