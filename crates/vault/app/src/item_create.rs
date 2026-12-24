//! `item create`: the request body, the encrypt call and the cache update (`cli-surface.md`
//! section 3.20, `bitwarden-contracts.md` sections 21.2 and 21.14).
//!
//! Pure: it takes the ports of the seam of #136 and runs the steps that follow the state lock:
//! the cache read again, the folder resolved against it, one `encrypt` group under a new item
//! key, the request, and the cache update. The check order before the lock and the re-read of
//! the account belong to the caller (`local-state.md` section 6). A create is never repeated: a
//! second one would duplicate the item (21.9).

use thiserror::Error;
use tyr_cipherstring::CipherString;
use tyr_vault_domain::{FolderId, ItemId, Plaintext, RawCipher, UserId};

use crate::cache::put_cipher;
use crate::folder::{FolderError, FolderSelectError, select_folder};
use crate::uri_checksum::checksum_plaintext;
use crate::{
    AccessTokenSource, Applied, CipherIds, Decryptor, DefaultMatch, EncryptField,
    EncryptFieldError, EncryptGroup, EncryptKey, Encryptor, FieldKind, Method, SnapshotStore,
    WriteError, WriteRequest, WriteServer, send_write,
};

/// What the server's answer to a cipher write holds: the adapter that reads its JSON.
pub trait CipherAnswers {
    /// The cipher object in `body` and its `id`, or `None` when `body` is not a cipher object
    /// with an `id` of the UUID form.
    fn cipher(&self, body: &[u8]) -> Option<(ItemId, RawCipher)>;
}

/// One URI of a new item and its own rule, `None` for the default rule.
pub struct NewUri {
    /// The URI. PRIVATE.
    pub uri: Plaintext,
    /// The rule; `None` stores no number (`bitwarden-contracts.md` section 19).
    pub rule: Option<DefaultMatch>,
}

/// The values of a new login item. Every value is PRIVATE and the secrets are SECRET: nothing
/// prints.
pub struct NewItem {
    /// The name.
    pub name: Plaintext,
    /// The username.
    pub username: Option<Plaintext>,
    /// The password.
    pub password: Option<Plaintext>,
    /// The TOTP secret, trimmed.
    pub totp: Option<Plaintext>,
    /// The notes.
    pub notes: Option<Plaintext>,
    /// The URIs, in order.
    pub uris: Vec<NewUri>,
    /// The folder, by name or ID, resolved against the cache read under the lock.
    pub folder: Option<String>,
}

/// Why a create did not complete. No variant carries data.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum CreateError {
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

impl From<crate::StoreError> for CreateError {
    fn from(error: crate::StoreError) -> Self {
        Self::Write(FolderError::State(error))
    }
}

impl From<crate::EncryptError> for CreateError {
    fn from(error: crate::EncryptError) -> Self {
        Self::Write(error.into())
    }
}

/// What a created item left behind.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CreatedItem {
    /// The new item's identifier; `None` when the server accepted the create with an answer that
    /// is not a cipher object.
    pub id: Option<ItemId>,
    /// The server accepted the write but the cache could not be brought up to date.
    pub cache_stale: bool,
}

/// The encrypted values of a new item, in the order of the request.
struct Sealed {
    key: CipherString,
    name: CipherString,
    username: Option<CipherString>,
    password: Option<CipherString>,
    totp: Option<CipherString>,
    notes: Option<CipherString>,
    /// Each URI with its checksum.
    uris: Vec<(CipherString, CipherString)>,
}

/// Encrypt every value of `item` in one group under a new item key.
fn seal(item: &NewItem, encryptor: &mut impl Encryptor) -> Result<Sealed, CreateError> {
    let mut fields = vec![EncryptField {
        value: &item.name,
        kind: FieldKind::Plain,
        same_as: None,
    }];
    let optional = [
        (&item.username, FieldKind::Plain),
        (&item.password, FieldKind::Plain),
        (&item.totp, FieldKind::TotpSecret),
        (&item.notes, FieldKind::Plain),
    ];
    for (value, kind) in optional {
        if let Some(value) = value {
            fields.push(EncryptField {
                value,
                kind,
                same_as: None,
            });
        }
    }
    let checksums: Vec<Plaintext> = item
        .uris
        .iter()
        .map(|uri| checksum_plaintext(&uri.uri))
        .collect();
    for (uri, checksum) in item.uris.iter().zip(&checksums) {
        for value in [&uri.uri, checksum] {
            fields.push(EncryptField {
                value,
                kind: FieldKind::Plain,
                same_as: None,
            });
        }
    }
    let groups = [EncryptGroup {
        key: EncryptKey::New,
        fields,
    }];
    let group = encryptor
        .encrypt(&groups)?
        .into_iter()
        .next()
        .ok_or(FolderError::Failed)?;
    let key = group.item_key.ok_or(FolderError::Failed)?;
    let mut results = group.results.into_iter();
    let mut take = || -> Result<CipherString, CreateError> {
        match results.next() {
            Some(Ok(cipher)) => Ok(cipher),
            Some(Err(EncryptFieldError::UnsupportedTotp)) => Err(CreateError::TotpUnsupported),
            Some(Err(EncryptFieldError::Failed)) | None => Err(FolderError::Failed.into()),
        }
    };
    let name = take()?;
    let username = item.username.as_ref().map(|_| take()).transpose()?;
    let password = item.password.as_ref().map(|_| take()).transpose()?;
    let totp = item.totp.as_ref().map(|_| take()).transpose()?;
    let notes = item.notes.as_ref().map(|_| take()).transpose()?;
    let uris = item
        .uris
        .iter()
        .map(|_| Ok((take()?, take()?)))
        .collect::<Result<Vec<_>, CreateError>>()?;
    Ok(Sealed {
        key,
        name,
        username,
        password,
        totp,
        notes,
        uris,
    })
}

fn text(value: Option<&CipherString>) -> String {
    // A cipherstring is Base64 text with `.` and `|`: it needs no escaping.
    value.map_or_else(|| "null".to_owned(), |c| format!("\"{}\"", c.to_wire()))
}

/// The body of a create (`bitwarden-contracts.md` section 21.2): `type` 1, the wrapped item key,
/// `encryptedFor`, the login, the folder, no `lastKnownRevisionDate`.
fn body(
    sealed: &Sealed,
    rules: &[Option<DefaultMatch>],
    user: &UserId,
    folder: Option<&FolderId>,
) -> String {
    let uris = sealed
        .uris
        .iter()
        .zip(rules)
        .map(|((uri, checksum), rule)| {
            let rule = rule.map_or_else(|| "null".to_owned(), |rule| rule.number().to_string());
            format!(
                r#"{{"uri":"{}","uriChecksum":"{}","match":{rule}}}"#,
                uri.to_wire(),
                checksum.to_wire()
            )
        })
        .collect::<Vec<_>>()
        .join(",");
    // An identifier is hexadecimal text and dashes: it needs no escaping either.
    let folder = folder.map_or_else(|| "null".to_owned(), |id| format!("\"{}\"", id.as_str()));
    format!(
        concat!(
            r#"{{"type":1,"key":"{key}","encryptedFor":"{user}","name":"{name}","notes":{notes},"#,
            r#""folderId":{folder},"organizationId":null,"favorite":false,"reprompt":0,"#,
            r#""login":{{"username":{username},"password":{password},"totp":{totp},"#,
            r#""uris":[{uris}]}}}}"#
        ),
        key = sealed.key.to_wire(),
        user = user.as_str(),
        name = sealed.name.to_wire(),
        notes = text(sealed.notes.as_ref()),
        folder = folder,
        username = text(sealed.username.as_ref()),
        password = text(sealed.password.as_ref()),
        totp = text(sealed.totp.as_ref()),
        uris = uris,
    )
}

/// Create `item`, under the state lock the caller holds.
///
/// The cache is read again here (no cache, or no `user_id`, is [`FolderError::NotSynced`]), the
/// folder is resolved against it, and every value is encrypted in one group under a new item
/// key; any value the agent refuses ends the create with nothing sent. The answer's cipher
/// object is added to the cache; when it is not one the ordinary sync runs through `resync`. A
/// rejected write (`400` or `422` with a JSON error) applied nothing, runs `resync` too and fails
/// with [`FolderError::Rejected`]; an unknown outcome syncs nothing and is never repeated.
///
/// # Errors
///
/// [`CreateError`].
pub fn create_item<T: AccessTokenSource, S: SnapshotStore, A: Decryptor + Encryptor>(
    item: NewItem,
    store: &mut S,
    agent: &mut A,
    tokens: &mut T,
    server: &mut impl WriteServer<T::Token>,
    answers: &(impl CipherAnswers + CipherIds),
    resync: impl FnOnce() -> bool,
) -> Result<CreatedItem, CreateError> {
    let snapshot = store
        .load()
        .map_err(FolderError::State)?
        .ok_or(FolderError::NotSynced)?;
    let user = snapshot.user_id.as_ref().ok_or(FolderError::NotSynced)?;
    let folder = item
        .folder
        .as_deref()
        .map(|selector| select_folder(&snapshot.folders, selector, agent))
        .transpose()?;
    let sealed = seal(&item, agent)?;
    let rules: Vec<Option<DefaultMatch>> = item.uris.iter().map(|uri| uri.rule).collect();
    // The plaintext is wiped as soon as `encrypt` has answered (`TM-MEM-12`).
    drop(item);
    let request = WriteRequest {
        method: Method::Post,
        path: "/api/ciphers".to_owned(),
        body: Some(body(&sealed, &rules, user, folder.as_ref())),
    };
    let applied = match send_write(tokens, server, &request) {
        Ok(applied) => applied,
        Err(WriteError::Rejected) => {
            return Err(FolderError::Rejected { synced: resync() }.into());
        }
        Err(error) => return Err(FolderError::from(error).into()),
    };
    Ok(settle(&applied, store, answers, resync))
}

fn settle(
    applied: &Applied,
    store: &mut impl SnapshotStore,
    answers: &(impl CipherAnswers + CipherIds),
    resync: impl FnOnce() -> bool,
) -> CreatedItem {
    match answers.cipher(&applied.body) {
        Some((id, raw)) => CreatedItem {
            cache_stale: put_cipher(store, answers, &id, raw).is_err(),
            id: Some(id),
        },
        None => CreatedItem {
            id: None,
            cache_stale: !resync(),
        },
    }
}
