//! Read one selected item: the fields `item get` prints (`cli-surface.md` section 3.9).
//!
//! Only what the mode prints is decrypted, in one request under the item's key. The TOTP secret
//! is never sent. `has_totp` and `has_password` come from the selection. Decrypted values are
//! [`Plaintext`], wiped on drop; `Debug` prints the ID only.

use core::fmt;

use thiserror::Error;
use tyr_cipherstring::CipherString;
use tyr_vault_domain::{Blob, Content, Fields, Plaintext};

use crate::list::ItemSummary;
use crate::select::Selection;
use crate::{BlobRequest, DecryptError, DecryptGroup, Decryptor};

/// What `item get` prints in one mode.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Want {
    /// The labelled view: every URI and the notes, never the password.
    Human,
    /// The `item_get` document: the password, every URI and the notes.
    Json,
    /// One value (`--field`).
    Field(Field),
}

/// A value `--field` can print.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Field {
    /// The item ID.
    Id,
    /// The name.
    Name,
    /// The username.
    Username,
    /// The password.
    Password,
    /// The first URI.
    Uri,
    /// The notes.
    Notes,
    /// The name of the folder.
    Folder,
}

/// Why an item could not be read. No variant carries data.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
pub enum GetError {
    /// The key is locked.
    #[error("the vault is locked")]
    Locked,
    /// The key's keeper did not answer.
    #[error("the key's keeper is not available")]
    Unavailable,
    /// The request failed or its answer had the wrong shape.
    #[error("the request failed")]
    Failed,
    /// The item has no such field.
    #[error("the item has no such field")]
    FieldAbsent,
    /// A field could not be decrypted or is not text.
    #[error("the item could not be decrypted")]
    ItemUndecryptable,
}

impl From<DecryptError> for GetError {
    fn from(error: DecryptError) -> Self {
        match error {
            DecryptError::Locked => Self::Locked,
            DecryptError::Unavailable => Self::Unavailable,
            DecryptError::Failed => Self::Failed,
        }
    }
}

/// A selected item with the fields the mode asked for. `password`, `uris` and `notes` are empty
/// when the mode does not decrypt them or the item has none.
pub struct ItemDetail {
    /// The ID, name, username and folder from the selection.
    pub summary: ItemSummary,
    /// Whether the item stores a TOTP secret.
    pub has_totp: bool,
    /// Whether the item stores a password.
    pub has_password: bool,
    /// The password. SECRET.
    pub password: Option<Plaintext>,
    /// Every URI (the first only for `--field uri`), in the stored order. PRIVATE.
    pub uris: Vec<Plaintext>,
    /// The notes. PRIVATE.
    pub notes: Option<Plaintext>,
}

impl ItemDetail {
    /// The exact bytes of `field`, `None` when the item has none (or the mode did not decrypt
    /// it).
    #[must_use]
    pub fn value(&self, field: Field) -> Option<&[u8]> {
        match field {
            Field::Id => Some(self.summary.id.as_str().as_bytes()),
            Field::Name => Some(self.summary.name.as_bytes()),
            Field::Username => self.summary.username.as_deref().map(String::as_bytes),
            Field::Folder => self.summary.folder.as_deref().map(String::as_bytes),
            Field::Password => self.password.as_ref().map(Plaintext::expose_bytes),
            Field::Uri => self.uris.first().map(Plaintext::expose_bytes),
            Field::Notes => self.notes.as_ref().map(Plaintext::expose_bytes),
        }
    }
}

impl fmt::Debug for ItemDetail {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ItemDetail")
            .field("id", &self.summary.id)
            .finish_non_exhaustive()
    }
}

/// What the request of one mode holds, in order.
#[derive(Default)]
struct Plan<'a> {
    fields: Vec<&'a CipherString>,
    password: bool,
    uris: usize,
    notes: bool,
}

/// The optional parts one mode prints: the password, how many URIs, the notes.
const fn parts(want: Want) -> (bool, usize, bool) {
    match want {
        Want::Human => (false, usize::MAX, true),
        Want::Json => (true, usize::MAX, true),
        Want::Field(Field::Password) => (true, 0, false),
        Want::Field(Field::Notes) => (false, 0, true),
        Want::Field(Field::Uri) => (false, 1, false),
        Want::Field(Field::Id | Field::Name | Field::Username | Field::Folder) => (false, 0, false),
    }
}

fn plan<'a>(selection: &Selection<'_>, item: &'a Fields, want: Want) -> Result<Plan<'a>, GetError> {
    let (password, uris, notes) = parts(want);
    if let Want::Field(field) = want {
        let absent = match field {
            Field::Username => item.username.is_none(),
            Field::Password => item.password.is_none(),
            Field::Notes => item.notes.is_none(),
            Field::Uri => item.uris.is_empty(),
            Field::Folder => selection.summary.folder.is_none(),
            Field::Id | Field::Name => false,
        };
        if absent {
            return Err(GetError::FieldAbsent);
        }
    }
    let mut plan = Plan::default();
    if password && let Some(cipher) = &item.password {
        plan.fields.push(cipher);
        plan.password = true;
    }
    plan.fields
        .extend(item.uris.iter().take(uris).map(|uri| &uri.uri));
    plan.uris = plan.fields.len() - usize::from(plan.password);
    if notes && let Some(cipher) = &item.notes {
        plan.fields.push(cipher);
        plan.notes = true;
    }
    Ok(plan)
}

/// Read the fields of `selection` that `want` prints.
///
/// The absent check is made from the cache, before any request. One `decrypt` request, one
/// group under the item's key, is sent when there is something to decrypt. When a field of it
/// cannot be decrypted or is not UTF-8 the whole read fails: no partial item exists.
///
/// # Errors
///
/// [`GetError`].
pub fn get_item(
    selection: &Selection<'_>,
    decryptor: &mut impl Decryptor,
    want: Want,
) -> Result<ItemDetail, GetError> {
    let detail = ItemDetail {
        summary: selection.summary.clone(),
        has_totp: selection.has_totp,
        has_password: selection.has_password,
        password: None,
        uris: Vec::new(),
        notes: None,
    };
    match &selection.item.content {
        Content::Fields(item) => fields(selection, item, decryptor, want, detail),
        Content::Blob(blob) => sealed(selection, blob, decryptor, want, detail),
    }
}

/// The blob path: the username, password and folder are known from the selection; whether there
/// are notes or a URI is only known once the blob is open.
fn sealed(
    selection: &Selection<'_>,
    blob: &Blob,
    decryptor: &mut impl Decryptor,
    want: Want,
    mut detail: ItemDetail,
) -> Result<ItemDetail, GetError> {
    let absent = match want {
        Want::Field(Field::Username) => selection.summary.username.is_none(),
        Want::Field(Field::Password) => !selection.has_password,
        Want::Field(Field::Folder) => selection.summary.folder.is_none(),
        Want::Human | Want::Json | Want::Field(_) => false,
    };
    if absent {
        return Err(GetError::FieldAbsent);
    }
    let (password, uris, notes) = parts(want);
    if !(password || uris > 0 || notes) {
        return Ok(detail);
    }
    let request = BlobRequest {
        item_key: selection.item.item_key.as_ref(),
        blob,
        password,
        uris: uris > 0,
        notes,
    };
    let mut answers = decryptor.open_blobs(&[request])?;
    if answers.len() != 1 {
        return Err(GetError::Failed);
    }
    let Some(Ok(opened)) = answers.pop() else {
        return Err(GetError::ItemUndecryptable);
    };
    let text = |value: &Plaintext| value.as_utf8().is_some();
    if !opened
        .password
        .iter()
        .chain(&opened.uris)
        .chain(&opened.notes)
        .all(text)
    {
        return Err(GetError::ItemUndecryptable);
    }
    detail.password = opened.password;
    detail.uris = opened.uris.into_iter().take(uris).collect();
    detail.notes = opened.notes;
    let missing = match want {
        Want::Field(Field::Uri) => detail.uris.is_empty(),
        Want::Field(Field::Notes) => detail.notes.is_none(),
        Want::Human | Want::Json | Want::Field(_) => false,
    };
    if missing {
        return Err(GetError::FieldAbsent);
    }
    Ok(detail)
}

fn fields(
    selection: &Selection<'_>,
    item: &Fields,
    decryptor: &mut impl Decryptor,
    want: Want,
    mut detail: ItemDetail,
) -> Result<ItemDetail, GetError> {
    let plan = plan(selection, item, want)?;
    if plan.fields.is_empty() {
        return Ok(detail);
    }
    let groups = [DecryptGroup {
        item_key: selection.item.item_key.as_ref(),
        fields: plan.fields.clone(),
    }];
    let mut answers = decryptor.decrypt(&groups)?;
    if answers.len() != 1 || answers[0].len() != plan.fields.len() {
        return Err(GetError::Failed);
    }
    let mut values = Vec::with_capacity(plan.fields.len());
    for answer in answers.remove(0) {
        match answer {
            Ok(value) if value.as_utf8().is_some() => values.push(value),
            _ => return Err(GetError::ItemUndecryptable),
        }
    }
    let mut values = values.into_iter();
    if plan.password {
        detail.password = values.next();
    }
    detail.uris = values.by_ref().take(plan.uris).collect();
    if plan.notes {
        detail.notes = values.next();
    }
    Ok(detail)
}
