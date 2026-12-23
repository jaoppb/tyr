//! The read use cases: list the items and the folders of the cache with their names decrypted.
//!
//! Only names and usernames are decrypted, never a password, a TOTP seed, notes or a URI. Names
//! and usernames are PRIVATE (`threat-model.md` section 7): the summaries own strings that are
//! wiped on drop, as the lower-cased copies made to compare them are (`TM-MEM-15`), and `Debug`
//! prints identifiers and counts only.

use core::fmt;
use std::collections::HashMap;

use thiserror::Error;
use tyr_cipherstring::CipherString;
use tyr_vault_domain::{Content, FolderId, ItemId, LoginItem, Plaintext, VaultView};
use zeroize::Zeroizing;

use crate::uri::retain_matching;
use crate::{
    BlobRequest, CipherReader, DecryptError, DecryptGroup, Decryptor, DefaultMatch, FieldError,
    OpenedBlob, SnapshotStore, StoreError, UriMatcher, UriTarget, derive_lenient,
};

/// Why the snapshot could not be had.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
pub enum LoadError {
    /// There is no snapshot: the vault was never synced.
    #[error("the vault has not been synced")]
    NotSynced,
    /// The state could not be used.
    #[error(transparent)]
    Store(StoreError),
}

/// The whole cache, validated by the store, as the read view derived from its raw ciphers.
///
/// # Errors
///
/// [`LoadError::NotSynced`] when there is none, [`LoadError::Store`] otherwise.
pub fn load_view(
    store: &impl SnapshotStore,
    reader: &impl CipherReader,
) -> Result<VaultView, LoadError> {
    let snapshot = store
        .load()
        .map_err(LoadError::Store)?
        .ok_or(LoadError::NotSynced)?;
    let derived = derive_lenient(&snapshot.ciphers, reader);
    Ok(VaultView {
        synced_at: snapshot.synced_at,
        folders: snapshot.folders,
        items: derived.items,
        trashed: derived.trashed,
    })
}

/// Why a list failed. No variant carries data.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
pub enum ListError {
    /// The key is locked.
    #[error("the vault is locked")]
    Locked,
    /// The key's keeper did not answer.
    #[error("the key's keeper is not available")]
    Unavailable,
    /// The request failed.
    #[error("the request failed")]
    Failed,
    /// Something was sent to decrypt and not one value was usable.
    #[error("nothing could be decrypted")]
    Undecryptable,
}

impl From<DecryptError> for ListError {
    fn from(error: DecryptError) -> Self {
        match error {
            DecryptError::Locked => Self::Locked,
            DecryptError::Unavailable => Self::Unavailable,
            DecryptError::Failed => Self::Failed,
        }
    }
}

/// What `item list` keeps. Both values are compared after `str::to_lowercase`.
#[derive(Clone, PartialEq, Eq, Default)]
pub struct ItemFilter {
    /// Keep items whose name matches.
    pub name: Option<String>,
    /// Keep items whose folder's ID equals it or whose folder's name matches it.
    pub folder: Option<String>,
    /// Keep items with a URI that matches this URL (`--uri`).
    pub uri: Option<String>,
    /// The rule of a URI that has none (`cli.default_uri_match`).
    pub default_match: DefaultMatch,
    /// List the trashed items instead of the untrashed ones (`--trash`).
    pub trash: bool,
}

impl fmt::Debug for ItemFilter {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("ItemFilter(..)")
    }
}

/// One listed item.
#[derive(Clone, PartialEq, Eq)]
pub struct ItemSummary {
    /// The identifier.
    pub id: ItemId,
    /// The name. PRIVATE.
    pub name: Zeroizing<String>,
    /// The username. PRIVATE.
    pub username: Option<Zeroizing<String>>,
    /// The name of the folder. PRIVATE. `None` when the item has no folder, or when the folder
    /// is unknown or its name could not be decrypted.
    pub folder: Option<Zeroizing<String>>,
}

impl fmt::Debug for ItemSummary {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ItemSummary")
            .field("id", &self.id)
            .finish_non_exhaustive()
    }
}

/// The items listed, in order, and what was left out of the whole cache before the filters.
#[derive(Clone, PartialEq, Eq)]
pub struct ItemList {
    /// The items that were kept.
    pub items: Vec<ItemSummary>,
    /// Items left out because a field could not be decrypted.
    pub skipped_items: usize,
    /// Folders whose name could not be decrypted.
    pub skipped_folders: usize,
    /// URIs that could not be decrypted while matching `--uri`, and so were not checked.
    pub unchecked_uris: usize,
}

impl fmt::Debug for ItemList {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ItemList")
            .field("items", &self.items.len())
            .field("skipped_items", &self.skipped_items)
            .field("skipped_folders", &self.skipped_folders)
            .field("unchecked_uris", &self.unchecked_uris)
            .finish()
    }
}

/// One listed folder.
#[derive(Clone, PartialEq, Eq)]
pub struct FolderSummary {
    /// The identifier.
    pub id: FolderId,
    /// The name. PRIVATE.
    pub name: Zeroizing<String>,
}

impl fmt::Debug for FolderSummary {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("FolderSummary")
            .field("id", &self.id)
            .finish_non_exhaustive()
    }
}

/// The folders listed, in order, and how many were left out.
#[derive(Clone, PartialEq, Eq)]
pub struct FolderList {
    /// The folders that were kept.
    pub folders: Vec<FolderSummary>,
    /// Folders left out because the name could not be decrypted.
    pub skipped: usize,
}

impl fmt::Debug for FolderList {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("FolderList")
            .field("folders", &self.folders.len())
            .field("skipped", &self.skipped)
            .finish()
    }
}

type Answers = Vec<Vec<Result<Plaintext, FieldError>>>;

fn owned(text: &str) -> Zeroizing<String> {
    Zeroizing::new(text.to_owned())
}

/// The lower-cased copy that a comparison or a sort looks at.
pub fn lower(text: &str) -> Zeroizing<String> {
    Zeroizing::new(text.to_lowercase())
}

/// A usable value: decrypted, and text.
fn text(answer: &Result<Plaintext, FieldError>) -> Option<Zeroizing<String>> {
    match answer {
        Ok(plain) => plain.as_utf8().map(owned),
        Err(FieldError) => None,
    }
}

/// Check the answer has the shape of the request.
fn shaped(answers: &Answers, groups: &[DecryptGroup<'_>]) -> bool {
    answers.len() == groups.len()
        && answers
            .iter()
            .zip(groups)
            .all(|(answer, group)| answer.len() == group.fields.len())
}

/// Send `groups` and return the answers; the decryptor is not called when there is nothing to
/// decrypt.
fn request(
    decryptor: &mut impl Decryptor,
    groups: &[DecryptGroup<'_>],
) -> Result<Answers, ListError> {
    let sent: usize = groups.iter().map(|group| group.fields.len()).sum();
    if sent == 0 {
        return Ok(Vec::new());
    }
    let answers = decryptor.decrypt(groups)?;
    if !shaped(&answers, groups) {
        return Err(ListError::Failed);
    }
    Ok(answers)
}

fn usable(answers: &Answers) -> bool {
    answers
        .iter()
        .flatten()
        .any(|answer| text(answer).is_some())
}

/// [`request`], failing with `Undecryptable` when something was sent and not one value was usable.
fn ask(decryptor: &mut impl Decryptor, groups: &[DecryptGroup<'_>]) -> Result<Answers, ListError> {
    let answers = request(decryptor, groups)?;
    if groups.iter().any(|group| !group.fields.is_empty()) && !usable(&answers) {
        return Err(ListError::Undecryptable);
    }
    Ok(answers)
}

/// Open the blobs of `items` for their names and usernames; the decryptor is not called when
/// there is none.
fn open(
    decryptor: &mut impl Decryptor,
    items: &[LoginItem],
) -> Result<Vec<Option<OpenedBlob>>, ListError> {
    let requests: Vec<BlobRequest<'_>> = items
        .iter()
        .filter_map(|item| match &item.content {
            Content::Blob(blob) => Some(BlobRequest {
                item_key: item.item_key.as_ref(),
                blob,
                password: false,
                uris: false,
                notes: false,
            }),
            Content::Fields(_) => None,
        })
        .collect();
    if requests.is_empty() {
        return Ok(Vec::new());
    }
    let answers = decryptor.open_blobs(&requests)?;
    if answers.len() != requests.len() {
        return Err(ListError::Failed);
    }
    Ok(answers.into_iter().map(Result::ok).collect())
}

/// The decrypted folder names, in the order of the snapshot, and the answers that follow the
/// folder group. `answers[0]` is the folder group when there are folders.
fn folder_names(
    snapshot: &VaultView,
    first: Option<&Vec<Result<Plaintext, FieldError>>>,
) -> Vec<Option<Zeroizing<String>>> {
    match first {
        Some(answers) if !snapshot.folders.is_empty() => answers.iter().map(text).collect(),
        _ => Vec::new(),
    }
}

fn folder_group(snapshot: &VaultView) -> Option<DecryptGroup<'_>> {
    (!snapshot.folders.is_empty()).then(|| DecryptGroup {
        item_key: None,
        fields: snapshot.folders.iter().map(|folder| &folder.name).collect(),
    })
}

/// One item whose key, name and username were decrypted.
pub struct Row<'a> {
    pub item: &'a LoginItem,
    pub name: Zeroizing<String>,
    pub username: Option<Zeroizing<String>>,
    pub folder: Option<Zeroizing<String>>,
    pub has_password: bool,
    pub has_totp: bool,
}

impl Row<'_> {
    pub fn summary(&self) -> ItemSummary {
        ItemSummary {
            id: self.item.id.clone(),
            name: self.name.clone(),
            username: self.username.clone(),
            folder: self.folder.clone(),
        }
    }
}

/// The decrypted names and usernames of a whole snapshot, and what was left out.
pub struct Decoded<'a> {
    pub rows: Vec<Row<'a>>,
    /// The items left out because a field could not be decrypted.
    pub skipped_ids: Vec<&'a ItemId>,
    pub skipped_folders: usize,
}

/// Decrypt what `item list` shows, in one `decrypt` call: a group of the folder names under the
/// user key, and one group per item with the item's key holding its name and its username. The
/// blob items are opened in one more call, for the same two values. Nothing else is sent. An item
/// with an undecryptable key, name or username (or blob) is left out and counted; a
/// folder with an undecryptable name is counted and its items show no folder. The decryptor is
/// not called when there is nothing to decrypt.
pub fn decode<'a>(
    snapshot: &'a VaultView,
    items: &'a [LoginItem],
    decryptor: &mut impl Decryptor,
) -> Result<Decoded<'a>, ListError> {
    let mut groups: Vec<DecryptGroup<'_>> = Vec::new();
    groups.extend(folder_group(snapshot));
    let offset = groups.len();
    for item in items {
        let Content::Fields(held) = &item.content else {
            continue;
        };
        let mut fields: Vec<&CipherString> = vec![&held.name];
        fields.extend(held.username.as_ref());
        groups.push(DecryptGroup {
            item_key: item.item_key.as_ref(),
            fields,
        });
    }
    let answers = request(decryptor, &groups)?;
    let blobs = open(decryptor, items)?;
    let sent = groups.iter().any(|group| !group.fields.is_empty()) || !blobs.is_empty();
    let opened_text = blobs
        .iter()
        .flatten()
        .any(|opened| opened.name.as_utf8().is_some());
    if sent && !usable(&answers) && !opened_text {
        return Err(ListError::Undecryptable);
    }
    let names = folder_names(snapshot, answers.first());
    let folder_name: HashMap<&FolderId, Option<&Zeroizing<String>>> = snapshot
        .folders
        .iter()
        .zip(&names)
        .map(|(folder, name)| (&folder.id, name.as_ref()))
        .collect();
    let skipped_folders = names.iter().filter(|name| name.is_none()).count();

    let mut rows = Vec::new();
    let mut skipped_ids = Vec::new();
    let mut field_answers = answers.iter().skip(offset);
    let mut blob_answers = blobs.into_iter();
    for item in items {
        let values = match &item.content {
            Content::Fields(held) => field_answers.next().map(|answer| {
                let name = answer.first().and_then(text);
                let username = if held.username.is_some() {
                    answer.get(1).and_then(text).map(Some)
                } else {
                    Some(None)
                };
                (name, username, held.password.is_some(), held.totp.is_some())
            }),
            Content::Blob(_) => blob_answers.next().flatten().map(|opened| {
                let name = opened.name.as_utf8().map(owned);
                let username = opened
                    .username
                    .as_ref()
                    .map_or(Some(None), |value| value.as_utf8().map(owned).map(Some));
                (name, username, opened.has_password, opened.has_totp)
            }),
        };
        let Some((Some(name), Some(username), has_password, has_totp)) = values else {
            skipped_ids.push(&item.id);
            continue;
        };
        let folder = item
            .folder_id
            .as_ref()
            .and_then(|id| folder_name.get(id).copied().flatten())
            .cloned();
        rows.push(Row {
            item,
            name,
            username,
            folder,
            has_password,
            has_totp,
        });
    }
    Ok(Decoded {
        rows,
        skipped_ids,
        skipped_folders,
    })
}

/// Whether `folder` is the folder of `row`: its ID, or its name after lower-casing. `wanted` is
/// already lower-cased.
pub fn in_folder(row: &Row<'_>, wanted: &str) -> bool {
    let by_id = row
        .item
        .folder_id
        .as_ref()
        .is_some_and(|id| id.as_str() == wanted);
    let by_name = row
        .folder
        .as_ref()
        .is_some_and(|name| lower(name).as_str() == wanted);
    by_id || by_name
}

/// The order of every listing: lower-cased name, name, username (none first), ID.
pub fn sort_summaries(items: &mut [ItemSummary]) {
    items.sort_by(|a, b| {
        lower(&a.name)
            .as_str()
            .cmp(lower(&b.name).as_str())
            .then_with(|| a.name.as_str().cmp(b.name.as_str()))
            .then_with(|| {
                a.username
                    .as_ref()
                    .map(|name| name.as_str())
                    .cmp(&b.username.as_ref().map(|name| name.as_str()))
            })
            .then_with(|| a.id.as_str().cmp(b.id.as_str()))
    });
}

/// List the login items of `snapshot` with decrypted names, usernames and folder names.
///
/// One decrypt call (see [`decode`]). The filters are applied after decryption. The counts are
/// of the whole cache. With `uri`, one more request asks the agent which of the remaining items
/// have a matching URI.
///
/// # Errors
///
/// [`ListError`].
pub fn list_items(
    snapshot: &VaultView,
    agent: &mut (impl Decryptor + UriMatcher),
    filter: &ItemFilter,
) -> Result<ItemList, ListError> {
    let items = if filter.trash {
        &snapshot.trashed
    } else {
        &snapshot.items
    };
    let decoded = decode(snapshot, items, agent)?;
    let name_filter = filter.name.as_deref().map(lower);
    let folder_filter = filter.folder.as_deref().map(lower);
    let rows: Vec<&Row<'_>> = decoded
        .rows
        .iter()
        .filter(|row| {
            name_filter
                .as_ref()
                .is_none_or(|wanted| lower(&row.name) == *wanted)
        })
        .filter(|row| {
            folder_filter
                .as_ref()
                .is_none_or(|wanted| in_folder(row, wanted))
        })
        .collect();
    let (rows, unchecked_uris) = match &filter.uri {
        Some(url) => {
            let target = UriTarget {
                url: url.clone(),
                default_match: filter.default_match,
            };
            retain_matching(rows, &target, agent)?
        }
        None => (rows, 0),
    };
    let mut items: Vec<ItemSummary> = rows.into_iter().map(Row::summary).collect();
    sort_summaries(&mut items);
    Ok(ItemList {
        items,
        skipped_items: decoded.skipped_ids.len(),
        skipped_folders: decoded.skipped_folders,
        unchecked_uris,
    })
}

/// List the folders of `snapshot` with decrypted names.
///
/// One decrypt call under the user key. A folder whose name cannot be decrypted is left out and counted. The decryptor is not called
/// when there are no folders.
///
/// # Errors
///
/// [`ListError`].
pub fn list_folders(
    snapshot: &VaultView,
    decryptor: &mut impl Decryptor,
) -> Result<FolderList, ListError> {
    let groups: Vec<DecryptGroup<'_>> = folder_group(snapshot).into_iter().collect();
    let answers = ask(decryptor, &groups)?;
    let names = folder_names(snapshot, answers.first());
    let mut folders = Vec::new();
    let mut skipped = 0;
    for (folder, name) in snapshot.folders.iter().zip(names) {
        match name {
            Some(name) => folders.push(FolderSummary {
                id: folder.id.clone(),
                name,
            }),
            None => skipped += 1,
        }
    }
    folders.sort_by(|a, b| {
        lower(&a.name)
            .as_str()
            .cmp(lower(&b.name).as_str())
            .then_with(|| a.name.as_str().cmp(b.name.as_str()))
            .then_with(|| a.id.as_str().cmp(b.id.as_str()))
    });
    Ok(FolderList { folders, skipped })
}
