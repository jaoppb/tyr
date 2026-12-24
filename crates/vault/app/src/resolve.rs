//! The item a write names (`cli-surface.md` sections 3.18, 3.21 to 3.23): by ID any stored
//! object, refused by name of the reason before any narrowing flag; by name or URL a personal,
//! untrashed login. A write resolves this once when it is checked and again in its turn, against
//! the cache as it then is (`local-state.md` section 7).

use thiserror::Error;
use tyr_vault_domain::{Content, ItemId, LoginItem, Snapshot, VaultView};

use crate::{
    CipherEditor, CipherTargets, Decryptor, SelectError, Selection, Selector, UriMatcher,
    WriteRefusal, folder_by_id, select_item, write_target,
};

/// The item a write goes to, and what was left out of the cache while looking for it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Target {
    /// Its ID, the only thing of it that a request names.
    pub id: ItemId,
    /// Items left out because a field could not be decrypted.
    pub skipped_items: usize,
    /// Folders whose name could not be decrypted.
    pub skipped_folders: usize,
    /// URIs that could not be decrypted while matching.
    pub unchecked_uris: usize,
}

impl Target {
    const fn exact(id: ItemId) -> Self {
        Self {
            id,
            skipped_items: 0,
            skipped_folders: 0,
            unchecked_uris: 0,
        }
    }

    fn of(selection: &Selection<'_>) -> Self {
        Self {
            id: selection.item.id.clone(),
            skipped_items: selection.skipped_items,
            skipped_folders: selection.skipped_folders,
            unchecked_uris: selection.unchecked_uris,
        }
    }
}

/// Why no item can be written. No variant carries data but the selection's own.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum TargetError {
    /// The object named by ID is one `tyr` does not write.
    #[error(transparent)]
    Refused(#[from] WriteRefusal),
    /// The object holds a value in an encryption format `tyr` does not write.
    #[error("the item holds a value in an unsupported encryption format")]
    UnsupportedEncryption,
    /// The object named by ID cannot be read.
    #[error("the item could not be decrypted")]
    ItemUndecryptable,
    /// The ID is not in the cache: the item may be new on the server. The counts are those of the
    /// selection that then found nothing.
    #[error("no cached item has that ID")]
    NotCached {
        /// Items left out.
        skipped_items: usize,
        /// Folders without a usable name.
        skipped_folders: usize,
        /// URIs that were not checked.
        unchecked_uris: usize,
    },
    /// The selection ended in no item, or in several.
    #[error(transparent)]
    Select(#[from] SelectError),
}

/// `<item>` when it has the shape of an ID.
fn as_id(item: &str) -> Option<ItemId> {
    // Not the shape of an ID is an answer here (a name or a URL), not an error to report.
    // arch-lint: allow(no-silent-result-drop)
    ItemId::parse(item).ok()
}

/// The selection, where no match for something shaped like an ID is [`TargetError::NotCached`].
fn chosen(
    result: Result<Selection<'_>, SelectError>,
    looks_like_id: bool,
) -> Result<Selection<'_>, TargetError> {
    result.map_err(|error| match error {
        SelectError::NoMatch {
            skipped_items,
            skipped_folders,
            unchecked_uris,
        } if looks_like_id => TargetError::NotCached {
            skipped_items,
            skipped_folders,
            unchecked_uris,
        },
        other => TargetError::Select(other),
    })
}

/// The item `item edit` changes.
///
/// # Errors
///
/// [`TargetError`]; a blob cipher is read and listed like any login, and never written.
pub fn edit_target<R: CipherTargets + CipherEditor>(
    snapshot: &Snapshot,
    view: &VaultView,
    selector: &Selector,
    agent: &mut (impl Decryptor + UriMatcher),
    reader: &R,
) -> Result<Target, TargetError> {
    let id = as_id(&selector.item);
    let found = match &id {
        Some(id) => write_target(&snapshot.ciphers, id, reader)?,
        None => None,
    };
    let items: Vec<LoginItem> = if let Some(found) = &found {
        found.require_editable()?;
        found.require_untrashed()?;
        if reader.has_unsupported_encryption(found.cipher) {
            return Err(TargetError::UnsupportedEncryption);
        }
        let item = view
            .items
            .iter()
            .find(|item| Some(&item.id) == id.as_ref())
            .ok_or(TargetError::ItemUndecryptable)?;
        vec![item.clone()]
    } else {
        // An item that cannot be written back is no candidate of a name or a URL.
        let refused: Vec<ItemId> = snapshot
            .ciphers
            .iter()
            .filter(|cipher| reader.has_unsupported_encryption(cipher))
            .filter_map(|cipher| reader.id(cipher))
            .collect();
        view.items
            .iter()
            .filter(|item| !refused.contains(&item.id))
            .cloned()
            .collect()
    };
    let candidates = VaultView {
        synced_at: view.synced_at,
        folders: view.folders.clone(),
        items,
        trashed: Vec::new(),
    };
    let unsynced = found.is_none() && id.is_some();
    let selection = chosen(select_item(&candidates, agent, selector), unsynced)?;
    if matches!(selection.item.content, Content::Blob(_)) {
        return Err(WriteRefusal::ReadOnlyFormat.into());
    }
    Ok(Target::of(&selection))
}

/// Whether narrowing by the values of `selector` needs a decryption.
fn needs_decryption(selector: &Selector, view: &VaultView) -> bool {
    selector.username.is_some()
        || selector.uri.is_some()
        || selector
            .folder
            .as_deref()
            .is_some_and(|folder| folder_by_id(&view.folders, folder).is_none())
}

/// Whether [`delete_target`] needs the key.
///
/// It does not when the item is named by the ID of a cached object and no narrowing value needs a
/// decryption. The refusals of an ID come out of here, so that they precede any unlock.
///
/// # Errors
///
/// [`TargetError::Refused`].
pub fn delete_needs_key(
    snapshot: &Snapshot,
    view: &VaultView,
    selector: &Selector,
    permanent: bool,
    reader: &impl CipherTargets,
) -> Result<bool, TargetError> {
    let Some(id) = as_id(&selector.item) else {
        return Ok(true);
    };
    let Some(found) = write_target(&snapshot.ciphers, &id, reader)? else {
        return Ok(true);
    };
    if !permanent {
        found.require_untrashed()?;
    }
    Ok(needs_decryption(selector, view))
}

/// The item `item delete` moves to the trash, or removes for good with `permanent`. With no
/// decryption to make (see [`delete_needs_key`]) `agent` is never asked.
///
/// # Errors
///
/// [`TargetError`].
pub fn delete_target(
    snapshot: &Snapshot,
    view: &VaultView,
    selector: &Selector,
    permanent: bool,
    agent: &mut (impl Decryptor + UriMatcher),
    reader: &impl CipherTargets,
) -> Result<Target, TargetError> {
    let id = as_id(&selector.item);
    if let Some(id) = &id
        && let Some(found) = write_target(&snapshot.ciphers, id, reader)?
    {
        if !permanent {
            found.require_untrashed()?;
        }
        if !needs_decryption(selector, view) {
            let wanted = selector
                .folder
                .as_deref()
                .and_then(|folder| folder_by_id(&view.folders, folder));
            if wanted.is_some() && wanted != found.folder_id {
                return Err(TargetError::Select(SelectError::NoMatch {
                    skipped_items: 0,
                    skipped_folders: 0,
                    unchecked_uris: 0,
                }));
            }
            return Ok(Target::exact(id.clone()));
        }
        // The values narrow this one item, trashed or not, by the rules of section 6.
        let item = view
            .items
            .iter()
            .chain(&view.trashed)
            .find(|item| item.id == *id)
            .ok_or(TargetError::ItemUndecryptable)?;
        let one = VaultView {
            synced_at: view.synced_at,
            folders: view.folders.clone(),
            items: vec![item.clone()],
            trashed: Vec::new(),
        };
        let selection = chosen(select_item(&one, agent, selector), false)?;
        return Ok(Target::of(&selection));
    }
    // Not the ID of a cached object: a URL or a name, among the untrashed logins.
    let selection = chosen(select_item(view, agent, selector), id.is_some())?;
    Ok(Target::of(&selection))
}

/// The refusals of `item restore`, which takes an ID and never needs the key.
///
/// # Errors
///
/// [`TargetError`].
pub fn restore_target(
    snapshot: &Snapshot,
    id: &ItemId,
    reader: &impl CipherTargets,
) -> Result<(), TargetError> {
    write_target(&snapshot.ciphers, id, reader)?
        .ok_or(TargetError::NotCached {
            skipped_items: 0,
            skipped_folders: 0,
            unchecked_uris: 0,
        })?
        .require_trashed()?;
    Ok(())
}
