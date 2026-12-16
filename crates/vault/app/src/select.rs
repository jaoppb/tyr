//! Select one item by ID or name (`cli-surface.md` section 6).
//!
//! The same decrypt call as `item list`: the names of the folders and the names and usernames of
//! the items, nothing else. `Debug` of the selector prints nothing and no error carries a name
//! (`TM-LEAK-2`).

use core::fmt;

use thiserror::Error;
use tyr_vault_domain::{ItemId, LoginItem, Snapshot};

use crate::Decryptor;
use crate::list::{ItemSummary, ListError, Row, decode, in_folder, sort_summaries};

/// What the user typed to pick an item. The values are PRIVATE: `Debug` prints none.
#[derive(Clone, PartialEq, Eq)]
pub struct Selector {
    /// An item ID (hex of either case) or a name.
    pub item: String,
    /// `--username`: keep candidates whose username equals it, after lower-casing.
    pub username: Option<String>,
    /// `--folder`: a folder ID, or a folder name after lower-casing.
    pub folder: Option<String>,
}

impl fmt::Debug for Selector {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Selector(..)")
    }
}

/// The item that was selected, and what was left out of the whole cache while looking.
pub struct Selection<'a> {
    /// The cached item, still encrypted.
    pub item: &'a LoginItem,
    /// Its decrypted name, username and folder name.
    pub summary: ItemSummary,
    /// Items left out because a field could not be decrypted.
    pub skipped_items: usize,
    /// Folders whose name could not be decrypted.
    pub skipped_folders: usize,
}

impl fmt::Debug for Selection<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Selection")
            .field("id", &self.item.id)
            .finish_non_exhaustive()
    }
}

/// Why no single item was selected. Names are never carried; the counts of what was left out
/// travel with every outcome that follows a decrypt, so the caller can warn.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum SelectError {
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
    /// The ID names an item of the cache that could not be decrypted.
    #[error("the item could not be decrypted")]
    ItemUndecryptable {
        /// Items left out.
        skipped_items: usize,
        /// Folders without a usable name.
        skipped_folders: usize,
    },
    /// No item matches.
    #[error("no item matches")]
    NoMatch {
        /// Items left out.
        skipped_items: usize,
        /// Folders without a usable name.
        skipped_folders: usize,
    },
    /// More than one item matches.
    #[error("more than one item matches")]
    Ambiguous {
        /// The candidates, in the order of `item list`; at least two.
        candidates: Vec<ItemId>,
        /// Items left out.
        skipped_items: usize,
        /// Folders without a usable name.
        skipped_folders: usize,
    },
}

impl From<ListError> for SelectError {
    fn from(error: ListError) -> Self {
        match error {
            ListError::Locked => Self::Locked,
            ListError::Unavailable => Self::Unavailable,
            ListError::Failed => Self::Failed,
            ListError::Undecryptable => Self::Undecryptable,
        }
    }
}

/// Select the one item `selector` names.
///
/// When `selector.item` has the shape of a UUID the candidates are the items with that ID, and
/// only if no item of the cache has that ID is it tried as a name. A name matches when both
/// sides are equal after `str::to_lowercase`. `username` and `folder` narrow the candidates
/// always, also after an ID. An ID whose item could not be decrypted is
/// [`SelectError::ItemUndecryptable`], with no fallback to a name.
///
/// # Errors
///
/// [`SelectError`].
pub fn select_item<'a>(
    snapshot: &'a Snapshot,
    decryptor: &mut impl Decryptor,
    selector: &Selector,
) -> Result<Selection<'a>, SelectError> {
    let decoded = decode(snapshot, decryptor)?;
    let skipped_items = decoded.skipped_ids.len();
    let skipped_folders = decoded.skipped_folders;

    // Not the shape of a UUID is an answer here (a name), not an error to report.
    // arch-lint: allow(no-silent-result-drop)
    let by_id: Option<ItemId> = ItemId::parse(&selector.item).ok();
    let mut candidates: Vec<&Row<'_>> = Vec::new();
    let mut by_id_found = false;
    if let Some(id) = &by_id {
        candidates = decoded
            .rows
            .iter()
            .filter(|row| &row.item.id == id)
            .collect();
        by_id_found = !candidates.is_empty();
        if !by_id_found && decoded.skipped_ids.contains(&id) {
            return Err(SelectError::ItemUndecryptable {
                skipped_items,
                skipped_folders,
            });
        }
    }
    if !by_id_found {
        let wanted = selector.item.to_lowercase();
        candidates = decoded
            .rows
            .iter()
            .filter(|row| row.name.to_lowercase() == wanted)
            .collect();
    }
    if let Some(wanted) = selector.username.as_deref().map(str::to_lowercase) {
        candidates.retain(|row| {
            row.username
                .as_ref()
                .is_some_and(|username| username.to_lowercase() == wanted)
        });
    }
    if let Some(wanted) = selector.folder.as_deref().map(str::to_lowercase) {
        candidates.retain(|row| in_folder(row, &wanted));
    }
    match candidates.as_slice() {
        [] => Err(SelectError::NoMatch {
            skipped_items,
            skipped_folders,
        }),
        [row] => Ok(Selection {
            item: row.item,
            summary: row.summary(),
            skipped_items,
            skipped_folders,
        }),
        _ => {
            let mut summaries: Vec<ItemSummary> =
                candidates.iter().map(|row| row.summary()).collect();
            sort_summaries(&mut summaries);
            Err(SelectError::Ambiguous {
                candidates: summaries.into_iter().map(|summary| summary.id).collect(),
                skipped_items,
                skipped_folders,
            })
        }
    }
}
