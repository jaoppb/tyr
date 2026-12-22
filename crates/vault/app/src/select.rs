//! Select one item by ID or name (`cli-surface.md` section 6).
//!
//! The same decrypt call as `item list`: the names of the folders and the names and usernames of
//! the items, nothing else. `Debug` of the selector prints nothing and no error carries a name
//! (`TM-LEAK-2`).

use core::fmt;

use thiserror::Error;
use tyr_vault_domain::{ItemId, LoginItem, VaultView};

use crate::list::{ItemSummary, ListError, Row, decode, in_folder, sort_summaries};
use crate::uri::retain_matching;
use crate::{Decryptor, DefaultMatch, UriMatcher, UriTarget};

/// What the user typed to pick an item. The values are PRIVATE: `Debug` prints none.
#[derive(Clone, PartialEq, Eq)]
pub struct Selector {
    /// An item ID (hex of either case) or a name.
    pub item: String,
    /// `--username`: keep candidates whose username equals it, after lower-casing.
    pub username: Option<String>,
    /// `--folder`: a folder ID, or a folder name after lower-casing.
    pub folder: Option<String>,
    /// `--uri`: keep candidates with a URI that matches it.
    pub uri: Option<String>,
    /// The rule of a URI that has none (`cli.default_uri_match`).
    pub default_match: DefaultMatch,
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
    /// URIs that could not be decrypted while matching, and so were not checked.
    pub unchecked_uris: usize,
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
        /// URIs that were not checked.
        unchecked_uris: usize,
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
        /// URIs that were not checked.
        unchecked_uris: usize,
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
/// only if no item of the cache has that ID is it tried further. When it contains `://` it is a
/// URL: the candidates are the items with a URI that matches it, and only if none does is it tried
/// as a name. A name matches when both sides are equal after `str::to_lowercase`. `username` and
/// `folder` narrow the candidates always, also after an ID or a URL, and `uri` narrows what is
/// left. An ID whose item could not be decrypted is [`SelectError::ItemUndecryptable`], with no
/// fallback to a name.
///
/// # Errors
///
/// [`SelectError`].
pub fn select_item<'a>(
    snapshot: &'a VaultView,
    agent: &mut (impl Decryptor + UriMatcher),
    selector: &Selector,
) -> Result<Selection<'a>, SelectError> {
    let decoded = decode(snapshot, &snapshot.items, agent)?;
    let skipped_items = decoded.skipped_ids.len();
    let skipped_folders = decoded.skipped_folders;
    let mut unchecked_uris = 0;

    // Not the shape of a UUID is an answer here (a name), not an error to report.
    // arch-lint: allow(no-silent-result-drop)
    let by_id: Option<ItemId> = ItemId::parse(&selector.item).ok();
    let mut candidates: Vec<&Row<'_>> = Vec::new();
    let mut found = false;
    if let Some(id) = &by_id {
        candidates = decoded
            .rows
            .iter()
            .filter(|row| &row.item.id == id)
            .collect();
        found = !candidates.is_empty();
        if !found && decoded.skipped_ids.contains(&id) {
            return Err(SelectError::ItemUndecryptable {
                skipped_items,
                skipped_folders,
            });
        }
    }
    if !found && selector.item.contains("://") {
        let target = UriTarget {
            url: selector.item.clone(),
            default_match: selector.default_match,
        };
        let (matched, unchecked) = retain_matching(decoded.rows.iter().collect(), &target, agent)?;
        unchecked_uris += unchecked;
        found = !matched.is_empty();
        candidates = matched;
    }
    if !found {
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
    if let Some(url) = &selector.uri {
        let target = UriTarget {
            url: url.clone(),
            default_match: selector.default_match,
        };
        let (matched, unchecked) = retain_matching(candidates, &target, agent)?;
        unchecked_uris += unchecked;
        candidates = matched;
    }
    match candidates.as_slice() {
        [] => Err(SelectError::NoMatch {
            skipped_items,
            skipped_folders,
            unchecked_uris,
        }),
        [row] => Ok(Selection {
            item: row.item,
            summary: row.summary(),
            skipped_items,
            skipped_folders,
            unchecked_uris,
        }),
        _ => {
            let mut summaries: Vec<ItemSummary> =
                candidates.iter().map(|row| row.summary()).collect();
            sort_summaries(&mut summaries);
            Err(SelectError::Ambiguous {
                candidates: summaries.into_iter().map(|summary| summary.id).collect(),
                skipped_items,
                skipped_folders,
                unchecked_uris,
            })
        }
    }
}
