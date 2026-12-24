//! Select one item by ID or name (`cli-surface.md` section 6).
//!
//! The same decrypt call as `item list`: the names of the folders and the names and usernames of
//! the items, nothing else. `Debug` of the selector prints nothing and no error carries a name
//! (`TM-LEAK-2`).

use core::fmt;
use std::collections::BTreeMap;

use thiserror::Error;
use tyr_vault_domain::{ItemId, LoginItem, VaultView};
use zeroize::Zeroizing;

use crate::list::{Decoded, ItemSummary, ListError, Row, decode, in_folder, lower, sort_summaries};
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
    /// Whether the item stores a password.
    pub has_password: bool,
    /// Whether the item stores a TOTP secret.
    pub has_totp: bool,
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

/// One item that can be chosen, with what was learnt of it while decrypting.
struct Offer<'a> {
    item: &'a LoginItem,
    summary: ItemSummary,
    has_password: bool,
    has_totp: bool,
}

/// The items `selector` leads to, before anyone chooses among them.
pub struct Candidates<'a> {
    /// The items: in the order of `item list` when exact, best match first when fuzzy.
    offers: Vec<Offer<'a>>,
    /// Nothing matched exactly and these are fuzzy name matches: none is used unconfirmed.
    pub fuzzy: bool,
    /// Items left out because a field could not be decrypted.
    pub skipped_items: usize,
    /// Folders whose name could not be decrypted.
    pub skipped_folders: usize,
    /// URIs that could not be decrypted while matching, and so were not checked.
    pub unchecked_uris: usize,
}

impl fmt::Debug for Candidates<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Candidates")
            .field("offers", &self.offers.len())
            .field("fuzzy", &self.fuzzy)
            .finish_non_exhaustive()
    }
}

impl<'a> Candidates<'a> {
    /// The summaries of the candidates, in the order to offer them.
    pub fn summaries(&self) -> impl ExactSizeIterator<Item = &ItemSummary> {
        self.offers.iter().map(|offer| &offer.summary)
    }

    /// The selection of candidate `index`, as confirmed by whoever chose it.
    #[must_use]
    pub fn choose(&self, index: usize) -> Option<Selection<'a>> {
        let offer = self.offers.get(index)?;
        Some(Selection {
            item: offer.item,
            summary: offer.summary.clone(),
            has_password: offer.has_password,
            has_totp: offer.has_totp,
            skipped_items: self.skipped_items,
            skipped_folders: self.skipped_folders,
            unchecked_uris: self.unchecked_uris,
        })
    }

    /// The selection when nobody is asked: the only exact match. A fuzzy match, even a single
    /// one, is never used.
    ///
    /// # Errors
    ///
    /// [`SelectError::NoMatch`] or [`SelectError::Ambiguous`].
    pub fn unattended(&self) -> Result<Selection<'a>, SelectError> {
        let &Self {
            skipped_items,
            skipped_folders,
            unchecked_uris,
            ..
        } = self;
        let no_match = SelectError::NoMatch {
            skipped_items,
            skipped_folders,
            unchecked_uris,
        };
        if self.fuzzy {
            return Err(no_match);
        }
        match self.offers.as_slice() {
            [] => Err(no_match),
            [_] => self.choose(0).ok_or(no_match),
            _ => Err(SelectError::Ambiguous {
                candidates: self.summaries().map(|summary| summary.id.clone()).collect(),
                skipped_items,
                skipped_folders,
                unchecked_uris,
            }),
        }
    }
}

/// How well `name` matches `wanted`, both lower-cased; less is better: a prefix, then a
/// substring, then the tightest subsequence. `None` when `wanted` is empty or not a
/// subsequence of `name`.
fn fuzzy_rank(name: &str, wanted: &str) -> Option<(u8, usize)> {
    if wanted.is_empty() {
        return None;
    }
    if name.starts_with(wanted) {
        return Some((0, 0));
    }
    if name.contains(wanted) {
        return Some((1, 0));
    }
    let name: Zeroizing<Vec<char>> = Zeroizing::new(name.chars().collect());
    let wanted: Zeroizing<Vec<char>> = Zeroizing::new(wanted.chars().collect());
    (0..name.len())
        .filter(|&start| name[start] == wanted[0])
        .filter_map(|start| {
            let mut next = 0;
            name[start..].iter().position(|c| {
                if *c == wanted[next] {
                    next += 1;
                }
                next == wanted.len()
            })
        })
        .min()
        .map(|span| (2, span))
}

/// Find the items `selector` names.
///
/// When `selector.item` has the shape of a UUID the candidates are the items with that ID, and
/// only if no item of the cache has that ID is it tried further. When it contains `://` it is a
/// URL: the candidates are the items with a URI that matches it, and only if none does is it tried
/// as a name. A name matches when both sides are equal after `str::to_lowercase`. `username` and
/// `folder` narrow the candidates always, also after an ID or a URL, and `uri` narrows what is
/// left. An ID whose item could not be decrypted is [`SelectError::ItemUndecryptable`], with no
/// fallback to a name.
///
/// With `fuzzy`, when no item matches, the candidates are instead the items whose name has the
/// text of `selector.item` as a subsequence, narrowed by the same three values.
///
/// # Errors
///
/// [`SelectError`], without [`SelectError::NoMatch`] and [`SelectError::Ambiguous`]: those are
/// for [`Candidates::unattended`] to say.
pub fn find_candidates<'a>(
    snapshot: &'a VaultView,
    agent: &mut (impl Decryptor + UriMatcher),
    selector: &Selector,
    fuzzy: bool,
) -> Result<Candidates<'a>, SelectError> {
    let decoded = decode(snapshot, &snapshot.items, agent)?;
    let skipped_items = decoded.skipped_ids.len();
    let skipped_folders = decoded.skipped_folders;
    let mut unchecked_uris = 0;

    let (candidates, unchecked) = named(&decoded, selector, agent)?;
    unchecked_uris += unchecked;
    let (mut candidates, unchecked) = narrow(candidates, selector, agent)?;
    unchecked_uris += unchecked;
    let mut is_fuzzy = false;
    if candidates.is_empty() && fuzzy {
        let wanted = lower(&selector.item);
        let ranked: Vec<&Row<'_>> = decoded
            .rows
            .iter()
            // An exact name was already tried and narrowed away.
            .filter(|row| lower(&row.name) != wanted)
            .filter(|row| fuzzy_rank(&lower(&row.name), &wanted).is_some())
            .collect();
        let (matched, unchecked) = narrow(ranked, selector, agent)?;
        unchecked_uris += unchecked;
        is_fuzzy = !matched.is_empty();
        candidates = matched;
    }
    let rows: BTreeMap<&str, &Row<'_>> = candidates
        .iter()
        .map(|row| (row.item.id.as_str(), *row))
        .collect();
    let mut summaries: Vec<ItemSummary> = candidates.iter().map(|row| row.summary()).collect();
    sort_summaries(&mut summaries);
    if is_fuzzy {
        let wanted = lower(&selector.item);
        // Stable: ties keep the order of `item list`.
        summaries.sort_by_cached_key(|summary| fuzzy_rank(&lower(&summary.name), &wanted));
    }
    let offers = summaries
        .into_iter()
        .filter_map(|summary| {
            let row = rows.get(summary.id.as_str())?;
            Some(Offer {
                item: row.item,
                has_password: row.has_password,
                has_totp: row.has_totp,
                summary,
            })
        })
        .collect();
    Ok(Candidates {
        offers,
        fuzzy: is_fuzzy,
        skipped_items,
        skipped_folders,
        unchecked_uris,
    })
}

/// The rows `selector.item` names, before the narrowing values: by ID, else by URL, else by name.
/// Also the URIs that could not be checked.
fn named<'r, 'a>(
    decoded: &'r Decoded<'a>,
    selector: &Selector,
    agent: &mut (impl Decryptor + UriMatcher),
) -> Result<(Vec<&'r Row<'a>>, usize), SelectError> {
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
        let wanted = lower(&selector.item);
        candidates = decoded
            .rows
            .iter()
            .filter(|row| lower(&row.name) == wanted)
            .collect();
    }
    Ok((candidates, unchecked_uris))
}

/// Every item the values of a selector keep.
pub struct Matched {
    /// The items, in the order of `item list`.
    pub ids: Vec<ItemId>,
    /// Items left out because a field could not be decrypted.
    pub skipped_items: usize,
    /// Folders whose name could not be decrypted.
    pub skipped_folders: usize,
    /// URIs that could not be decrypted while matching.
    pub unchecked_uris: usize,
}

/// Every item `selector` keeps, for a write that goes to all of them: an empty `item` names every
/// item, and no number of matches is ambiguous.
///
/// # Errors
///
/// [`SelectError`]; [`SelectError::NoMatch`] when a value was given and nothing matches it.
pub fn select_all(
    snapshot: &VaultView,
    agent: &mut (impl Decryptor + UriMatcher),
    selector: &Selector,
) -> Result<Matched, SelectError> {
    let decoded = decode(snapshot, &snapshot.items, agent)?;
    let skipped_items = decoded.skipped_ids.len();
    let skipped_folders = decoded.skipped_folders;
    let (rows, mut unchecked_uris) = if selector.item.is_empty() {
        (decoded.rows.iter().collect(), 0)
    } else {
        named(&decoded, selector, agent)?
    };
    let (rows, unchecked) = narrow(rows, selector, agent)?;
    unchecked_uris += unchecked;
    let filtered = !selector.item.is_empty()
        || selector.username.is_some()
        || selector.folder.is_some()
        || selector.uri.is_some();
    if rows.is_empty() && filtered {
        return Err(SelectError::NoMatch {
            skipped_items,
            skipped_folders,
            unchecked_uris,
        });
    }
    let mut summaries: Vec<ItemSummary> = rows.iter().map(|row| row.summary()).collect();
    sort_summaries(&mut summaries);
    Ok(Matched {
        ids: summaries.into_iter().map(|summary| summary.id).collect(),
        skipped_items,
        skipped_folders,
        unchecked_uris,
    })
}

/// Keep the candidates that `--username`, `--folder` and `--uri` keep, and count the URIs that
/// were not checked.
fn narrow<'r, 'a>(
    mut candidates: Vec<&'r Row<'a>>,
    selector: &Selector,
    agent: &mut (impl Decryptor + UriMatcher),
) -> Result<(Vec<&'r Row<'a>>, usize), SelectError> {
    if let Some(wanted) = selector.username.as_deref().map(lower) {
        candidates.retain(|row| {
            row.username
                .as_ref()
                .is_some_and(|username| lower(username) == wanted)
        });
    }
    if let Some(wanted) = selector.folder.as_deref().map(lower) {
        candidates.retain(|row| in_folder(row, &wanted));
    }
    let Some(url) = &selector.uri else {
        return Ok((candidates, 0));
    };
    let target = UriTarget {
        url: url.clone(),
        default_match: selector.default_match,
    };
    Ok(retain_matching(candidates, &target, agent)?)
}

/// Select the one item `selector` names by the exact rules: [`find_candidates`] without fuzzy
/// matching and with nobody to ask. The write commands select this way and no other.
///
/// # Errors
///
/// [`SelectError`].
pub fn select_item<'a>(
    snapshot: &'a VaultView,
    agent: &mut (impl Decryptor + UriMatcher),
    selector: &Selector,
) -> Result<Selection<'a>, SelectError> {
    find_candidates(snapshot, agent, selector, false)?.unattended()
}

/// The item with exactly `id`, with no narrowing and no fallback to a name: what was chosen in
/// the picker (`ipc-contract.md` section 6.13).
///
/// # Errors
///
/// [`SelectError::NoMatch`] when no untrashed item has it, [`SelectError::ItemUndecryptable`]
/// when its item cannot be decrypted, and the errors of the decrypt request.
pub fn select_id<'a>(
    snapshot: &'a VaultView,
    decryptor: &mut impl Decryptor,
    id: &ItemId,
) -> Result<Selection<'a>, SelectError> {
    let decoded = decode(snapshot, &snapshot.items, decryptor)?;
    let skipped_items = decoded.skipped_ids.len();
    let skipped_folders = decoded.skipped_folders;
    let Some(row) = decoded.rows.iter().find(|row| &row.item.id == id) else {
        return Err(if decoded.skipped_ids.contains(&id) {
            SelectError::ItemUndecryptable {
                skipped_items,
                skipped_folders,
            }
        } else {
            SelectError::NoMatch {
                skipped_items,
                skipped_folders,
                unchecked_uris: 0,
            }
        });
    };
    Ok(Selection {
        item: row.item,
        summary: row.summary(),
        has_password: row.has_password,
        has_totp: row.has_totp,
        skipped_items,
        skipped_folders,
        unchecked_uris: 0,
    })
}
