//! The URI match port: how Vault asks which items have a URI that matches a URL, without ever
//! holding a plain URI (`bitwarden-contracts.md` section 19, `ipc-contract.md` section 6.8).

use core::fmt;

use thiserror::Error;
use tyr_cipherstring::CipherString;
use tyr_vault_domain::{Blob, Content, LoginItem};

use crate::list::{ListError, Row};

/// The rule a URI without its own rule uses (`cli.default_uri_match`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum DefaultMatch {
    /// Base domain (0).
    #[default]
    Domain,
    /// Host (1).
    Host,
    /// Starts with (2).
    StartsWith,
    /// Exact (3).
    Exact,
    /// Never (5).
    Never,
}

impl DefaultMatch {
    /// The number of the wire.
    #[must_use]
    pub const fn number(self) -> u8 {
        match self {
            Self::Domain => 0,
            Self::Host => 1,
            Self::StartsWith => 2,
            Self::Exact => 3,
            Self::Never => 5,
        }
    }
}

/// One item's URIs, to be checked under the item's key.
#[derive(Debug, Clone)]
pub struct UriGroup<'a> {
    /// The wrapped item key; `None` means the user key.
    pub item_key: Option<&'a CipherString>,
    /// Each encrypted URI with its rule number (`None`: the default rule).
    pub uris: Vec<(&'a CipherString, Option<u8>)>,
    /// A blob item instead: its URIs are inside, and `uris` is empty.
    pub blob: Option<&'a Blob>,
}

/// What the agent answers for one item.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct UriAnswer {
    /// Whether one of the item's URIs matches the target.
    pub matched: bool,
    /// How many of its URIs could not be decrypted, and so were not checked.
    pub unchecked: usize,
}

/// Why a whole match request failed. No variant carries data.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
pub enum MatchError {
    /// The key is locked.
    #[error("the vault is locked")]
    Locked,
    /// The key's keeper did not answer.
    #[error("the key's keeper is not available")]
    Unavailable,
    /// Any other failure, or an answer of the wrong shape.
    #[error("the request failed")]
    Failed,
}

impl From<MatchError> for ListError {
    fn from(error: MatchError) -> Self {
        match error {
            MatchError::Locked => Self::Locked,
            MatchError::Unavailable => Self::Unavailable,
            MatchError::Failed => Self::Failed,
        }
    }
}

/// What matches a URL against URIs: the agent, behind an adapter.
pub trait UriMatcher {
    /// Match `target` against every group. The answer has one entry per group, in order.
    ///
    /// # Errors
    ///
    /// [`MatchError`] when the whole request failed.
    fn match_uris(
        &mut self,
        target: &str,
        default_match: DefaultMatch,
        groups: &[UriGroup<'_>],
    ) -> Result<Vec<UriAnswer>, MatchError>;
}

/// A URL to match, and the default rule. The target is PRIVATE: `Debug` prints none.
#[derive(Clone, PartialEq, Eq)]
pub struct UriTarget {
    /// The URL as typed.
    pub url: String,
    /// The rule of a URI that has none.
    pub default_match: DefaultMatch,
}

impl fmt::Debug for UriTarget {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("UriTarget(..)")
    }
}

/// The group of an item; `None` for an item that is known to have no URI. What a blob holds is
/// only known once opened, so a blob item is always asked.
fn group(item: &LoginItem) -> Option<UriGroup<'_>> {
    let item_key = item.item_key.as_ref();
    match &item.content {
        Content::Fields(held) => (!held.uris.is_empty()).then(|| UriGroup {
            item_key,
            uris: held
                .uris
                .iter()
                .map(|uri| (&uri.uri, uri.match_rule))
                .collect(),
            blob: None,
        }),
        Content::Blob(blob) => Some(UriGroup {
            item_key,
            uris: Vec::new(),
            blob: Some(blob),
        }),
    }
}

/// Keep the rows with a URI that matches `target`. Returns them and the count of URIs that could
/// not be checked (a blob that cannot be opened counts as one). Items with no URI are not sent. An empty target matches nothing and sends
/// nothing.
///
/// # Errors
///
/// [`ListError`] when the request failed or its answer had the wrong shape.
pub fn retain_matching<'r, 'a>(
    rows: Vec<&'r Row<'a>>,
    target: &UriTarget,
    matcher: &mut impl UriMatcher,
) -> Result<(Vec<&'r Row<'a>>, usize), ListError> {
    if target.url.is_empty() {
        return Ok((Vec::new(), 0));
    }
    let (with_uris, groups): (Vec<&Row<'_>>, Vec<UriGroup<'_>>) = rows
        .into_iter()
        .filter_map(|row| group(row.item).map(|group| (row, group)))
        .unzip();
    if with_uris.is_empty() {
        return Ok((Vec::new(), 0));
    }
    let answers = matcher.match_uris(&target.url, target.default_match, &groups)?;
    if answers.len() != groups.len() {
        return Err(ListError::Failed);
    }
    let unchecked = answers.iter().map(|answer| answer.unchecked).sum();
    let kept: Vec<&Row<'_>> = with_uris
        .into_iter()
        .zip(&answers)
        .filter(|(_, answer)| answer.matched)
        .map(|(row, _)| row)
        .collect();
    Ok((kept, unchecked))
}
