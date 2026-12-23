//! `tyr item list` and `tyr folder list` (`cli-surface.md` sections 3.8 and 3.11), and what the
//! four read commands share.
//!
//! Each is one request to the agent, which reads the cache and decrypts what the command prints:
//! `tyr` opens no state file and sees no ciphertext. Neither uses the network or syncs.
//! Decrypted names and usernames reach stdout only (`TM-LEAK-6`); nothing PRIVATE is logged at
//! any level (`TM-LEAK-2`), and no flag value is ever echoed.

use std::fmt;
use std::io::Write;

use tyr_agent_client::{
    BlockingAgent, ErrorCode, ItemListRequest, Refusal, RequestError, SecretBytes, Skipped,
};
use tyr_vault::DefaultMatch;

use crate::error::{Answering, CliError, ItemId, from_request_in};
use crate::globals::Globals;
use crate::lock::connect;
use crate::output::{
    FolderLine, FolderListing, ItemLine, ItemListing, skipped_folders_message,
    skipped_items_message, unchecked_uris_message, warn,
};
use crate::preflight::unlock_with_retries;
use crate::prompter::Prompter;

/// The text of a value the agent answered. One that is not UTF-8 is a damaged item.
pub(crate) fn text(value: &SecretBytes) -> Result<&str, CliError> {
    std::str::from_utf8(value.expose_bytes()).map_err(|_| CliError::item_undecryptable())
}

/// Write the count warnings of what the agent left out.
pub(crate) fn warn_skipped(skipped: Skipped, globals: Globals, stderr: &mut impl Write) {
    // A count past `usize` cannot exist.
    // arch-lint: allow(no-silent-result-drop)
    let count = |number: u64| usize::try_from(number).unwrap_or(usize::MAX);
    let (json, color) = (globals.json, globals.colors.err);
    if skipped.items > 0 {
        warn(
            &skipped_items_message(count(skipped.items)),
            json,
            color,
            stderr,
        );
    }
    if skipped.folders > 0 {
        warn(
            &skipped_folders_message(count(skipped.folders)),
            json,
            color,
            stderr,
        );
    }
    if skipped.uris > 0 {
        warn(
            &unchecked_uris_message(count(skipped.uris)),
            json,
            color,
            stderr,
        );
    }
}

/// The candidates of an `ambiguous_match`: at least two IDs.
fn ambiguous(candidates: &[String]) -> CliError {
    let ids: Result<Vec<ItemId>, _> = candidates.iter().map(|id| ItemId::parse(id)).collect();
    // An ID that is not one is an answer outside the contract.
    // arch-lint: allow(no-silent-result-drop)
    let mut ids = ids.ok().unwrap_or_default().into_iter();
    match (ids.next(), ids.next()) {
        (Some(first), Some(second)) => CliError::ambiguous_match(first, second, ids.collect()),
        _ => CliError::internal(),
    }
}

/// The error of a refused read, after the count warnings it carries.
pub(crate) fn refused(error: &RequestError, globals: Globals, stderr: &mut impl Write) -> CliError {
    tracing::debug!(%error, "the read was refused");
    let RequestError::Agent { code, refusal, .. } = error else {
        return from_request_in(Answering::Request, error);
    };
    let empty = Refusal::default();
    // A refusal with no further field says nothing more.
    // arch-lint: allow(no-silent-result-drop)
    let refusal = refusal.as_deref().unwrap_or(&empty);
    if let Some(skipped) = refusal.skipped {
        warn_skipped(skipped, globals, stderr);
    }
    if *code == ErrorCode::AmbiguousMatch {
        return ambiguous(&refusal.candidates);
    }
    from_request_in(Answering::Request, error)
}

/// Connect and ask `request`. A locked vault is unlocked through the prompt, when one is
/// possible, and asked once more; the connected agent comes back with the answer.
///
/// # Errors
///
/// `agent_unavailable` (11), `agent_version_mismatch` (12), `vault_locked` (4), the prompt
/// errors (`wrong_password` 5, `cancelled` 130, `usage` 2, `unsupported`, `internal`) and the
/// refusals of the request.
pub(crate) fn read<T>(
    globals: Globals,
    stderr: &mut impl Write,
    mut request: impl FnMut(&mut BlockingAgent) -> Result<T, RequestError>,
) -> Result<(T, BlockingAgent), CliError> {
    let mut agent = connect(globals, stderr)?;
    let answer = match request(&mut agent) {
        Err(RequestError::Agent {
            code: ErrorCode::Locked,
            refusal,
            ..
        }) => {
            let mut prompt = Prompter::choose(globals, false);
            if !prompt.can_prompt() {
                return Err(CliError::vault_locked());
            }
            let stamp = refusal.and_then(|refusal| refusal.stamp);
            unlock_with_retries(&mut agent, &mut prompt, stamp.as_deref())?;
            request(&mut agent)
        }
        answer => answer,
    };
    match answer {
        Ok(answer) => Ok((answer, agent)),
        Err(error) => Err(refused(&error, globals, stderr)),
    }
}

/// The flags of `item list`. The values are PRIVATE: `Debug` prints none.
#[derive(Clone, Default)]
pub struct ItemListOptions {
    /// `--folder <NAME or ID>`.
    pub folder: Option<String>,
    /// `--name <NAME>`.
    pub name: Option<String>,
    /// `--uri <URL>`.
    pub uri: Option<String>,
    /// `--trash`.
    pub trash: bool,
    /// `cli.default_uri_match`.
    pub default_match: DefaultMatch,
}

impl fmt::Debug for ItemListOptions {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("ItemListOptions(..)")
    }
}

fn write_failed(error: &std::io::Error) -> CliError {
    tracing::debug!(kind = ?error.kind(), "cannot write stdout");
    CliError::internal()
}

/// Run `item list`.
///
/// # Errors
///
/// The errors of [`read`].
pub fn item_list(
    globals: Globals,
    options: ItemListOptions,
    stdout: &mut impl Write,
    stderr: &mut impl Write,
) -> Result<(), CliError> {
    let request = ItemListRequest {
        trash: options.trash,
        folder: options.folder,
        name: options.name,
        default_match: options
            .uri
            .is_some()
            .then(|| options.default_match.number()),
        uri: options.uri,
    };
    let ((rows, skipped), _) = read(globals, stderr, |agent| agent.item_list(request.clone()))?;
    let items = rows
        .iter()
        .map(|row| {
            Ok(ItemLine {
                id: &row.id,
                name: text(&row.name)?,
                username: row.username.as_ref().map(text).transpose()?,
                folder: row.folder.as_ref().map(text).transpose()?,
            })
        })
        .collect::<Result<Vec<_>, CliError>>()?;
    warn_skipped(skipped, globals, stderr);
    ItemListing::new(&items)
        .write(globals.json, globals.colors.out, stdout)
        .map_err(|error| write_failed(&error))
}

/// Run `folder list`.
///
/// # Errors
///
/// The errors of [`read`].
pub fn folder_list(
    globals: Globals,
    stdout: &mut impl Write,
    stderr: &mut impl Write,
) -> Result<(), CliError> {
    let ((rows, skipped), _) = read(globals, stderr, BlockingAgent::folder_list)?;
    let folders = rows
        .iter()
        .map(|row| {
            Ok(FolderLine {
                id: &row.id,
                name: text(&row.name)?,
            })
        })
        .collect::<Result<Vec<_>, CliError>>()?;
    let skipped = Skipped {
        folders: skipped,
        ..Skipped::default()
    };
    warn_skipped(skipped, globals, stderr);
    FolderListing::new(&folders)
        .write(globals.json, globals.colors.out, stdout)
        .map_err(|error| write_failed(&error))
}
