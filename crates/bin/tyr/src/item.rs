//! `tyr item get` and `tyr item totp` (`cli-surface.md` sections 3.9 and 3.10).
//!
//! Both read the cache, select one item through the agent (the names and usernames of the
//! vault, as `item list`) and then ask for the one thing to print. Neither uses the network or
//! syncs. Decrypted values reach stdout only (`TM-LEAK-6`) and nothing PRIVATE is logged at any
//! level (`TM-LEAK-2`); the TOTP seed never reaches this process (`TM-ASSET-1`).

use std::fmt;
use std::io::Write;

use tyr_agent_client::BlockingAgent;
use tyr_prompt::Terminal;
use tyr_vault::{
    DefaultMatch, Field, ItemDetail, ItemSummary, SelectError, Selection, Selector, Want,
    find_candidates, get_item, item_totp, select_item,
};

use crate::error::{
    CliError, from_get_error, from_prompt_error, from_select_error, from_totp_error,
};
use crate::globals::{Globals, Picker};
use crate::list::{Read, prepare_read, require_blob_support};
use crate::output::{
    NewlineFlag, printable, skipped_folders_message, skipped_items_message, unchecked_uris_message,
    warn, write_item_human, write_item_json, write_totp, write_value,
};
use tyr_vault_domain::VaultView;

/// The values that pick an item. All PRIVATE: `Debug` prints none.
#[derive(Clone)]
pub struct ItemTarget {
    /// `<item>`: an ID, a URL or a name.
    pub item: String,
    /// `--username`.
    pub username: Option<String>,
    /// `--folder`.
    pub folder: Option<String>,
    /// `--uri`.
    pub uri: Option<String>,
    /// `cli.default_uri_match`.
    pub default_match: DefaultMatch,
}

impl fmt::Debug for ItemTarget {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("ItemTarget(..)")
    }
}

/// How a single value ends: the flag, and whether stdout is a terminal (passed in, so that tests
/// do not depend on the real stdout).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Ending {
    /// `--newline` or `--no-newline`.
    pub flag: NewlineFlag,
    /// Whether stdout is a terminal.
    pub stdout_is_terminal: bool,
}

fn write_failed(error: &std::io::Error) -> CliError {
    tracing::debug!(kind = ?error.kind(), "cannot write stdout");
    CliError::internal()
}

fn warn_skipped(
    items: usize,
    folders: usize,
    unchecked_uris: usize,
    globals: Globals,
    stderr: &mut impl Write,
) {
    let (json, color) = (globals.json, globals.colors.err);
    if items > 0 {
        warn(&skipped_items_message(items), json, color, stderr);
    }
    if folders > 0 {
        warn(&skipped_folders_message(folders), json, color, stderr);
    }
    if unchecked_uris > 0 {
        warn(&unchecked_uris_message(unchecked_uris), json, color, stderr);
    }
}

/// The selector of `target`, once the agent is known to match URIs when it has to, and to open
/// blobs when the vault holds any.
fn selector(
    snapshot: &VaultView,
    agent: &BlockingAgent,
    target: ItemTarget,
) -> Result<Selector, CliError> {
    // A URL is an `<item>` with `://` or `--uri`: the agent must be able to match it, which is
    // checked before any `decrypt` request.
    if (target.item.contains("://") || target.uri.is_some()) && !agent.supports_uri_match() {
        return Err(CliError::agent_version_mismatch());
    }
    require_blob_support(snapshot, agent)?;
    Ok(Selector {
        item: target.item,
        username: target.username,
        folder: target.folder,
        uri: target.uri,
        default_match: target.default_match,
    })
}

/// The error of a failed selection, after the count warnings it carries.
fn failed(error: SelectError, globals: Globals, stderr: &mut impl Write) -> CliError {
    tracing::debug!(%error, "selection failed");
    match &error {
        SelectError::ItemUndecryptable {
            skipped_items,
            skipped_folders,
        } => warn_skipped(*skipped_items, *skipped_folders, 0, globals, stderr),
        SelectError::NoMatch {
            skipped_items,
            skipped_folders,
            unchecked_uris,
        }
        | SelectError::Ambiguous {
            skipped_items,
            skipped_folders,
            unchecked_uris,
            ..
        } => warn_skipped(
            *skipped_items,
            *skipped_folders,
            *unchecked_uris,
            globals,
            stderr,
        ),
        _ => {}
    }
    from_select_error(error)
}

fn warn_selection(selection: &Selection<'_>, globals: Globals, stderr: &mut impl Write) {
    warn_skipped(
        selection.skipped_items,
        selection.skipped_folders,
        selection.unchecked_uris,
        globals,
        stderr,
    );
}

/// Select the item of `target` by the exact rules, writing the count warnings whatever the
/// outcome. It never opens the picker: the write commands select through it.
pub(crate) fn select<'a>(
    snapshot: &'a VaultView,
    agent: &mut BlockingAgent,
    target: ItemTarget,
    globals: Globals,
    stderr: &mut impl Write,
) -> Result<Selection<'a>, CliError> {
    let selector = selector(snapshot, agent, target)?;
    match select_item(snapshot, agent, &selector) {
        Ok(selection) => {
            warn_selection(&selection, globals, stderr);
            Ok(selection)
        }
        Err(error) => Err(failed(error, globals, stderr)),
    }
}

/// A row of the picker: name, username and folder, what there is of them.
fn row(summary: &ItemSummary) -> String {
    [
        Some(&summary.name),
        summary.username.as_ref(),
        summary.folder.as_ref(),
    ]
    .into_iter()
    .flatten()
    .map(|value| printable(value))
    .collect::<Vec<_>>()
    .join("  ")
}

/// The selection of `item get` and `item totp` only (#43 D10): [`select`], unless `cli.picker`
/// is on and a person can be asked, on the controlling terminal. Then several matches, or fuzzy
/// ones with `cli.fuzzy_match`, are offered in the picker.
fn select_or_pick<'a>(
    snapshot: &'a VaultView,
    agent: &mut BlockingAgent,
    target: ItemTarget,
    globals: Globals,
    stderr: &mut impl Write,
) -> Result<Selection<'a>, CliError> {
    let terminal = Terminal::new();
    if globals.picker == Picker::Off || globals.json || globals.no_prompt || !terminal.can_open() {
        return select(snapshot, agent, target, globals, stderr);
    }
    let selector = selector(snapshot, agent, target)?;
    let candidates = find_candidates(snapshot, agent, &selector, globals.picker == Picker::Fuzzy)
        .map_err(|error| failed(error, globals, stderr))?;
    let offered = candidates.summaries().len();
    if offered == 0 || (offered == 1 && !candidates.fuzzy) {
        return match candidates.unattended() {
            Ok(selection) => {
                warn_selection(&selection, globals, stderr);
                Ok(selection)
            }
            Err(error) => Err(failed(error, globals, stderr)),
        };
    }
    // The warnings come before the menu, which is erased when it closes.
    warn_skipped(
        candidates.skipped_items,
        candidates.skipped_folders,
        candidates.unchecked_uris,
        globals,
        stderr,
    );
    let rows: Vec<String> = candidates.summaries().map(row).collect();
    let index = terminal.pick(&rows).map_err(from_prompt_error)?;
    candidates.choose(index).ok_or_else(CliError::internal)
}

/// Run `item get`; `field` is `--field`, none for the whole item.
///
/// # Errors
///
/// The errors of [`prepare_read`]; `no_match` (8), `ambiguous_match` (9), `field_absent` (13),
/// `vault_locked` (4) and `agent_unavailable` (11) from the requests, and `internal` when
/// nothing could be decrypted or a field of the item is damaged.
pub fn item_get(
    globals: Globals,
    target: ItemTarget,
    field: Option<Field>,
    ending: Ending,
    stdout: &mut impl Write,
    stderr: &mut impl Write,
) -> Result<(), CliError> {
    let Read {
        snapshot,
        mut agent,
    } = prepare_read(globals, stderr)?;
    let want = match field {
        Some(field) => Want::Field(field),
        None if globals.json => Want::Json,
        None => Want::Human,
    };
    let detail: ItemDetail = {
        let selection = select_or_pick(&snapshot, &mut agent, target, globals, stderr)?;
        get_item(&selection, &mut agent, want).map_err(|error| {
            tracing::debug!(%error, "get failed");
            from_get_error(error)
        })?
    };
    let written = match (field, globals.json) {
        (Some(field), _) => {
            let value = detail.value(field).ok_or_else(CliError::field_absent)?;
            write_value(value, ending.flag, ending.stdout_is_terminal, stdout)
        }
        (None, true) => write_item_json(&detail, stdout),
        (None, false) => write_item_human(&detail, globals.colors.out, stdout),
    };
    written.map_err(|error| write_failed(&error))
}

/// Run `item totp`.
///
/// # Errors
///
/// As [`item_get`]; `agent_version_mismatch` (12) when the agent does not announce the `totp`
/// capability, before any decrypt request; `totp_unsupported` (15) when the secret's format is
/// not supported.
pub fn item_totp_command(
    globals: Globals,
    target: ItemTarget,
    ending: Ending,
    stdout: &mut impl Write,
    stderr: &mut impl Write,
) -> Result<(), CliError> {
    let Read {
        snapshot,
        mut agent,
    } = prepare_read(globals, stderr)?;
    if !agent.supports_totp() {
        return Err(CliError::agent_version_mismatch());
    }
    let code = {
        let selection = select_or_pick(&snapshot, &mut agent, target, globals, stderr)?;
        item_totp(&selection, &mut agent).map_err(|error| {
            tracing::debug!(%error, "totp failed");
            from_totp_error(error)
        })?
    };
    write_totp(
        &code,
        globals.json,
        ending.flag,
        ending.stdout_is_terminal,
        stdout,
    )
    .map_err(|error| write_failed(&error))
}
