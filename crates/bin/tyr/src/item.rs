//! `tyr item get` and `tyr item totp` (`cli-surface.md` sections 3.9 and 3.10).
//!
//! Each is one request to the agent, which selects the item and decrypts what the command
//! prints; with the picker, a second one for the chosen ID. Neither uses the network or syncs.
//! Decrypted values reach stdout only (`TM-LEAK-6`) and nothing PRIVATE is logged at any level
//! (`TM-LEAK-2`); the TOTP seed never reaches this process (`TM-ASSET-1`).

use std::fmt;
use std::io::Write;

use tyr_agent_client::{
    CandidatesOk, FieldName, ItemGetOk, ItemGetRequest, ItemSelector, ItemTotpOk, ItemTotpRequest,
    Row, Secrecy, View,
};
use tyr_prompt::Terminal;

use crate::error::{CliError, from_prompt_error};
use crate::globals::{Globals, Picker};
use crate::list::{read, refused, text, warn_skipped as warn_counts};
use crate::model::DefaultMatch;
use crate::output::{
    ItemShown, NewlineFlag, printable, write_item_human, write_item_json, write_totp, write_value,
};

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

/// A row of the picker: name, username and folder, what there is of them.
fn menu_row(row: &Row) -> Result<String, CliError> {
    let username = row.username.as_ref().map(text).transpose()?;
    let folder = row.folder.as_ref().map(text).transpose()?;
    Ok([Some(text(&row.name)?), username, folder]
        .into_iter()
        .flatten()
        .map(printable)
        .collect::<Vec<_>>()
        .join("  "))
}

/// What the request of `item get` and `item totp` asks besides the selector: candidates, when the
/// picker can open, and fuzzy ones with `cli.fuzzy_match` (#43 D10).
fn offering(globals: Globals) -> (bool, bool) {
    let candidates = globals.picker != Picker::Off
        && !globals.json
        && !globals.no_prompt
        && Terminal::new().can_open();
    (candidates, candidates && globals.picker == Picker::Fuzzy)
}

fn wire_selector(target: &ItemTarget) -> ItemSelector {
    ItemSelector {
        item: Some(target.item.clone()),
        username: target.username.clone(),
        folder: target.folder.clone(),
        uri: target.uri.clone(),
        default_match: target.default_match.number(),
        id: None,
    }
}

/// Show the menu and return the selector of the chosen row. The warnings come before it, since it
/// is erased when it closes.
fn pick(
    candidates: &CandidatesOk,
    target: &ItemTarget,
    globals: Globals,
    stderr: &mut impl Write,
) -> Result<ItemSelector, CliError> {
    warn_counts(candidates.skipped, globals, stderr);
    let rows = candidates
        .candidates
        .iter()
        .map(menu_row)
        .collect::<Result<Vec<_>, _>>()?;
    let index = Terminal::new().pick(&rows).map_err(from_prompt_error)?;
    let chosen = candidates
        .candidates
        .get(index)
        .ok_or_else(CliError::internal)?;
    Ok(ItemSelector {
        default_match: target.default_match.number(),
        id: Some(chosen.id.clone()),
        ..ItemSelector::default()
    })
}

/// Run `item get`; `field` is `--field`, none for the whole item.
///
/// # Errors
///
/// The errors of [`read`]; `no_match` (8), `ambiguous_match` (9), `field_absent` (13),
/// `vault_locked` (4) and `agent_unavailable` (11) from the requests, and `internal` when
/// nothing could be decrypted or a field of the item is damaged.
pub fn item_get(
    globals: Globals,
    target: &ItemTarget,
    field: Option<FieldName>,
    ending: Ending,
    stdout: &mut impl Write,
    stderr: &mut impl Write,
) -> Result<(), CliError> {
    let (candidates, fuzzy) = offering(globals);
    let request = ItemGetRequest {
        selector: wire_selector(target),
        view: match field {
            Some(_) => View::Field,
            None if globals.json => View::Json,
            None => View::Human,
        },
        field,
        candidates,
        fuzzy,
    };
    let (mut answer, mut agent) = read(globals, stderr, |agent| agent.item_get(request.clone()))?;
    // The menu's answer carried the warnings; the chosen item's repeats them.
    let warned = matches!(answer, ItemGetOk::Candidates(_));
    if let ItemGetOk::Candidates(offered) = &answer {
        let selector = pick(offered, target, globals, stderr)?;
        // A vault that locked while the menu was open is exit 4, with no second prompt.
        answer = agent
            .item_get(ItemGetRequest {
                selector,
                candidates: false,
                fuzzy: false,
                ..request
            })
            .map_err(|error| refused(&error, globals, stderr))?;
    }
    let written = match &answer {
        ItemGetOk::Candidates(_) => return Err(CliError::internal()),
        ItemGetOk::Value { value, skipped } => {
            if !warned {
                warn_counts(*skipped, globals, stderr);
            }
            write_value(
                value.expose_bytes(),
                ending.flag,
                ending.stdout_is_terminal,
                stdout,
            )
        }
        ItemGetOk::Item { item, skipped } => {
            let (password, has_password) = match &item.password {
                Secrecy::Stored(stored) => (None, *stored),
                Secrecy::Value(value) => (value.as_ref().map(text).transpose()?, value.is_some()),
            };
            let shown = ItemShown {
                id: &item.id,
                name: text(&item.name)?,
                username: item.username.as_ref().map(text).transpose()?,
                password,
                uris: item.uris.iter().map(text).collect::<Result<_, _>>()?,
                folder: item.folder.as_ref().map(text).transpose()?,
                notes: item.notes.as_ref().map(text).transpose()?,
                has_totp: item.has_totp,
                has_password,
            };
            if !warned {
                warn_counts(*skipped, globals, stderr);
            }
            if globals.json {
                write_item_json(&shown, stdout)
            } else {
                write_item_human(&shown, globals.colors.out, stdout)
            }
        }
    };
    written.map_err(|error| write_failed(&error))
}

/// Run `item totp`.
///
/// # Errors
///
/// As [`item_get`]; `totp_unsupported` (15) when the secret's format is not supported.
pub fn item_totp_command(
    globals: Globals,
    target: &ItemTarget,
    ending: Ending,
    stdout: &mut impl Write,
    stderr: &mut impl Write,
) -> Result<(), CliError> {
    let (candidates, fuzzy) = offering(globals);
    let request = ItemTotpRequest {
        selector: wire_selector(target),
        candidates,
        fuzzy,
    };
    let (mut answer, mut agent) = read(globals, stderr, |agent| agent.item_totp(request.clone()))?;
    // The menu's answer carried the warnings; the chosen item's repeats them.
    let warned = matches!(answer, ItemTotpOk::Candidates(_));
    if let ItemTotpOk::Candidates(offered) = &answer {
        let selector = pick(offered, target, globals, stderr)?;
        answer = agent
            .item_totp(ItemTotpRequest {
                selector,
                candidates: false,
                fuzzy: false,
            })
            .map_err(|error| refused(&error, globals, stderr))?;
    }
    let ItemTotpOk::Code {
        code,
        period,
        remaining_secs,
        skipped,
    } = &answer
    else {
        return Err(CliError::internal());
    };
    if !warned {
        warn_counts(*skipped, globals, stderr);
    }
    write_totp(
        text(code)?,
        *period,
        *remaining_secs,
        globals.json,
        ending.flag,
        ending.stdout_is_terminal,
        stdout,
    )
    .map_err(|error| write_failed(&error))
}
