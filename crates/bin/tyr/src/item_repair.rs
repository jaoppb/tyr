//! `tyr item repair` (`cli-surface.md` section 3.28).
//!
//! The agent finds the items, decrypts what it has to and sends the updates; this prints what it
//! answered. The values that keep items are PRIVATE (`TM-LEAK-2`).

use std::io::Write;

use tyr_agent_client::{
    ErrorCode, ItemRepairBody, ItemSelector, RepairOk, RepairResult, RequestError, Secrets,
    WriteBody,
};

use crate::error::{CliError, from_write_error};
use crate::globals::Globals;
use crate::model::DefaultMatch;
use crate::output::ItemRepaired;
use crate::writes::{agent, check, send, warn_stale, warn_unverified, write_failed};

/// The values that keep items; with none, every item. `Debug` prints none.
pub struct RepairTarget {
    /// `<item>`: an ID, a URL or a name.
    pub item: Option<String>,
    /// `--username`.
    pub username: Option<String>,
    /// `--folder`.
    pub folder: Option<String>,
    /// `--uri`.
    pub uri: Option<String>,
    /// `cli.default_uri_match`.
    pub default_match: DefaultMatch,
}

impl std::fmt::Debug for RepairTarget {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("RepairTarget(..)")
    }
}

/// What a report that did not do everything ends with.
fn failure(report: &RepairOk) -> Option<CliError> {
    let stopped = |code| {
        from_write_error(&RequestError::Agent {
            code,
            message: String::new(),
            detail: None,
            refusal: None,
        })
    };
    if let Some(code) = report.stopped {
        return Some(stopped(code));
    }
    report
        .items
        .iter()
        .any(|item| item.result == RepairResult::Rejected)
        .then(|| stopped(ErrorCode::WriteRejected))
}

/// Run `item repair`.
///
/// # Errors
///
/// The errors of a write; after the report, `write_rejected` when the server refused an update and
/// the error that stopped the run, when one did.
pub fn item_repair(
    globals: Globals,
    target: &RepairTarget,
    dry_run: bool,
    stdout: &mut impl Write,
    stderr: &mut impl Write,
) -> Result<(), CliError> {
    let mut agent = agent(globals, stderr)?;
    let body = WriteBody::ItemRepair(Box::new(ItemRepairBody {
        selector: ItemSelector {
            item: target.item.clone(),
            username: target.username.clone(),
            folder: target.folder.clone(),
            uri: target.uri.clone(),
            default_match: target.default_match.number(),
            id: None,
        },
        dry_run,
    }));
    let checked = check(&mut agent, &body, globals, stderr)?;
    let written = send(
        &mut agent,
        body,
        checked.stamp,
        Secrets::default(),
        globals,
        stderr,
    )?;
    let Some(report) = written.repair else {
        return Err(CliError::internal());
    };
    ItemRepaired::new(&report)
        .write(globals.json, globals.colors.out, stdout)
        .map_err(|error| write_failed(&error))?;
    let unverified = report.items.iter().map(|item| item.unverified).sum::<u64>();
    // A count past `usize` cannot exist.
    // arch-lint: allow(no-silent-result-drop)
    let unverified = usize::try_from(unverified).unwrap_or(usize::MAX);
    warn_unverified(unverified, globals, stderr);
    warn_stale(written.cache, globals, stderr);
    failure(&report).map_or(Ok(()), Err)
}
