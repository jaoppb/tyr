//! `tyr vault sync` (`cli-surface.md` section 3.6).
//!
//! Nothing SECRET is logged at any level (`TM-LEAK-1`) and nothing PRIVATE above debug level
//! (`TM-LEAK-2`).

use std::io::Write;

use tyr_agent_client::SyncOk;

use crate::error::{Answering, CliError, from_request_in};
use crate::globals::Globals;
use crate::lock::{connect, say_when_slow};
use crate::output::{VaultSync, blob_message, dropped_message, warn};

/// Run `vault sync`, writing the document on `stdout` and warnings on `stderr`: one `sync`
/// request.
///
/// # Errors
///
/// `agent_unavailable`, `agent_version_mismatch`, the state errors, `not_logged_in`,
/// `session_expired`, `server_unreachable`, `rate_limited`, `sync_failed`, `state_busy` and
/// `internal`. On any of them the previous cache is as it was.
pub fn vault_sync(
    globals: Globals,
    stdout: &mut impl Write,
    stderr: &mut impl Write,
) -> Result<(), CliError> {
    let mut agent = connect(globals, stderr)?;
    say_when_slow(&mut agent, globals);
    let report = agent.sync().map_err(|error| {
        tracing::debug!(%error, "sync failed");
        from_request_in(Answering::Sync, &error)
    })?;
    VaultSync::new(report.items, report.folders, report.synced_at.clone())
        .write(globals.json, globals.colors.out, stdout)
        .map_err(|error| {
            tracing::debug!(kind = ?error.kind(), "cannot write stdout");
            CliError::internal()
        })?;
    warn_sync(&report, globals, stderr);
    Ok(())
}

/// The warnings of a sync: the entries left out and the blob ciphers, each with its count only.
pub fn warn_sync(report: &SyncOk, globals: Globals, stderr: &mut impl Write) {
    if report.skipped > 0 {
        warn(
            &dropped_message(report.skipped),
            globals.selected(),
            globals.json,
            globals.colors.err,
            stderr,
        );
    }
    if report.unreadable > 0 {
        warn(
            &blob_message(report.unreadable),
            globals.selected(),
            globals.json,
            globals.colors.err,
            stderr,
        );
    }
}
