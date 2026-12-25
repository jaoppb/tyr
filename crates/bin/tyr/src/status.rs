//! `tyr vault status` (`cli-surface.md` section 3.7): one `status` request. With no usable agent it
//! is exit 11 or 12, not an answer of its own.

use std::io::Write;

use crate::error::{CliError, from_request_error};
use crate::globals::Globals;
use crate::lock::connect;
use crate::output::VaultStatus;

/// Run `vault status`, writing the document on `stdout` and warnings on `stderr`.
///
/// # Errors
///
/// `agent_unavailable`, `agent_version_mismatch`, `state_unsafe` or `state_unreadable`, and
/// `internal`.
pub fn vault_status(
    globals: Globals,
    stdout: &mut impl Write,
    stderr: &mut impl Write,
) -> Result<(), CliError> {
    let mut agent = connect(globals, stderr)?;
    let status = agent.status().map_err(|error| {
        tracing::debug!(%error, "request error");
        from_request_error(&error)
    })?;
    VaultStatus::new(globals.profile_name(), status)
        .write(globals.json, globals.colors.out, stdout)
        .map_err(|error| {
            tracing::debug!(kind = ?error.kind(), "cannot write stdout");
            CliError::internal()
        })
}
