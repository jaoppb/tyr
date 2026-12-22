//! `tyr vault unlock` and `tyr vault lock` (`cli-surface.md` sections 3.4 and 3.5).
//!
//! Neither starts the agent (`ipc-contract.md` section 8). The master password is borrowed by
//! the key handover and dropped right after it (`TM-MEM-12`); nothing SECRET is logged at any
//! level (`TM-LEAK-1`).

use std::io::Write;

use tyr_agent_client::{BlockingAgent, ConnectError, Unavailable};
use tyr_identity::{KeyCustody, account_status};
use tyr_store::StateDir;

use crate::error::{
    CliError, from_connect_error, from_custody_error, from_state_error, from_unlock_error,
};
use crate::globals::Globals;
use crate::output::{VaultLock, VaultUnlock, warn};
use crate::preflight::unlock_with_retries;
use crate::prompter::Prompter;
use crate::state_lock::locker;

fn write_failed(error: &std::io::Error) -> CliError {
    tracing::debug!(kind = ?error.kind(), "cannot write stdout");
    CliError::internal()
}

/// Connect to the agent. A socket location that fails the safety check (`TM-SOCK-9`) prints a
/// warning first. `tyr` never starts the agent.
pub(crate) fn connect(
    globals: Globals,
    stderr: &mut impl Write,
) -> Result<BlockingAgent, CliError> {
    let socket = tyr_ipc::socket_path_from_env();
    BlockingAgent::connect(&socket).map_err(|error| {
        if let ConnectError::Unavailable(Unavailable::UnsafeLocation(reason)) = &error {
            warn(
                &format!("not connecting to the agent: {reason}"),
                globals.json,
                globals.colors.err,
                stderr,
            );
        }
        tracing::debug!(%error, "cannot connect to the agent");
        from_connect_error(&error)
    })
}

/// Run `vault unlock`: the local state, then the agent, then the password, then one `unlock`.
///
/// # Errors
///
/// The state errors, `not_logged_in`, `agent_unavailable`, `agent_version_mismatch` (before any
/// input is read), `prompt_required`, `cancelled`, `usage` for a line over the limit,
/// `wrong_password`, `unsupported` and `internal`.
pub fn vault_unlock(
    globals: Globals,
    password_stdin: bool,
    stdout: &mut impl Write,
    stderr: &mut impl Write,
) -> Result<(), CliError> {
    let state = StateDir::from_env().map_err(from_state_error)?;
    // A session without an account is unreadable, so this is not the session-only probe.
    if !account_status(&state).map_err(from_state_error)?.logged_in {
        return Err(CliError::not_logged_in());
    }
    let mut agent = connect(globals, stderr)?;
    let mut prompt = Prompter::choose(globals, password_stdin);
    unlock_with_retries(&state, &mut agent, &mut prompt, &locker(&state)).map_err(|error| {
        tracing::debug!(%error, "unlock failed");
        from_unlock_error(error)
    })?;
    VaultUnlock::write(globals.json, globals.colors.out, stdout)
        .map_err(|error| write_failed(&error))
}

/// Run `vault lock`: connect and lock. It never reads the state directory, and no agent is an
/// error.
///
/// # Errors
///
/// `agent_unavailable`, `agent_version_mismatch` and `internal`.
pub fn vault_lock(
    globals: Globals,
    stdout: &mut impl Write,
    stderr: &mut impl Write,
) -> Result<(), CliError> {
    let mut agent = connect(globals, stderr)?;
    agent.lock().map_err(|error| {
        tracing::debug!(%error, "lock failed");
        from_custody_error(error)
    })?;
    VaultLock::write(globals.json, globals.colors.out, stdout).map_err(|error| write_failed(&error))
}
