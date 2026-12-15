//! `tyr auth status` and `tyr auth logout` (`cli-surface.md` sections 3.2 and 3.3).
//!
//! Both work on the local state only: no network, and the agent only to lock at logout
//! (`TM-MEM-4`). Nothing PRIVATE is logged above debug level (`TM-LEAK-2`).

use std::io::Write;

use tyr_agent_client::{BlockingAgent, ConnectError, Unavailable};
use tyr_identity::{account_status, sign_out};
use tyr_store::StateDir;

use crate::error::{CliError, from_connect_error, from_sign_out_error, from_state_error};
use crate::globals::Globals;
use crate::output::{AuthLogout, AuthStatus, warn};
use crate::preflight::{self, Needs, StateProbes};

fn state_dir() -> Result<StateDir, CliError> {
    StateDir::from_env().map_err(from_state_error)
}

fn write_failed(error: &std::io::Error) -> CliError {
    tracing::debug!(kind = ?error.kind(), "cannot write stdout");
    CliError::internal()
}

/// Run `auth status`, writing the document on `stdout`.
///
/// # Errors
///
/// `internal` when the state is unsafe or unreadable, or stdout fails.
pub fn auth_status(globals: Globals, stdout: &mut impl Write) -> Result<(), CliError> {
    let state = state_dir()?;
    let status = account_status(&state).map_err(from_state_error)?;
    let account = status
        .account
        .as_ref()
        .map(|account| (account.server.as_str(), account.email.as_str()));
    AuthStatus::new(status.logged_in, account)
        .write(globals.json, stdout)
        .map_err(|error| write_failed(&error))
}

/// Run `auth logout`: no session is `not_logged_in`; lock through the agent when one answers;
/// then delete the session file. Warnings go on `stderr`.
///
/// # Errors
///
/// `not_logged_in`, `agent_version_mismatch`, `agent_unavailable` (the agent broke off while
/// connecting or while locking), the custody errors, the state errors and `internal`; nothing is
/// deleted on any of them except a state error while deleting.
pub fn auth_logout(
    globals: Globals,
    stdout: &mut impl Write,
    stderr: &mut impl Write,
) -> Result<(), CliError> {
    let mut state = state_dir()?;
    preflight::run(
        Needs {
            account: true,
            ..Needs::default()
        },
        &mut StateProbes::new(&state),
    )?;
    let socket = tyr_ipc::socket_path_from_env();
    let mut agent = match BlockingAgent::connect(&socket) {
        Ok(agent) => Some(agent),
        // No agent, or one that cannot be trusted to talk to: no key is in memory to lock.
        Err(ConnectError::Unavailable(Unavailable::NoAgent)) => None,
        Err(ConnectError::Unavailable(Unavailable::UnsafeLocation(reason))) => {
            warn(
                &format!("not connecting to the agent: {reason}"),
                globals.json,
                stderr,
            );
            None
        }
        Err(error) => {
            tracing::debug!(%error, "cannot connect to the agent");
            return Err(from_connect_error(&error));
        }
    };
    sign_out(&mut state, agent.as_mut()).map_err(|error| {
        tracing::debug!(%error, "sign-out failed");
        from_sign_out_error(error)
    })?;
    AuthLogout::write(globals.json, stdout).map_err(|error| write_failed(&error))
}
