//! `tyr vault status`: the one command of this slice. It never fails because the agent is
//! absent or incompatible; that is its answer.

use std::io::Write;

use tyr_agent_client::{ClientError, Unavailable, fetch_status};

use crate::error::{CliError, from_client_error};
use crate::globals::Globals;
use crate::output::{AgentState, VaultStatus, warn};

/// Run `vault status`, writing the document on `stdout` and warnings on `stderr`.
///
/// # Errors
///
/// `internal` when the runtime cannot start, the agent breaks the protocol or stdout fails.
pub fn vault_status(
    globals: Globals,
    stdout: &mut impl Write,
    stderr: &mut impl Write,
) -> Result<(), CliError> {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|error| {
            tracing::debug!(kind = ?error.kind(), "cannot start the async runtime");
            CliError::internal()
        })?;
    let socket = tyr_ipc::socket_path_from_env();
    let status = match runtime.block_on(fetch_status(&socket)) {
        Ok(status) => VaultStatus::reachable(status.state, status.idle_timeout_secs),
        Err(ClientError::Unavailable(unavailable)) => {
            if let Unavailable::UnsafeLocation(reason) = &unavailable {
                warn(
                    &format!("not connecting to the agent: {reason}"),
                    globals.json,
                    stderr,
                );
            }
            VaultStatus::without_agent(AgentState::Unreachable)
        }
        Err(ClientError::VersionMismatch { .. }) => {
            VaultStatus::without_agent(AgentState::Incompatible)
        }
        Err(error @ ClientError::Protocol(_)) => {
            tracing::debug!(%error, "protocol error");
            return Err(from_client_error(&error));
        }
    };
    status.write(globals.json, stdout).map_err(|error| {
        tracing::debug!(kind = ?error.kind(), "cannot write stdout");
        CliError::internal()
    })
}
