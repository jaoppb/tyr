//! `tyr vault status`: the one command of this slice. It never fails because the agent is
//! absent or incompatible; that is its answer.

use std::io::Write;

use tyr_agent_client::{Agent, ConnectError, RequestError, Unavailable};

use crate::error::{CliError, from_connect_error, from_request_error};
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
    let status = match runtime.block_on(Agent::connect(&socket)) {
        Ok(mut agent) => match runtime.block_on(agent.status()) {
            Ok(status) => VaultStatus::reachable(status.state, status.idle_timeout_secs),
            Err(RequestError::Timeout | RequestError::Closed) => {
                VaultStatus::without_agent(AgentState::Unreachable)
            }
            Err(error) => {
                tracing::debug!(%error, "request error");
                return Err(from_request_error(&error));
            }
        },
        Err(ConnectError::Unavailable(unavailable)) => {
            if let Unavailable::UnsafeLocation(reason) = &unavailable {
                warn(
                    &format!("not connecting to the agent: {reason}"),
                    globals.json,
                    stderr,
                );
            }
            VaultStatus::without_agent(AgentState::Unreachable)
        }
        Err(ConnectError::VersionMismatch { .. }) => {
            VaultStatus::without_agent(AgentState::Incompatible)
        }
        Err(error @ ConnectError::Protocol(_)) => {
            tracing::debug!(%error, "protocol error");
            return Err(from_connect_error(&error));
        }
    };
    status.write(globals.json, stdout).map_err(|error| {
        tracing::debug!(kind = ?error.kind(), "cannot write stdout");
        CliError::internal()
    })
}
