//! `tyr vault status` (`cli-surface.md` section 3.7). It reads the local state first (the last
//! sync), then the agent. It never fails because the agent is absent or incompatible; that is
//! its answer.

use std::io::Write;

use tyr_agent_client::{Agent, ConnectError, RequestError, Unavailable};

use tyr_store::StateDir;
use tyr_vault_domain::SyncTime;

use crate::error::{
    CliError, from_connect_error, from_request_error, from_state_error, from_store_error,
};
use crate::globals::Globals;
use crate::output::{AgentState, VaultStatus, warn};

/// Run `vault status`, writing the document on `stdout` and warnings on `stderr`.
///
/// # Errors
///
/// `internal` (`state_unsafe`, `state_unreadable`) when the state or the cache is unsafe or
/// unreadable, before the agent is contacted; `internal` when the runtime cannot start, the agent breaks the protocol or stdout fails.
pub fn vault_status(
    globals: Globals,
    stdout: &mut impl Write,
    stderr: &mut impl Write,
) -> Result<(), CliError> {
    let state = StateDir::from_env().map_err(from_state_error)?;
    let last_sync = tyr_vault::last_sync(&state)
        .map_err(from_store_error)?
        .map(SyncTime::to_rfc3339);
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
            Ok(status) => VaultStatus::reachable(status.state, status.idle_timeout_secs, last_sync),
            Err(RequestError::Timeout | RequestError::Closed) => {
                VaultStatus::without_agent(AgentState::Unreachable, last_sync)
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
                    globals.colors.err,
                    stderr,
                );
            }
            VaultStatus::without_agent(AgentState::Unreachable, last_sync)
        }
        Err(ConnectError::VersionMismatch { .. }) => {
            VaultStatus::without_agent(AgentState::Incompatible, last_sync)
        }
        Err(error @ ConnectError::Protocol(_)) => {
            tracing::debug!(%error, "protocol error");
            return Err(from_connect_error(&error));
        }
    };
    status
        .write(globals.json, globals.colors.out, stdout)
        .map_err(|error| {
            tracing::debug!(kind = ?error.kind(), "cannot write stdout");
            CliError::internal()
        })
}
