//! `tyr vault unlock` and `tyr vault lock` (`cli-surface.md` sections 3.4 and 3.5).
//!
//! Neither starts the agent (`ipc-contract.md` section 8). The master password is sent to the
//! agent and dropped right after it (`TM-MEM-12`); nothing SECRET is logged at any level
//! (`TM-LEAK-1`).

use std::io::{IsTerminal, Write};
use std::time::Duration;

use tyr_agent_client::{BlockingAgent, ConnectError, SLOW_AFTER, Unavailable};

use crate::error::{CliError, from_connect_error, from_request_error};
use crate::globals::{Globals, waiting_notice_wanted};
use crate::output::{VaultLock, VaultUnlock, warn};
use crate::preflight::unlock_with_retries;
use crate::prompter::Prompter;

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
    let connected = BlockingAgent::connect(&socket).map_err(|error| {
        if let ConnectError::Unavailable(Unavailable::UnsafeLocation(reason)) = &error {
            warn(
                &format!("not connecting to the agent: {reason}"),
                // No hint, and the reason may hold a path.
                None,
                globals.json,
                globals.colors.err,
                stderr,
            );
        }
        tracing::debug!(%error, "cannot connect to the agent");
        from_connect_error(&error)
    });
    connected.map(|mut agent| {
        agent.set_profile(globals.profile.map(str::to_owned));
        agent
    })
}

/// The most the error of a signed-out `default` waits to learn of other logins.
const OTHER_LOGINS_WAIT: Duration = Duration::from_millis(500);

/// The other profiles that are logged in, ordered by name; empty when the agent does not say so
/// within [`OTHER_LOGINS_WAIT`]. It only adds to an error already decided, so no failure here is
/// reported.
pub(crate) fn other_logins() -> Vec<String> {
    let socket = tyr_ipc::socket_path_from_env();
    let rows = match BlockingAgent::profiles_within(&socket, OTHER_LOGINS_WAIT) {
        Ok(rows) => rows,
        Err(error) => {
            tracing::debug!(%error, "the other profiles are not known");
            return Vec::new();
        }
    };
    rows.into_iter()
        .filter(|row| row.logged_in == Some(true) && row.profile != "default")
        .map(|row| row.profile)
        // Only a valid name is echoed.
        .filter(|name| tyr_ipc::is_profile_name(name))
        .collect()
}

/// Say on stderr that the server is slow, once, when a person is at a terminal and did not ask for
/// `--json` (`ipc-contract.md` section 8.2).
pub(crate) fn say_when_slow(agent: &mut BlockingAgent, globals: Globals) {
    if waiting_notice_wanted(globals.json, std::io::stderr().is_terminal()) {
        agent.on_slow(SLOW_AFTER, || {
            // Nothing more can be done when stderr is closed.
            // arch-lint: allow(no-silent-result-drop)
            writeln!(std::io::stderr(), "waiting for the server...").ok();
        });
    }
}

/// Run `vault unlock`: the agent, then `status`, then the password, then `unlock`.
///
/// # Errors
///
/// `agent_unavailable`, `agent_version_mismatch` (before any input is read), the state errors,
/// `not_logged_in`, `prompt_required`, `cancelled`, `usage` for a line over the limit,
/// `wrong_password`, `unsupported` and `internal`.
pub fn vault_unlock(
    globals: Globals,
    password_stdin: bool,
    stdout: &mut impl Write,
    stderr: &mut impl Write,
) -> Result<(), CliError> {
    let mut agent = connect(globals, stderr)?;
    let status = agent.status().map_err(|error| {
        tracing::debug!(%error, "status failed");
        from_request_error(&error)
    })?;
    if !status.logged_in {
        return Err(CliError::not_logged_in());
    }
    let mut prompt = Prompter::choose(globals, password_stdin);
    unlock_with_retries(&mut agent, &mut prompt, status.stamp.as_deref())?;
    VaultUnlock::write(globals.json, globals.colors.out, stdout)
        .map_err(|error| write_failed(&error))
}

/// Run `vault lock`: connect and lock, one profile or every one with `all`. It never reads the
/// state directory, and no agent is an error.
///
/// # Errors
///
/// `agent_unavailable`, `agent_version_mismatch` and `internal`.
pub fn vault_lock(
    globals: Globals,
    all: bool,
    stdout: &mut impl Write,
    stderr: &mut impl Write,
) -> Result<(), CliError> {
    let mut agent = connect(globals, stderr)?;
    let locked = if all { agent.lock_all() } else { agent.lock() };
    locked.map_err(|error| {
        tracing::debug!(%error, "lock failed");
        from_request_error(&error)
    })?;
    VaultLock::write(globals.json, globals.colors.out, stdout).map_err(|error| write_failed(&error))
}
