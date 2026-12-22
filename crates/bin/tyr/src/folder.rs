//! `tyr folder create` (`cli-surface.md` section 3.24): the first write command, and the one the
//! others follow. The check order is that of section 3.18, which is the sequence of
//! `local-state.md` section 6: usage, the local state, the agent and its `encrypt` capability,
//! the unlock, the first check of the name with no lock held, then the state lock, the account
//! read again and compared, and under that hold `encrypt`, the request and the cache update.
//!
//! The typed name is never echoed, logged or put in an error (`TM-LEAK-2`); request and answer
//! bodies are never logged (`TM-LEAK-1`).

use std::io::Write;

use tyr_api::{HttpWriter, JsonFolderReader};
use tyr_identity::{LocalState, StateLock, identity};
use tyr_store::StateDir;
use tyr_vault::{create_folder, name_is_taken};

use crate::error::{CliError, from_folder_error, from_lock_error, from_state_error};
use crate::globals::Globals;
use crate::output::{CACHE_STALE_MESSAGE, FolderCreate, warn};
use crate::preflight::{self, Needs, ReadProbes};
use crate::state_lock::locker;
use crate::usage;
use crate::vault::{Tokens, run_sync};

fn write_failed(error: &std::io::Error) -> CliError {
    tracing::debug!(kind = ?error.kind(), "cannot write stdout");
    CliError::internal()
}

/// Run `folder create`.
///
/// # Errors
///
/// `usage` for an empty name, the state errors, `not_logged_in`, `not_synced`, the agent errors
/// (`agent_unavailable`, `agent_version_mismatch`, also for an agent that cannot `encrypt`), the
/// unlock errors, `folder_exists`, `state_busy`, `session_expired`, `write_rejected`,
/// `outcome_unknown`, the network errors and `internal`.
pub fn folder_create(
    globals: Globals,
    name: &str,
    stdout: &mut impl Write,
    stderr: &mut impl Write,
) -> Result<(), CliError> {
    if name.is_empty() {
        return Err(usage::empty_folder_name());
    }
    let state = StateDir::from_env().map_err(from_state_error)?;
    let mut probes = ReadProbes::new(&state, globals, stderr).needing_encrypt();
    preflight::run(
        Needs {
            account: true,
            agent: true,
            key: true,
        },
        &mut probes,
    )?;
    let (view, mut agent, before) = probes.finish_for_write().ok_or_else(CliError::internal)?;
    // The first check of the name, with no lock held: a command that is going to be refused asks
    // nothing more and takes no lock.
    if name_is_taken(&view.folders, name, &mut agent).map_err(from_folder_error)? {
        return Err(from_folder_error(tyr_vault::FolderError::Exists));
    }
    let _held = locker(&state).acquire().map_err(from_lock_error)?;
    // Under the lock: the account, the session and the cache are read again.
    if identity(&state).map_err(from_state_error)?.as_ref() != Some(&before) {
        return Err(CliError::account_changed());
    }
    let account = state
        .load_account()
        .map_err(from_state_error)?
        .ok_or_else(CliError::not_logged_in)?;
    let mut store = state.clone();
    let mut tokens = Tokens::new(state.clone());
    let mut server = HttpWriter::new(account.server, account.ca_file);
    let mut sync_state = state.clone();
    let created = create_folder(
        name,
        &mut store,
        &mut agent,
        &mut tokens,
        &mut server,
        &JsonFolderReader,
        || run_sync(&mut sync_state, &mut Tokens::new(state.clone())).is_ok(),
    )
    .map_err(|error| {
        tracing::debug!(%error, "folder create failed");
        from_folder_error(error)
    })?;
    FolderCreate::new(created.id.as_ref().map(|id| id.as_str().to_owned()))
        .write(globals.json, globals.colors.out, stdout)
        .map_err(|error| write_failed(&error))?;
    if created.cache_stale {
        warn(
            CACHE_STALE_MESSAGE,
            globals.json,
            globals.colors.err,
            stderr,
        );
    }
    Ok(())
}
