//! `tyr folder create`, `rename` and `delete` (`cli-surface.md` sections 3.24 to 3.26).
//!
//! The check order is that of section 3.18, which is the sequence of `local-state.md` section 6:
//! usage, the local state, the agent and its `encrypt` capability, the unlock, the first check of
//! the name with no lock held, then the state lock, the account read again and compared, and under
//! that hold `encrypt`, the request and the cache update.
//!
//! The typed name is never echoed, logged or put in an error (`TM-LEAK-2`); request and answer
//! bodies are never logged (`TM-LEAK-1`).

use std::io::Write;

use tyr_api::{HttpWriter, JsonFolderReader};
use tyr_identity::{LocalState, StateLock, identity};
use tyr_store::StateDir;
use tyr_vault::{
    After, BlobRequest, DecryptError, DecryptGroup, Decryptor, FieldError, FolderError, OpenedBlob,
    create_folder, delete_folder, folder_by_id, name_is_taken, rename_folder, select_folder,
};
use tyr_vault_domain::Plaintext;

use crate::error::{
    CliError, from_folder_error, from_lock_error, from_selected_write_error, from_state_error,
};
use crate::globals::Globals;
use crate::output::{CACHE_STALE_MESSAGE, FolderChanged, FolderCreate, warn};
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

/// Run `folder rename`.
///
/// # Errors
///
/// As [`folder_create`], and `no_match` (8) or `ambiguous_match` (9) for the selector.
pub fn folder_rename(
    globals: Globals,
    selector: &str,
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
    // The first resolution, with no lock held: the selector, then the new name.
    select_folder(&view.folders, selector, &mut agent)
        .map_err(|error| from_selected_write_error(error.into()))?;
    if name_is_taken(&view.folders, name, &mut agent).map_err(from_folder_error)? {
        return Err(from_folder_error(FolderError::Exists));
    }
    let _held = locker(&state).acquire().map_err(from_lock_error)?;
    let (mut server, mut tokens) = under_lock(&state, &before)?;
    let mut store = state.clone();
    let mut sync_state = state.clone();
    let changed = rename_folder(
        selector,
        name,
        &mut store,
        &mut agent,
        &mut tokens,
        &mut server,
        After {
            reader: &JsonFolderReader,
            resync: || run_sync(&mut sync_state, &mut Tokens::new(state.clone())).is_ok(),
        },
    )
    .map_err(|error| {
        tracing::debug!(%error, "folder rename failed");
        from_selected_write_error(error)
    })?;
    finish("renamed", &changed, globals, stdout, stderr)
}

/// What stands in for the agent when the selector is a cached folder's ID: it is never asked.
struct NoAgent;

impl Decryptor for NoAgent {
    fn decrypt(
        &mut self,
        _groups: &[DecryptGroup<'_>],
    ) -> Result<Vec<Vec<Result<Plaintext, FieldError>>>, DecryptError> {
        Err(DecryptError::Unavailable)
    }

    fn open_blobs(
        &mut self,
        _requests: &[BlobRequest<'_>],
    ) -> Result<Vec<Result<OpenedBlob, FieldError>>, DecryptError> {
        Err(DecryptError::Unavailable)
    }
}

/// Run `folder delete`. By ID, with the folder in the cache, it needs no agent and no key and
/// works with a locked vault (`cli-surface.md` section 3.18).
///
/// # Errors
///
/// As [`folder_create`] without the name errors, and `no_match` (8) or `ambiguous_match` (9).
pub fn folder_delete(
    globals: Globals,
    selector: &str,
    stdout: &mut impl Write,
    stderr: &mut impl Write,
) -> Result<(), CliError> {
    let state = StateDir::from_env().map_err(from_state_error)?;
    let mut probes = ReadProbes::new(&state, globals, stderr);
    preflight::run(
        Needs {
            account: true,
            agent: false,
            key: false,
        },
        &mut probes,
    )?;
    let before = probes.identity().cloned().ok_or_else(CliError::internal)?;
    let by_id = probes
        .cache()
        .is_some_and(|view| folder_by_id(&view.folders, selector).is_some());
    if by_id {
        return delete_with(
            globals,
            &state,
            selector,
            &before,
            &mut NoAgent,
            stdout,
            stderr,
        );
    }
    preflight::run(
        Needs {
            account: false,
            agent: true,
            key: true,
        },
        &mut probes,
    )?;
    let mut agent = probes.into_agent().ok_or_else(CliError::internal)?;
    delete_with(
        globals, &state, selector, &before, &mut agent, stdout, stderr,
    )
}

fn delete_with(
    globals: Globals,
    state: &StateDir,
    selector: &str,
    before: &tyr_identity::Identity,
    decryptor: &mut impl Decryptor,
    stdout: &mut impl Write,
    stderr: &mut impl Write,
) -> Result<(), CliError> {
    // The first resolution, with no lock held, so a command that is going to be refused takes no
    // lock.
    let first = tyr_vault::load_view(state, &tyr_cipher_json::JsonCipherReader)
        .map_err(crate::error::from_load_error)?;
    select_folder(&first.folders, selector, decryptor)
        .map_err(|error| from_selected_write_error(error.into()))?;
    let _held = locker(state).acquire().map_err(from_lock_error)?;
    let (mut server, mut tokens) = under_lock(state, before)?;
    let store = state.clone();
    let mut sync_state = state.clone();
    let changed = delete_folder(
        selector,
        &store,
        decryptor,
        &mut tokens,
        &mut server,
        || run_sync(&mut sync_state, &mut Tokens::new(state.clone())).is_ok(),
    )
    .map_err(|error| {
        tracing::debug!(%error, "folder delete failed");
        from_selected_write_error(error)
    })?;
    finish("deleted", &changed, globals, stdout, stderr)
}

/// Under the lock: the identity read again and compared with what was read before any prompt,
/// then the server and the tokens of the write.
pub(crate) fn under_lock(
    state: &StateDir,
    before: &tyr_identity::Identity,
) -> Result<(HttpWriter, Tokens), CliError> {
    if identity(state).map_err(from_state_error)?.as_ref() != Some(before) {
        return Err(CliError::account_changed());
    }
    let account = state
        .load_account()
        .map_err(from_state_error)?
        .ok_or_else(CliError::not_logged_in)?;
    Ok((
        HttpWriter::new(account.server, account.ca_file),
        Tokens::new(state.clone()),
    ))
}

fn finish(
    verb: &'static str,
    changed: &tyr_vault::Changed,
    globals: Globals,
    stdout: &mut impl Write,
    stderr: &mut impl Write,
) -> Result<(), CliError> {
    FolderChanged::new(verb, changed.id.as_str().to_owned())
        .write(globals.json, globals.colors.out, stdout)
        .map_err(|error| write_failed(&error))?;
    if changed.cache_stale {
        warn(
            CACHE_STALE_MESSAGE,
            globals.json,
            globals.colors.err,
            stderr,
        );
    }
    Ok(())
}
