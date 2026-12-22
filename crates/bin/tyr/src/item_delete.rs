//! `tyr item delete` and `tyr item restore` (`cli-surface.md` sections 3.22 and 3.23).
//!
//! The check order is that of section 3.18. By ID, with the item in the cache and no narrowing
//! flag that needs a decryption, no agent is asked and the vault may be locked; the refusals come
//! before any unlock. The selector and the refusals are resolved once with no lock held and again
//! under the state lock, and only the ID goes to the server.
//!
//! What was typed is never echoed, logged or put in an error (`TM-LEAK-2`).

use std::io::Write;

use tyr_agent_client::BlockingAgent;
use tyr_api::HttpWriter;
use tyr_cipher_json::JsonCipherReader;
use tyr_identity::{Identity, StateLock};
use tyr_store::StateDir;
use tyr_vault::{
    FolderError, SnapshotStore, folder_by_id, load_view, purge_item, restore_item, trash_item,
    write_target,
};
use tyr_vault_domain::{ItemId, Snapshot, VaultView};

use crate::error::{
    CliError, from_folder_error, from_load_error, from_lock_error, from_refusal, from_state_error,
};
use crate::folder::under_lock;
use crate::globals::Globals;
use crate::item::{ItemTarget, select};
use crate::output::{CACHE_STALE_MESSAGE, ItemDeleted, ItemRestored, warn};
use crate::preflight::{self, Needs, ReadProbes};
use crate::state_lock::locker;
use crate::usage;
use crate::vault::{Tokens, run_sync};

fn write_failed(error: &std::io::Error) -> CliError {
    tracing::debug!(kind = ?error.kind(), "cannot write stdout");
    CliError::internal()
}

/// The cache as the server's objects and as the read view.
struct Cache {
    snapshot: Snapshot,
    view: VaultView,
}

fn read_cache(state: &StateDir) -> Result<Cache, CliError> {
    let view = load_view(state, &JsonCipherReader).map_err(from_load_error)?;
    let snapshot = SnapshotStore::load(state)
        .map_err(|error| from_folder_error(FolderError::State(error)))?
        .ok_or_else(CliError::not_synced)?;
    Ok(Cache { snapshot, view })
}

/// The `<item>` when it has the shape of an ID.
fn as_id(item: &str) -> Option<ItemId> {
    // Not the shape of an ID is an answer here (a name or a URL), not an error to report.
    // arch-lint: allow(no-silent-result-drop)
    ItemId::parse(item).ok()
}

/// Whether narrowing by the flags of `target` needs a decryption (`cli-surface.md` 3.18).
fn needs_decryption(target: &ItemTarget, view: &VaultView) -> bool {
    target.username.is_some()
        || target.uri.is_some()
        || target
            .folder
            .as_deref()
            .is_some_and(|folder| folder_by_id(&view.folders, folder).is_none())
}

/// Whether [`resolve`] will ask the agent. The refusals of an ID come out of here, so that they
/// precede any unlock.
fn needs_agent(target: &ItemTarget, permanent: bool, cache: &Cache) -> Result<bool, CliError> {
    let Some(id) = as_id(&target.item) else {
        return Ok(true);
    };
    let Some(found) =
        write_target(&cache.snapshot.ciphers, &id, &JsonCipherReader).map_err(from_refusal)?
    else {
        return Ok(true);
    };
    if !permanent {
        found.require_untrashed().map_err(from_refusal)?;
    }
    Ok(needs_decryption(target, &cache.view))
}

/// The ID of the one item `target` names, or the refusal of it. `agent` is `None` when
/// [`needs_agent`] said none is needed.
fn resolve(
    cache: &Cache,
    target: &ItemTarget,
    permanent: bool,
    agent: Option<&mut BlockingAgent>,
    globals: Globals,
    stderr: &mut impl Write,
) -> Result<ItemId, CliError> {
    let id = as_id(&target.item);
    if let Some(id) = &id
        && let Some(found) =
            write_target(&cache.snapshot.ciphers, id, &JsonCipherReader).map_err(from_refusal)?
    {
        if !permanent {
            found.require_untrashed().map_err(from_refusal)?;
        }
        if !needs_decryption(target, &cache.view) {
            let wanted = target
                .folder
                .as_deref()
                .and_then(|folder| folder_by_id(&cache.view.folders, folder));
            if wanted.is_some() && wanted != found.folder_id {
                return Err(CliError::no_match());
            }
            return Ok(id.clone());
        }
        // The flags narrow this one item, trashed or not, by the rules of section 6.
        let item = cache
            .view
            .items
            .iter()
            .chain(&cache.view.trashed)
            .find(|item| item.id == *id)
            .ok_or_else(CliError::item_undecryptable)?;
        let one = VaultView {
            synced_at: cache.view.synced_at,
            folders: cache.view.folders.clone(),
            items: vec![item.clone()],
            trashed: Vec::new(),
        };
        // No agent means the `--folder` ID left the cache after the first resolution.
        let agent = agent.ok_or_else(CliError::no_match)?;
        select(&one, agent, target.clone(), globals, stderr)?;
        return Ok(id.clone());
    }
    // Not the ID of a cached object: a URL or a name, among the untrashed logins. With no agent
    // the ID left the cache after the first resolution.
    let Some(agent) = agent else {
        return Err(CliError::no_match_unsynced());
    };
    match select(&cache.view, agent, target.clone(), globals, stderr) {
        Ok(selection) => Ok(selection.item.id.clone()),
        Err(error) if id.is_some() && error.exit_code() == CliError::no_match().exit_code() => {
            Err(CliError::no_match_unsynced())
        }
        Err(error) => Err(error),
    }
}

/// Run `item delete`.
///
/// # Errors
///
/// `usage` for `--permanent` with a URL, the state errors, `not_logged_in`, `not_synced`, the
/// agent and unlock errors (only when a name, a URL or a decrypting flag is used), `no_match`,
/// `ambiguous_match`, the refusals of exit 19, `state_busy`, `session_expired`,
/// `write_rejected`, `outcome_unknown`, the network errors and `internal`.
pub fn item_delete(
    globals: Globals,
    target: &ItemTarget,
    permanent: bool,
    stdout: &mut impl Write,
    stderr: &mut impl Write,
) -> Result<(), CliError> {
    if permanent && (target.uri.is_some() || target.item.contains("://")) {
        return Err(usage::permanent_by_url());
    }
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
    let cache = read_cache(&state)?;
    let mut agent = if needs_agent(target, permanent, &cache)? {
        preflight::run(
            Needs {
                account: false,
                agent: true,
                key: true,
            },
            &mut probes,
        )?;
        Some(probes.into_agent().ok_or_else(CliError::internal)?)
    } else {
        None
    };
    // The first resolution, with no lock held, so a command that is going to be refused takes no
    // lock. It writes the warnings; the one under the lock does not repeat them.
    resolve(&cache, target, permanent, agent.as_mut(), globals, stderr)?;
    let _held = locker(&state).acquire().map_err(from_lock_error)?;
    let (mut server, mut tokens) = under_lock(&state, &before)?;
    let cache = read_cache(&state)?;
    let id = resolve(
        &cache,
        target,
        permanent,
        agent.as_mut(),
        globals,
        &mut std::io::sink(),
    )?;
    let cache_stale = send_delete(&state, &id, permanent, &mut tokens, &mut server)?;
    ItemDeleted::new(id.as_str().to_owned(), permanent)
        .write(globals.json, globals.colors.out, stdout)
        .map_err(|error| write_failed(&error))?;
    warn_stale(cache_stale, globals, stderr);
    Ok(())
}

fn send_delete(
    state: &StateDir,
    id: &ItemId,
    permanent: bool,
    tokens: &mut Tokens,
    server: &mut HttpWriter,
) -> Result<bool, CliError> {
    let mut sync_state = state.clone();
    let resync = || run_sync(&mut sync_state, &mut Tokens::new(state.clone())).is_ok();
    let sent = if permanent {
        let mut store = state.clone();
        purge_item(id, &mut store, &JsonCipherReader, tokens, server, resync)
    } else {
        trash_item(id, tokens, server, resync)
    };
    sent.map_err(|error| {
        tracing::debug!(%error, "item delete failed");
        from_folder_error(error)
    })
}

fn warn_stale(cache_stale: bool, globals: Globals, stderr: &mut impl Write) {
    if cache_stale {
        warn(
            CACHE_STALE_MESSAGE,
            globals.json,
            globals.colors.err,
            stderr,
        );
    }
}

/// The item of `id` in the cache, which a restore wants in the trash.
fn restorable(state: &StateDir, id: &ItemId) -> Result<(), CliError> {
    let cache = read_cache(state)?;
    write_target(&cache.snapshot.ciphers, id, &JsonCipherReader)
        .map_err(from_refusal)?
        .ok_or_else(CliError::no_match_unsynced)?
        .require_trashed()
        .map_err(from_refusal)
}

/// Run `item restore`. It never asks the agent: it works with a locked vault.
///
/// # Errors
///
/// `usage` for anything but an ID, the state errors, `not_logged_in`, `not_synced`, `no_match`,
/// the refusals of exit 19, `state_busy`, `session_expired`, `write_rejected`,
/// `outcome_unknown`, the network errors and `internal`.
pub fn item_restore(
    globals: Globals,
    item: &str,
    stdout: &mut impl Write,
    stderr: &mut impl Write,
) -> Result<(), CliError> {
    let id = as_id(item).ok_or_else(usage::restore_by_id_only)?;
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
    let before: Identity = probes.identity().cloned().ok_or_else(CliError::internal)?;
    restorable(&state, &id)?;
    let _held = locker(&state).acquire().map_err(from_lock_error)?;
    let (mut server, mut tokens) = under_lock(&state, &before)?;
    restorable(&state, &id)?;
    let mut store = state.clone();
    let mut sync_state = state.clone();
    let cache_stale = restore_item(
        &id,
        &mut store,
        &JsonCipherReader,
        &mut tokens,
        &mut server,
        || run_sync(&mut sync_state, &mut Tokens::new(state.clone())).is_ok(),
    )
    .map_err(|error| {
        tracing::debug!(%error, "item restore failed");
        from_folder_error(error)
    })?;
    ItemRestored::new(id.as_str().to_owned())
        .write(globals.json, globals.colors.out, stdout)
        .map_err(|error| write_failed(&error))?;
    warn_stale(cache_stale, globals, stderr);
    Ok(())
}
