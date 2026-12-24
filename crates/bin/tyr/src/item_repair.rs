//! `tyr item repair` (`cli-surface.md` section 3.27).
//!
//! The check order is that of section 3.18: the local state, the agent and the unlock, then the
//! state lock, the account read again and compared, and under that hold the selection and one
//! update per item. Nothing is asked between the unlock and the writes.
//!
//! The values that keep items are PRIVATE (`TM-LEAK-2`): never echoed, logged or put in an error.

use std::io::Write;
use std::time::{SystemTime, UNIX_EPOCH};

use tyr_agent_client::BlockingAgent;
use tyr_cipher_json::JsonCipherReader;
use tyr_identity::StateLock;
use tyr_store::StateDir;
use tyr_vault::{
    DefaultMatch, FolderError, Repair, RepairOutcome, SelectError, Selector, SnapshotStore,
    load_view, repair_items, select_all,
};
use tyr_vault_domain::{ItemId, SyncTime, VaultView};

use crate::error::{
    CliError, from_folder_error, from_load_error, from_lock_error, from_select_error,
    from_state_error,
};
use crate::folder::under_lock;
use crate::globals::Globals;
use crate::list::require_blob_support;
use crate::output::{
    CACHE_STALE_MESSAGE, ItemRepaired, skipped_folders_message, skipped_items_message,
    unchecked_uris_message, warn, warn_unverified,
};
use crate::preflight::{self, Needs, ReadProbes};
use crate::state_lock::locker;
use crate::vault::{Tokens, run_sync};

fn write_failed(error: &std::io::Error) -> CliError {
    tracing::debug!(kind = ?error.kind(), "cannot write stdout");
    CliError::internal()
}

/// The values that keep items; with none, every item. `Debug` prints none.
pub struct RepairTarget {
    /// `<item>`: an ID, a URL or a name.
    pub item: Option<String>,
    /// `--username`.
    pub username: Option<String>,
    /// `--folder`.
    pub folder: Option<String>,
    /// `--uri`.
    pub uri: Option<String>,
    /// `cli.default_uri_match`.
    pub default_match: DefaultMatch,
}

impl std::fmt::Debug for RepairTarget {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("RepairTarget(..)")
    }
}

/// The time of this change.
fn now() -> String {
    let secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |elapsed| elapsed.as_secs());
    // A clock past the year 9999 has no use here: it reads as the epoch, never as an error.
    // arch-lint: allow(no-silent-result-drop)
    let time = SyncTime::from_unix_secs(secs).unwrap_or(SyncTime::EPOCH);
    time.to_rfc3339()
}

/// The items `target` keeps, the trash too, since an official client can restore an item and then
/// save it. Writes the warnings of what the selection left out.
fn matched(
    state: &StateDir,
    target: &RepairTarget,
    agent: &mut BlockingAgent,
    globals: Globals,
    stderr: &mut impl Write,
) -> Result<Vec<ItemId>, CliError> {
    let view = load_view(state, &JsonCipherReader).map_err(from_load_error)?;
    let all = VaultView {
        synced_at: view.synced_at,
        folders: view.folders,
        items: view.items.into_iter().chain(view.trashed).collect(),
        trashed: Vec::new(),
    };
    let by_url = target.uri.is_some()
        || target
            .item
            .as_deref()
            .is_some_and(|item| item.contains("://"));
    if by_url && !agent.supports_uri_match() {
        return Err(CliError::agent_version_mismatch());
    }
    require_blob_support(&all, agent)?;
    let selector = Selector {
        // No `<item>` is the empty one, which `select_all` reads as every item.
        // arch-lint: allow(no-silent-result-drop)
        item: target.item.clone().unwrap_or_default(),
        username: target.username.clone(),
        folder: target.folder.clone(),
        uri: target.uri.clone(),
        default_match: target.default_match,
    };
    let (skipped, result) = match select_all(&all, agent, &selector) {
        Ok(found) => (
            (
                found.skipped_items,
                found.skipped_folders,
                found.unchecked_uris,
            ),
            Ok(found.ids),
        ),
        Err(error) => {
            tracing::debug!(%error, "selection failed");
            let skipped = match &error {
                SelectError::ItemUndecryptable {
                    skipped_items,
                    skipped_folders,
                } => (*skipped_items, *skipped_folders, 0),
                SelectError::NoMatch {
                    skipped_items,
                    skipped_folders,
                    unchecked_uris,
                } => (*skipped_items, *skipped_folders, *unchecked_uris),
                _ => (0, 0, 0),
            };
            (skipped, Err(from_select_error(error)))
        }
    };
    let (items, folders, uris) = skipped;
    for (count, message) in [
        (items, skipped_items_message as fn(usize) -> String),
        (folders, skipped_folders_message),
        (uris, unchecked_uris_message),
    ] {
        if count > 0 {
            warn(&message(count), globals.json, globals.colors.err, stderr);
        }
    }
    result
}

/// What a report that did not do everything ends with.
fn failure(repair: &Repair) -> Option<CliError> {
    if let Some(error) = repair.stopped {
        return Some(from_folder_error(error));
    }
    repair
        .items
        .iter()
        .any(|item| item.outcome == RepairOutcome::Rejected)
        .then(CliError::write_rejected)
}

/// Run `item repair`.
///
/// # Errors
///
/// `usage` for an empty value, the state errors, `not_logged_in`, `not_synced` (also for a cache
/// with no user id), the agent and unlock errors, `no_match`, `state_busy`, `session_expired`, the
/// network errors and `internal`; after the report, `write_rejected` when the server refused an
/// update and the error that stopped the run, when one did.
pub fn item_repair(
    globals: Globals,
    target: &RepairTarget,
    dry_run: bool,
    stdout: &mut impl Write,
    stderr: &mut impl Write,
) -> Result<(), CliError> {
    let values = [&target.item, &target.username, &target.folder, &target.uri];
    if values
        .iter()
        .any(|value| value.as_deref().is_some_and(str::is_empty))
    {
        return Err(CliError::empty_value());
    }
    let state = StateDir::from_env().map_err(from_state_error)?;
    let mut probes = ReadProbes::new(&state, globals, stderr).needing_encrypt();
    preflight::run(
        Needs {
            account: true,
            agent: false,
            key: false,
        },
        &mut probes,
    )?;
    // A cache with no user id cannot make `encryptedFor` (`bitwarden-contracts.md` 21.10).
    let has_user = SnapshotStore::load(&state)
        .map_err(|error| from_folder_error(FolderError::State(error)))?
        .is_some_and(|snapshot| snapshot.user_id.is_some());
    if !has_user {
        return Err(CliError::not_synced());
    }
    preflight::run(
        Needs {
            account: false,
            agent: true,
            key: true,
        },
        &mut probes,
    )?;
    let (_, mut agent, before) = probes.finish_for_write().ok_or_else(CliError::internal)?;
    let _held = locker(&state).acquire().map_err(from_lock_error)?;
    let (mut server, mut tokens) = under_lock(&state, &before)?;
    let ids = matched(&state, target, &mut agent, globals, stderr)?;
    let mut store = state.clone();
    let mut sync_state = state.clone();
    let repair = repair_items(
        &ids,
        dry_run,
        &now(),
        &mut store,
        &mut agent,
        &mut tokens,
        &mut server,
        &JsonCipherReader,
        || run_sync(&mut sync_state, &mut Tokens::new(state.clone())).is_ok(),
    )
    .map_err(|error| {
        tracing::debug!(%error, "item repair failed");
        from_folder_error(error)
    })?;
    ItemRepaired::new(dry_run, &repair)
        .write(globals.json, globals.colors.out, stdout)
        .map_err(|error| write_failed(&error))?;
    let unverified = repair.items.iter().map(|item| item.unverified).sum();
    warn_unverified(unverified, globals, stderr);
    if repair.cache_stale {
        warn(
            CACHE_STALE_MESSAGE,
            globals.json,
            globals.colors.err,
            stderr,
        );
    }
    failure(&repair).map_or(Ok(()), Err)
}
