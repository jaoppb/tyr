//! `tyr item edit` (`cli-surface.md` section 3.21).
//!
//! The check order is that of section 3.18: the local state, the agent and the unlock, a first
//! resolution of the selector, the refusals and `--set-folder` with no lock held, the item secrets
//! with no lock held, then the state lock, the account read again and compared, the selector and
//! the refusals resolved again against the cache, and under that hold `encrypt`, the request and
//! the cache update.
//!
//! Nothing typed is echoed, logged or put in an error (`TM-LEAK-2`); request and answer bodies are
//! never logged (`TM-LEAK-1`); every plaintext buffer is zeroized (`TM-MEM-12`).

use std::io::Write;
use std::time::{SystemTime, UNIX_EPOCH};

use tyr_agent_client::BlockingAgent;
use tyr_cipher_json::JsonCipherReader;
use tyr_identity::StateLock;
use tyr_prompt::Stdin;
use tyr_store::StateDir;
use tyr_vault::{
    Change, CipherEditor, CipherIds, FolderError, ItemEdit, NewUri, SelectedWriteError,
    SnapshotStore, edit_item, load_view, select_folder, write_target,
};
use tyr_vault_domain::{Content, ItemId, LoginItem, SyncTime, VaultView};

use crate::error::{
    CliError, from_edit_error, from_folder_error, from_load_error, from_lock_error, from_refusal,
    from_selected_write_error, from_state_error,
};
use crate::folder::under_lock;
use crate::globals::Globals;
use crate::item::{ItemTarget, select};
use crate::item_create::generated;
use crate::item_input::{EditInput, PasswordSource, Secret, Secrets, ask_sources};
use crate::output::{CACHE_STALE_MESSAGE, ItemEdited, warn, warn_unverified};
use crate::preflight::{self, Needs, ReadProbes};
use crate::prompter::Prompter;
use crate::state_lock::locker;
use crate::vault::run_sync;

fn write_failed(error: &std::io::Error) -> CliError {
    tracing::debug!(kind = ?error.kind(), "cannot write stdout");
    CliError::internal()
}

/// The time of this change, for the password history.
fn now() -> String {
    let secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |elapsed| elapsed.as_secs());
    // A clock past the year 9999 has no use here: it reads as the epoch, never as an error.
    // arch-lint: allow(no-silent-result-drop)
    let time = SyncTime::from_unix_secs(secs).unwrap_or(SyncTime::EPOCH);
    time.to_rfc3339()
}

/// The one item `target` names, as it is in the cache now, or the refusal of it
/// (`cli-surface.md` 3.18 and 8): by ID any stored object, refused by name of the reason before
/// the narrowing flags; by name or URL a personal, untrashed login `tyr` can write back.
fn resolve(
    state: &StateDir,
    target: &ItemTarget,
    agent: &mut BlockingAgent,
    globals: Globals,
    stderr: &mut impl Write,
) -> Result<LoginItem, CliError> {
    let view = load_view(state, &JsonCipherReader).map_err(from_load_error)?;
    let snapshot = SnapshotStore::load(state)
        .map_err(|error| from_folder_error(FolderError::State(error)))?
        .ok_or_else(CliError::not_synced)?;
    // Not the shape of an ID is an answer here (a name or a URL), not an error to report.
    // arch-lint: allow(no-silent-result-drop)
    let id: Option<ItemId> = ItemId::parse(&target.item).ok();
    let found = match &id {
        Some(id) => write_target(&snapshot.ciphers, id, &JsonCipherReader).map_err(from_refusal)?,
        None => None,
    };
    let items = if let Some(found) = &found {
        found.require_editable().map_err(from_refusal)?;
        found.require_untrashed().map_err(from_refusal)?;
        if JsonCipherReader.has_unsupported_encryption(found.cipher) {
            return Err(CliError::unsupported_encryption());
        }
        let item = view
            .items
            .iter()
            .find(|item| Some(&item.id) == id.as_ref())
            .ok_or_else(CliError::item_undecryptable)?;
        vec![item.clone()]
    } else {
        // An item that cannot be written back is no candidate of a name or a URL.
        let refused: Vec<ItemId> = snapshot
            .ciphers
            .iter()
            .filter(|cipher| JsonCipherReader.has_unsupported_encryption(cipher))
            .filter_map(|cipher| JsonCipherReader.id(cipher))
            .collect();
        view.items
            .iter()
            .filter(|item| !refused.contains(&item.id))
            .cloned()
            .collect()
    };
    let candidates = VaultView {
        synced_at: view.synced_at,
        folders: view.folders,
        items,
        trashed: Vec::new(),
    };
    match select(&candidates, agent, target.clone(), globals, stderr) {
        // A blob cipher is read and listed like any login, and never written (`cli-surface.md`
        // section 3.18).
        Ok(selection) if matches!(selection.item.content, Content::Blob(_)) => {
            Err(CliError::read_only_format())
        }
        Ok(selection) => Ok(selection.item.clone()),
        Err(error) if found.is_none() && id.is_some() && error == CliError::no_match() => {
            Err(CliError::no_match_unsynced())
        }
        Err(error) => Err(error),
    }
}

const fn has_password(item: &LoginItem) -> bool {
    matches!(&item.content, Content::Fields(held) if held.password.is_some())
}

/// A secret the edit sets, as the source to ask.
fn source<T>(change: Change<T>, absent: T) -> (T, bool) {
    match change {
        Change::Set(source) => (source, false),
        Change::Clear => (absent, true),
        Change::Keep => (absent, false),
    }
}

fn asked<T>(value: Option<T>, clear: bool) -> Change<T> {
    match value {
        Some(value) => Change::Set(value),
        None if clear => Change::Clear,
        None => Change::Keep,
    }
}

/// Ask for every secret of the edit, in order, with no lock held.
fn ask(input: EditInput, globals: Globals) -> Result<ItemEdit, CliError> {
    let mut prompt = Prompter::choose(globals, false);
    if input.needs_prompt() && !prompt.can_prompt() {
        return Err(CliError::prompt_required());
    }
    let (password, clear_password) = source(input.password, PasswordSource::Absent);
    let (totp, clear_totp) = source(input.totp, Secret::Absent);
    let (notes, clear_notes) = source(input.notes, Secret::Absent);
    let Secrets {
        password,
        totp,
        notes,
    } = ask_sources(
        password,
        totp,
        notes,
        &mut Stdin::fd0(),
        &mut prompt,
        generated,
    )?;
    Ok(ItemEdit {
        name: input.name,
        username: input.username,
        password: asked(password, clear_password),
        totp: asked(totp, clear_totp),
        notes: asked(notes, clear_notes),
        folder: input.folder,
        clear_uris: input.clear_uris,
        add_uris: input
            .add_uris
            .into_iter()
            .map(|uri| NewUri {
                uri: uri.uri,
                rule: uri.rule,
            })
            .collect(),
    })
}

/// Run `item edit`.
///
/// # Errors
///
/// `usage`, the state errors, `not_logged_in`, `not_synced` (also for a cache with no user id),
/// the agent errors (`agent_unavailable`, `agent_version_mismatch`, also for an agent that cannot
/// `encrypt`, or compare when a stored password is to be replaced), the unlock errors, `no_match`
/// and `ambiguous_match`, the refusals of exit 19, `prompt_required`, `cancelled`,
/// `pinentry_unsafe`, `pinentry_failed`, `state_busy`, `totp_unsupported`, `session_expired`,
/// `write_rejected`, `outcome_unknown`, the network errors and `internal`.
pub fn item_edit(
    globals: Globals,
    target: &ItemTarget,
    input: EditInput,
    stdout: &mut impl Write,
    stderr: &mut impl Write,
) -> Result<(), CliError> {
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
    let (view, mut agent, before) = probes.finish_for_write().ok_or_else(CliError::internal)?;
    // The first resolution, with no lock held: a command that is going to be refused asks no
    // secret. Its warnings are left to the second.
    let item = resolve(&state, target, &mut agent, globals, &mut std::io::sink())?;
    if let Change::Set(selector) = &input.folder {
        select_folder(&view.folders, selector, &mut agent)
            .map_err(|error| from_selected_write_error(SelectedWriteError::Select(error)))?;
    }
    let sets_password = matches!(input.password, Change::Set(_));
    if sets_password && has_password(&item) && !agent.supports_encrypt_compare() {
        return Err(CliError::agent_version_mismatch());
    }
    let edit = ask(input, globals)?;
    let _held = locker(&state).acquire().map_err(from_lock_error)?;
    // Under the lock: the account, the session and the cache are read again.
    let (mut server, mut tokens) = under_lock(&state, &before)?;
    let item = resolve(&state, target, &mut agent, globals, stderr)?;
    let mut store = state.clone();
    let mut sync_state = state.clone();
    let edited = edit_item(
        &item.id,
        edit,
        &now(),
        &mut store,
        &mut agent,
        &mut tokens,
        &mut server,
        &JsonCipherReader,
        || {
            run_sync(
                &mut sync_state,
                &mut crate::vault::Tokens::new(state.clone()),
            )
            .is_ok()
        },
    )
    .map_err(|error| {
        tracing::debug!(%error, "item edit failed");
        from_edit_error(error)
    })?;
    ItemEdited::new(item.id.as_str().to_owned(), edited.changed)
        .write(globals.json, globals.colors.out, stdout)
        .map_err(|error| write_failed(&error))?;
    warn_unverified(edited.unverified_uris, globals, stderr);
    if edited.cache_stale {
        warn(
            CACHE_STALE_MESSAGE,
            globals.json,
            globals.colors.err,
            stderr,
        );
    }
    Ok(())
}
