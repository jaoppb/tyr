//! `tyr item create` (`cli-surface.md` section 3.20).
//!
//! The check order is that of section 3.18, which is the sequence of `local-state.md` section 6:
//! the document of `--stdin-json` is read whole, then the local state (and, for a create, a cache
//! with a `user_id`), the agent and its `encrypt` capability, the unlock, the first resolution of
//! `--folder` with no lock held, the item secrets with no lock held, then the state lock, the
//! account read again and compared, and under that hold `encrypt`, the request and the cache
//! update.
//!
//! Nothing typed is echoed, logged or put in an error (`TM-LEAK-2`); request and answer bodies are
//! never logged (`TM-LEAK-1`); every plaintext buffer is zeroized, the secrets as soon as `encrypt`
//! has answered (`TM-MEM-12`).

use std::io::Write;

use tyr_api::HttpWriter;
use tyr_cipher_json::JsonCipherReader;
use tyr_generator::{PasswordOptions, generate_password};
use tyr_identity::{LocalState, StateLock, identity};
use tyr_prompt::Stdin;
use tyr_store::StateDir;
use tyr_vault::{
    FolderError, NewItem, NewUri, SelectedWriteError, SnapshotStore, create_item, select_folder,
};
use tyr_vault_domain::Plaintext;

use crate::error::{
    CliError, from_create_error, from_folder_error, from_lock_error, from_selected_write_error,
    from_state_error,
};
use crate::globals::Globals;
use crate::item_input::{CreateInput, ask_secrets};
use crate::output::{CACHE_STALE_MESSAGE, ItemCreate, warn};
use crate::preflight::{self, Needs, ReadProbes};
use crate::prompter::Prompter;
use crate::state_lock::locker;
use crate::vault::{Tokens, run_sync};

/// The OS random source as the generator's byte source.
struct OsRandom;

impl tyr_generator::ByteSource for OsRandom {
    fn fill(&mut self, buffer: &mut [u8]) -> Result<(), tyr_generator::SourceFailed> {
        tyr_random::fill(buffer).map_err(|_| tyr_generator::SourceFailed)
    }
}

/// A password made with the defaults of `password generate` (3.17), zeroized when dropped and
/// never printed.
pub(crate) fn generated() -> Result<Plaintext, CliError> {
    let value = generate_password(&PasswordOptions::default(), &mut OsRandom).map_err(|error| {
        tracing::debug!(%error, "cannot generate");
        CliError::internal()
    })?;
    Ok(Plaintext::new(value.as_bytes().to_vec()))
}

fn write_failed(error: &std::io::Error) -> CliError {
    tracing::debug!(kind = ?error.kind(), "cannot write stdout");
    CliError::internal()
}

/// Run `item create`.
///
/// # Errors
///
/// `usage`, the state errors, `not_logged_in`, `not_synced` (also for a cache with no user id),
/// the agent errors (`agent_unavailable`, `agent_version_mismatch`, also for an agent that cannot
/// `encrypt`), the unlock errors, `no_match` and `ambiguous_match` for `--folder`,
/// `prompt_required`, `cancelled`, `pinentry_unsafe`, `pinentry_failed`, `state_busy`,
/// `totp_unsupported`, `session_expired`, `write_rejected`, `outcome_unknown`, the network errors
/// and `internal`.
pub fn item_create(
    globals: Globals,
    mut input: CreateInput,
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
    // The first resolution of the folder, with no lock held: a command that is going to be
    // refused asks no secret.
    if let Some(selector) = &input.folder {
        select_folder(&view.folders, selector, &mut agent)
            .map_err(|error| from_selected_write_error(SelectedWriteError::Select(error)))?;
    }
    // The secrets, in order, with no lock held. A prompt that cannot open is exit 10 before any
    // of them is asked.
    let mut prompt = Prompter::choose(globals, false);
    if input.needs_prompt() && !prompt.can_prompt() {
        return Err(CliError::prompt_required());
    }
    let secrets = ask_secrets(&mut input, &mut Stdin::fd0(), &mut prompt, generated)?;
    let item = NewItem {
        name: input.name,
        username: input.username,
        password: secrets.password,
        totp: secrets.totp,
        notes: secrets.notes,
        uris: input
            .uris
            .into_iter()
            .map(|uri| NewUri {
                uri: uri.uri,
                rule: uri.rule,
            })
            .collect(),
        folder: input.folder,
    };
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
    let created = create_item(
        item,
        &mut store,
        &mut agent,
        &mut tokens,
        &mut server,
        &JsonCipherReader,
        || run_sync(&mut sync_state, &mut Tokens::new(state.clone())).is_ok(),
    )
    .map_err(|error| {
        tracing::debug!(%error, "item create failed");
        from_create_error(error)
    })?;
    ItemCreate::new(created.id.as_ref().map(|id| id.as_str().to_owned()))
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
