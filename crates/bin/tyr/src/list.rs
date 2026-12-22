//! `tyr item list` and `tyr folder list` (`cli-surface.md` sections 3.8 and 3.11).
//!
//! Both read the cache and decrypt names through the agent; neither uses the network or syncs.
//! Decrypted names and usernames reach stdout only (`TM-LEAK-6`); nothing PRIVATE is logged at
//! any level (`TM-LEAK-2`), and no flag value is ever echoed.

use std::fmt;
use std::io::Write;

use tyr_agent_client::BlockingAgent;
use tyr_store::StateDir;
use tyr_vault::{DefaultMatch, ItemFilter, list_folders, list_items};
use tyr_vault_domain::{Content, VaultView};

use crate::error::{CliError, from_list_error, from_state_error};
use crate::globals::Globals;
use crate::output::{
    FolderListing, ItemListing, skipped_folders_message, skipped_items_message,
    unchecked_uris_message, warn,
};
use crate::preflight::{self, Needs, ReadProbes};

/// What a read command works on once every check has passed.
pub struct Read {
    /// The whole cache, loaded and validated.
    pub snapshot: VaultView,
    /// The agent, connected and holding the key.
    pub agent: BlockingAgent,
}

/// A vault with blob items needs an agent that opens them: one built before answers `open-blob`
/// as an unknown request, so this is checked before anything is sent.
///
/// # Errors
///
/// `agent_version_mismatch` (12).
pub fn require_blob_support(view: &VaultView, agent: &BlockingAgent) -> Result<(), CliError> {
    let blobs = view
        .items
        .iter()
        .chain(&view.trashed)
        .any(|item| matches!(item.content, Content::Blob(_)));
    if blobs && !agent.supports_blob() {
        return Err(CliError::agent_version_mismatch());
    }
    Ok(())
}

/// The shared preparation of the read commands.
///
/// The local state (the state directory, the account and session, the whole cache), then the
/// agent, then the key, in the order of `cli-surface.md` section 3. A locked vault is unlocked through the terminal prompt when one
/// is possible. #38's commands reuse it.
///
/// # Errors
///
/// The state errors, `not_logged_in` (3), `not_synced` (14), `agent_unavailable` (11),
/// `agent_version_mismatch` (12), `vault_locked` (4), and the prompt errors (`wrong_password`
/// 5, `cancelled` 130, `usage` 2, `unsupported`, `internal`).
pub fn prepare_read(globals: Globals, stderr: &mut impl Write) -> Result<Read, CliError> {
    let state = StateDir::from_env().map_err(from_state_error)?;
    let mut probes = ReadProbes::new(&state, globals, stderr);
    preflight::run(
        Needs {
            account: true,
            agent: true,
            key: true,
        },
        &mut probes,
    )?;
    let (snapshot, agent) = probes.finish().ok_or_else(CliError::internal)?;
    Ok(Read { snapshot, agent })
}

/// The flags of `item list`. The values are PRIVATE: `Debug` prints none.
#[derive(Clone, Default)]
pub struct ItemListOptions {
    /// `--folder <NAME or ID>`.
    pub folder: Option<String>,
    /// `--name <NAME>`.
    pub name: Option<String>,
    /// `--uri <URL>`.
    pub uri: Option<String>,
    /// `--trash`.
    pub trash: bool,
    /// `cli.default_uri_match`.
    pub default_match: DefaultMatch,
}

impl fmt::Debug for ItemListOptions {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("ItemListOptions(..)")
    }
}

fn write_failed(error: &std::io::Error) -> CliError {
    tracing::debug!(kind = ?error.kind(), "cannot write stdout");
    CliError::internal()
}

/// Run `item list`.
///
/// # Errors
///
/// The errors of [`prepare_read`], and `internal` when the agent fails or nothing could be
/// decrypted.
pub fn item_list(
    globals: Globals,
    options: ItemListOptions,
    stdout: &mut impl Write,
    stderr: &mut impl Write,
) -> Result<(), CliError> {
    let Read {
        snapshot,
        mut agent,
    } = prepare_read(globals, stderr)?;
    if options.uri.is_some() && !agent.supports_uri_match() {
        return Err(CliError::agent_version_mismatch());
    }
    require_blob_support(&snapshot, &agent)?;
    let filter = ItemFilter {
        name: options.name,
        folder: options.folder,
        uri: options.uri,
        default_match: options.default_match,
        trash: options.trash,
    };
    let list = list_items(&snapshot, &mut agent, &filter).map_err(|error| {
        tracing::debug!(%error, "list failed");
        from_list_error(error)
    })?;
    if list.skipped_items > 0 {
        warn(
            &skipped_items_message(list.skipped_items),
            globals.json,
            globals.colors.err,
            stderr,
        );
    }
    if list.skipped_folders > 0 {
        warn(
            &skipped_folders_message(list.skipped_folders),
            globals.json,
            globals.colors.err,
            stderr,
        );
    }
    if list.unchecked_uris > 0 {
        warn(
            &unchecked_uris_message(list.unchecked_uris),
            globals.json,
            globals.colors.err,
            stderr,
        );
    }
    ItemListing::new(&list.items)
        .write(globals.json, globals.colors.out, stdout)
        .map_err(|error| write_failed(&error))
}

/// Run `folder list`.
///
/// # Errors
///
/// As [`item_list`].
pub fn folder_list(
    globals: Globals,
    stdout: &mut impl Write,
    stderr: &mut impl Write,
) -> Result<(), CliError> {
    let Read {
        snapshot,
        mut agent,
    } = prepare_read(globals, stderr)?;
    let list = list_folders(&snapshot, &mut agent).map_err(|error| {
        tracing::debug!(%error, "list failed");
        from_list_error(error)
    })?;
    if list.skipped > 0 {
        warn(
            &skipped_folders_message(list.skipped),
            globals.json,
            globals.colors.err,
            stderr,
        );
    }
    FolderListing::new(&list.folders)
        .write(globals.json, globals.colors.out, stdout)
        .map_err(|error| write_failed(&error))
}
