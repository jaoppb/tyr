//! `tyr item delete` and `tyr item restore` (`cli-surface.md` sections 3.22 and 3.23).
//!
//! Each is a check and a write on the agent (section 3.18). By ID, with the item in the cache and
//! no narrowing flag that needs a decryption, the vault may be locked. What was typed is never
//! echoed, logged or put in an error (`TM-LEAK-2`).

use std::io::Write;

use tyr_agent_client::{ItemDeleteBody, ItemRestoreBody, ItemSelector, Secrets, WriteBody};

use crate::error::CliError;
use crate::globals::Globals;
use crate::item::ItemTarget;
use crate::model::is_id_shaped;
use crate::output::{ItemDeleted, ItemRestored};
use crate::usage;
use crate::writes::{agent, check, send, warn_stale, write_failed};

/// Run `item delete`.
///
/// # Errors
///
/// `usage` for `--permanent` with a URL, the agent errors, `not_logged_in`, `not_synced`, the
/// unlock errors (only when a name, a URL or a decrypting flag is used), `no_match`,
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
    let mut agent = agent(globals, stderr)?;
    let body = WriteBody::ItemDelete(Box::new(ItemDeleteBody {
        selector: ItemSelector {
            item: Some(target.item.clone()),
            username: target.username.clone(),
            folder: target.folder.clone(),
            uri: target.uri.clone(),
            default_match: target.default_match.number(),
            id: None,
        },
        permanent,
    }));
    let checked = check(&mut agent, &body, globals, stderr)?;
    let written = send(
        &mut agent,
        body,
        checked.stamp,
        Secrets::default(),
        globals,
        stderr,
    )?;
    let id = written.id.ok_or_else(CliError::internal)?;
    ItemDeleted::new(id, permanent)
        .write(globals.json, globals.colors.out, stdout)
        .map_err(|error| write_failed(&error))?;
    warn_stale(written.cache, globals, stderr);
    Ok(())
}

/// Run `item restore`. It never needs the key: it works with a locked vault.
///
/// # Errors
///
/// `usage` for anything but an ID, the agent errors, `not_logged_in`, `not_synced`, `no_match`,
/// the refusals of exit 19, `state_busy`, `session_expired`, `write_rejected`,
/// `outcome_unknown`, the network errors and `internal`.
pub fn item_restore(
    globals: Globals,
    item: &str,
    stdout: &mut impl Write,
    stderr: &mut impl Write,
) -> Result<(), CliError> {
    if !is_id_shaped(item) {
        return Err(usage::restore_by_id_only());
    }
    let mut agent = agent(globals, stderr)?;
    let body = WriteBody::ItemRestore(ItemRestoreBody {
        id_of_item: item.to_owned(),
    });
    let checked = check(&mut agent, &body, globals, stderr)?;
    let written = send(
        &mut agent,
        body,
        checked.stamp,
        Secrets::default(),
        globals,
        stderr,
    )?;
    let id = written.id.ok_or_else(CliError::internal)?;
    ItemRestored::new(id)
        .write(globals.json, globals.colors.out, stdout)
        .map_err(|error| write_failed(&error))?;
    warn_stale(written.cache, globals, stderr);
    Ok(())
}
