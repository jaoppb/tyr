//! `tyr folder create`, `rename` and `delete` (`cli-surface.md` sections 3.24 to 3.26).
//!
//! Each is a check and a write on the agent (section 3.18). The typed name is never echoed,
//! logged or put in an error (`TM-LEAK-2`).

use std::io::Write;

use tyr_agent_client::{FolderCreateBody, FolderDeleteBody, FolderRenameBody, Secrets, WriteBody};

use crate::error::CliError;
use crate::globals::Globals;
use crate::output::{FolderChanged, FolderCreate};
use crate::usage;
use crate::writes::{agent, check, send, warn_stale, write_failed};

/// Run `folder create`.
///
/// # Errors
///
/// `usage` for an empty name, the agent errors, `not_logged_in`, `not_synced`, the unlock errors,
/// `folder_exists`, `state_busy`, `session_expired`, `write_rejected`, `outcome_unknown`, the
/// network errors and `internal`.
pub fn folder_create(
    globals: Globals,
    name: &str,
    stdout: &mut impl Write,
    stderr: &mut impl Write,
) -> Result<(), CliError> {
    if name.is_empty() {
        return Err(usage::empty_folder_name());
    }
    let mut agent = agent(globals, stderr)?;
    let body = WriteBody::FolderCreate(FolderCreateBody {
        name: name.to_owned(),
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
    FolderCreate::new(written.id)
        .write(globals.json, globals.colors.out, stdout)
        .map_err(|error| write_failed(&error))?;
    warn_stale(written.cache, globals, stderr);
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
    let body = WriteBody::FolderRename(FolderRenameBody {
        folder: selector.to_owned(),
        new_name: name.to_owned(),
    });
    change("renamed", body, globals, stdout, stderr)
}

/// Run `folder delete`. By ID, with the folder in the cache, it needs no key and works with a
/// locked vault (`cli-surface.md` section 3.18).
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
    let body = WriteBody::FolderDelete(FolderDeleteBody {
        folder: selector.to_owned(),
    });
    change("deleted", body, globals, stdout, stderr)
}

fn change(
    verb: &'static str,
    body: WriteBody,
    globals: Globals,
    stdout: &mut impl Write,
    stderr: &mut impl Write,
) -> Result<(), CliError> {
    let mut agent = agent(globals, stderr)?;
    let checked = check(&mut agent, &body, globals, stderr)?;
    let written = send(
        &mut agent,
        body,
        checked.stamp,
        Secrets::default(),
        globals,
        stderr,
    )?;
    // Only a create can have no ID.
    let id = written.id.ok_or_else(CliError::internal)?;
    FolderChanged::new(verb, id)
        .write(globals.json, globals.colors.out, stdout)
        .map_err(|error| write_failed(&error))?;
    warn_stale(written.cache, globals, stderr);
    Ok(())
}
