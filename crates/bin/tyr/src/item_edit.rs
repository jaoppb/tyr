//! `tyr item edit` (`cli-surface.md` section 3.21).
//!
//! The order is that of section 3.18: the agent, the input, the check (which names the secrets
//! that will follow, so that the refusals precede the prompts), the item secrets, then the write.
//! The password comparison and the history are the agent's: no old password reaches this process.
//!
//! Nothing typed is echoed, logged or put in an error (`TM-LEAK-2`); every secret buffer is
//! zeroized (`TM-MEM-12`).

use std::io::Write;

use tyr_agent_client::{
    BlockingAgent, ClearField, EditSet, ItemEditBody, ItemSelector, SecretField, Secrets, WriteBody,
};
use tyr_prompt::{Stdin, Typed};

use crate::error::CliError;
use crate::globals::Globals;
use crate::item::ItemTarget;
use crate::item_create::{entries, generated, secret};
use crate::item_input::{EditInput, PasswordSource, Secret, ask_sources};
use crate::model::Change;
use crate::output::ItemEdited;
use crate::prompter::Prompter;
use crate::writes::{check, send, warn_stale, warn_unverified, write_failed};

fn text(value: &Typed) -> Result<String, CliError> {
    std::str::from_utf8(value.expose_bytes())
        .map(str::to_owned)
        .map_err(|_| CliError::not_text())
}

/// The fields of the request that are not secret: what is set and what is cleared.
fn request_of(target: &ItemTarget, input: &EditInput) -> Result<ItemEditBody, CliError> {
    let username = match &input.username {
        Change::Set(value) => Some(text(value)?),
        Change::Keep | Change::Clear => None,
    };
    let folder = match &input.folder {
        Change::Set(value) => Some(value.clone()),
        Change::Keep | Change::Clear => None,
    };
    let mut clear = Vec::new();
    let mut secrets = Vec::new();
    for (field, change_clears, sets) in [
        (
            ClearField::Password,
            matches!(input.password, Change::Clear),
            matches!(input.password, Change::Set(_)).then_some(SecretField::Password),
        ),
        (
            ClearField::Totp,
            matches!(input.totp, Change::Clear),
            matches!(input.totp, Change::Set(_)).then_some(SecretField::Totp),
        ),
        (
            ClearField::Notes,
            matches!(input.notes, Change::Clear),
            matches!(input.notes, Change::Set(_)).then_some(SecretField::Notes),
        ),
        (
            ClearField::Username,
            matches!(input.username, Change::Clear),
            None,
        ),
        (
            ClearField::Folder,
            matches!(input.folder, Change::Clear),
            None,
        ),
        (ClearField::Uris, input.clear_uris, None),
    ] {
        if change_clears {
            clear.push(field);
        }
        secrets.extend(sets);
    }
    Ok(ItemEditBody {
        selector: ItemSelector {
            item: Some(target.item.clone()),
            username: target.username.clone(),
            folder: target.folder.clone(),
            uri: target.uri.clone(),
            default_match: target.default_match.number(),
            id: None,
        },
        set: EditSet {
            name: input.name.as_ref().map(text).transpose()?,
            username,
            folder,
            add_uris: entries(&input.add_uris)?,
        },
        clear,
        secrets,
    })
}

/// A secret the edit sets, as the source to ask.
fn source<T>(change: Change<T>, absent: T) -> T {
    match change {
        Change::Set(source) => source,
        Change::Clear | Change::Keep => absent,
    }
}

/// Ask for every secret of the edit, in order.
fn ask(input: EditInput, globals: Globals) -> Result<Secrets, CliError> {
    let mut prompt = Prompter::choose(globals, false);
    if input.needs_prompt() && !prompt.can_prompt() {
        return Err(CliError::prompt_required());
    }
    let asked = ask_sources(
        source(input.password, PasswordSource::Absent),
        source(input.totp, Secret::Absent),
        source(input.notes, Secret::Absent),
        &mut Stdin::fd0(),
        &mut prompt,
        generated,
    )?;
    Ok(Secrets {
        password: asked.password.map(secret),
        totp: asked.totp.map(secret),
        notes: asked.notes.map(secret),
    })
}

/// Run `item edit` on the connected `agent`.
///
/// # Errors
///
/// `not_logged_in`, `not_synced` (also for a cache with no user id), the unlock errors, `no_match`
/// and `ambiguous_match`, the refusals of exit 19, `prompt_required`, `cancelled`,
/// `pinentry_unsafe`, `pinentry_failed`, `state_busy`, `totp_unsupported`, `session_expired`,
/// `write_rejected`, `outcome_unknown`, the network errors and `internal`.
pub fn item_edit(
    mut agent: BlockingAgent,
    globals: Globals,
    target: &ItemTarget,
    input: EditInput,
    stdout: &mut impl Write,
    stderr: &mut impl Write,
) -> Result<(), CliError> {
    let mut request = request_of(target, &input)?;
    let body = WriteBody::ItemEdit(Box::new(request.clone()));
    // The check refuses before any secret is asked.
    let checked = check(&mut agent, &body, globals, stderr)?;
    let secrets = ask(input, globals)?;
    // The write carries the values, not the names of the values to come.
    request.secrets = Vec::new();
    let written = send(
        &mut agent,
        WriteBody::ItemEdit(Box::new(request)),
        checked.stamp,
        secrets,
        globals,
        stderr,
    )?;
    let (Some(id), Some(changed)) = (written.id, written.changed) else {
        return Err(CliError::internal());
    };
    ItemEdited::new(id, changed)
        .write(globals.json, globals.colors.out, stdout)
        .map_err(|error| write_failed(&error))?;
    warn_unverified(written.unverified_uris, globals, stderr);
    warn_stale(written.cache, globals, stderr);
    Ok(())
}
