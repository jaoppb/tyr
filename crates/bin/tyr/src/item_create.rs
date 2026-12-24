//! `tyr item create` (`cli-surface.md` section 3.20).
//!
//! The order is that of section 3.18: the agent, the input, the check, the item secrets, then the
//! write. The generator stays here: `--generate` arrives at the agent as an ordinary password.
//!
//! Nothing typed is echoed, logged or put in an error (`TM-LEAK-2`); every secret buffer is
//! zeroized, as soon as the request is sent (`TM-MEM-12`).

use std::io::Write;

use tyr_agent_client::{BlockingAgent, ItemCreateBody, SecretBytes, Secrets, UriEntry, WriteBody};
use tyr_generator::{PasswordOptions, generate_password};
use tyr_prompt::{Stdin, Typed};

use crate::error::CliError;
use crate::globals::Globals;
use crate::item_input::{CreateInput, UriInput, ask_secrets};
use crate::output::ItemCreate;
use crate::prompter::Prompter;
use crate::writes::{check, send, warn_stale, write_failed};

/// The OS random source as the generator's byte source.
struct OsRandom;

impl tyr_generator::ByteSource for OsRandom {
    fn fill(&mut self, buffer: &mut [u8]) -> Result<(), tyr_generator::SourceFailed> {
        tyr_random::fill(buffer).map_err(|_| tyr_generator::SourceFailed)
    }
}

/// A password made with the defaults of `password generate` (3.17), zeroized when dropped and
/// never printed.
pub(crate) fn generated() -> Result<Typed, CliError> {
    let value = generate_password(&PasswordOptions::default(), &mut OsRandom).map_err(|error| {
        tracing::debug!(%error, "cannot generate");
        CliError::internal()
    })?;
    Ok(Typed::new(value.as_bytes().to_vec()))
}

/// The text of a value that was typed as an argument or checked to be text.
fn text(value: &Typed) -> Result<String, CliError> {
    std::str::from_utf8(value.expose_bytes())
        .map(str::to_owned)
        .map_err(|_| CliError::not_text())
}

/// The URIs as the request carries them.
pub(crate) fn entries(uris: &[UriInput]) -> Result<Vec<UriEntry>, CliError> {
    uris.iter()
        .map(|uri| {
            Ok(UriEntry {
                uri: text(&uri.uri)?,
                rule: uri.rule.map(crate::model::DefaultMatch::number),
            })
        })
        .collect()
}

/// A secret on its way to the agent, moved with no copy left behind.
pub(crate) fn secret(value: Typed) -> SecretBytes {
    SecretBytes::new(value.into_bytes())
}

/// Run `item create` on the connected `agent`.
///
/// # Errors
///
/// `not_logged_in`, `not_synced` (also for a cache with no user id), the unlock errors,
/// `no_match` and `ambiguous_match` for `--folder`, `prompt_required`, `cancelled`,
/// `pinentry_unsafe`, `pinentry_failed`, `state_busy`, `totp_unsupported`, `session_expired`,
/// `write_rejected`, `outcome_unknown`, the network errors and `internal`.
pub fn item_create(
    mut agent: BlockingAgent,
    globals: Globals,
    mut input: CreateInput,
    stdout: &mut impl Write,
    stderr: &mut impl Write,
) -> Result<(), CliError> {
    let body = WriteBody::ItemCreate(ItemCreateBody {
        name: text(&input.name)?,
        username: input.username.as_ref().map(text).transpose()?,
        uris: entries(&input.uris)?,
        folder: input.folder.clone(),
    });
    // The check refuses before any secret is asked.
    let checked = check(&mut agent, &body, globals, stderr)?;
    // A prompt that cannot open is exit 10 before any secret is asked.
    let mut prompt = Prompter::choose(globals, false);
    if input.needs_prompt() && !prompt.can_prompt() {
        return Err(CliError::prompt_required());
    }
    let asked = ask_secrets(&mut input, &mut Stdin::fd0(), &mut prompt, generated)?;
    let secrets = Secrets {
        password: asked.password.map(secret),
        totp: asked.totp.map(secret),
        notes: asked.notes.map(secret),
    };
    let written = send(&mut agent, body, checked.stamp, secrets, globals, stderr)?;
    ItemCreate::new(written.id)
        .write(globals.json, globals.colors.out, stdout)
        .map_err(|error| write_failed(&error))?;
    warn_stale(written.cache, globals, stderr);
    Ok(())
}
