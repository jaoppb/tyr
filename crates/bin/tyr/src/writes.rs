//! What the seven write commands share (`cli-surface.md` section 3.18): the agent, the check, the
//! unlock it may need and the write itself. `tyr` opens no state file and sees no cipher object:
//! the agent selects, refuses, encrypts, sends and updates the cache.

use std::io::Write;

use tyr_agent_client::{
    BlockingAgent, CacheState, CheckOk, ErrorCode, RequestError, Secrets, WriteBody, WriteOk,
    WriteRequest,
};

use crate::error::{CliError, from_write_error};
use crate::globals::Globals;
use crate::list::warn_skipped;
use crate::lock::{connect, say_when_slow};
use crate::output::{CACHE_STALE_MESSAGE, warn};
use crate::preflight::unlock_with_retries;
use crate::prompter::Prompter;

/// The text of stdout could not be written.
pub fn write_failed(error: &std::io::Error) -> CliError {
    tracing::debug!(kind = ?error.kind(), "cannot write stdout");
    CliError::internal()
}

/// The agent of a write command: connected before any input is read.
pub fn agent(globals: Globals, stderr: &mut impl Write) -> Result<BlockingAgent, CliError> {
    let mut agent = connect(globals, stderr)?;
    say_when_slow(&mut agent, globals);
    Ok(agent)
}

/// The refusal of a request, after the count warnings it carries.
fn refused(error: &RequestError, globals: Globals, stderr: &mut impl Write) -> CliError {
    tracing::debug!(%error, "the write was refused");
    if let RequestError::Agent {
        refusal: Some(refusal),
        ..
    } = error
        && let Some(skipped) = refusal.skipped
    {
        warn_skipped(skipped, globals, stderr);
    }
    from_write_error(error)
}

/// The check: what is going to be refused is refused before any secret is asked. A locked vault
/// is unlocked through the prompt, when one is possible, and checked once more.
///
/// # Errors
///
/// The refusals of the check, `vault_locked` (4) and the prompt errors.
pub fn check(
    agent: &mut BlockingAgent,
    body: &WriteBody,
    globals: Globals,
    stderr: &mut impl Write,
) -> Result<CheckOk, CliError> {
    let request = WriteRequest {
        check: true,
        stamp: None,
        body: body.clone(),
        secrets: Secrets::default(),
    };
    let answer = match agent.check_write(&request) {
        Err(RequestError::Agent {
            code: ErrorCode::Locked,
            refusal,
            ..
        }) => {
            let mut prompt = Prompter::choose(globals, false);
            if !prompt.can_prompt() {
                return Err(CliError::vault_locked());
            }
            let stamp = refusal.and_then(|refusal| refusal.stamp);
            unlock_with_retries(agent, &mut prompt, stamp.as_deref())?;
            agent.check_write(&request)
        }
        answer => answer,
    };
    let answer = answer.map_err(|error| refused(&error, globals, stderr))?;
    if let Some(skipped) = answer.skipped {
        warn_skipped(skipped, globals, stderr);
    }
    Ok(answer)
}

/// The write, with the stamp of the check. The secrets are wiped as soon as the request is sent.
///
/// # Errors
///
/// The refusals of the write and `outcome_unknown` (21) when no answer came after it was sent.
pub fn send(
    agent: &mut BlockingAgent,
    body: WriteBody,
    stamp: String,
    secrets: Secrets,
    globals: Globals,
    stderr: &mut impl Write,
) -> Result<WriteOk, CliError> {
    let request = WriteRequest {
        check: false,
        stamp: Some(stamp),
        body,
        secrets,
    };
    let answer = agent.write(&request);
    drop(request);
    answer.map_err(|error| refused(&error, globals, stderr))
}

/// The warning of stored URIs whose checksum does not fit, which were left as they are.
pub fn warn_unverified(count: usize, globals: Globals, stderr: &mut impl Write) {
    if count > 0 {
        let message = format!(
            "URIs with a wrong or unreadable checksum, left as stored: {count}. Official Bitwarden \
             clients hide them and delete them when they save the item; replace them with \
             --clear-uris and --add-uri."
        );
        warn(
            &message,
            globals.selected(),
            globals.json,
            globals.colors.err,
            stderr,
        );
    }
}

/// The warning of an accepted write whose cache update failed.
pub fn warn_stale(cache: CacheState, globals: Globals, stderr: &mut impl Write) {
    if cache == CacheState::Stale {
        warn(
            CACHE_STALE_MESSAGE,
            globals.selected(),
            globals.json,
            globals.colors.err,
            stderr,
        );
    }
}
