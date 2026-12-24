//! The unlock of a read or a write on a locked vault, and of `tyr vault unlock`
//! (`cli-surface.md` section 5).

use tyr_agent_client::{BlockingAgent, ErrorCode, RequestError, SecretBytes};
use tyr_prompt::CredentialPrompt;

use crate::error::{Answering, CliError, from_prompt_error, from_request_in};

/// What the unlock loop asks of a prompt: how many attempts a wrong master password gets, and
/// how the person is told before the next one (`cli-surface.md` section 5).
pub trait UnlockPrompt {
    /// The attempts in total; one means no retry.
    fn attempts(&self) -> u32 {
        1
    }

    /// Called before attempt `attempt` of `total` after a wrong master password.
    fn wrong_password(&mut self, _attempt: u32, _total: u32) {}
}

/// The request of an unlock, on the agent.
pub trait Unlocker {
    /// Hand the agent the master password with the stamp of that state.
    ///
    /// # Errors
    ///
    /// [`RequestError`] when the agent refuses or cannot answer.
    fn unlock(&mut self, password: &SecretBytes, stamp: Option<&str>) -> Result<(), RequestError>;
}

impl Unlocker for BlockingAgent {
    fn unlock(&mut self, password: &SecretBytes, stamp: Option<&str>) -> Result<(), RequestError> {
        Self::unlock(self, password, stamp)
    }
}

/// Ask for the master password and send `unlock`, asking again after a wrong one while the prompt
/// allows more attempts. Any other error, a cancel included, ends the loop.
///
/// # Errors
///
/// The prompt errors, `wrong_password` after the last attempt, `not_logged_in` when the account
/// changed while the prompt was open, `unsupported` and `internal`.
pub fn unlock_with_retries<P: CredentialPrompt + UnlockPrompt>(
    agent: &mut impl Unlocker,
    prompt: &mut P,
    stamp: Option<&str>,
) -> Result<(), CliError> {
    let total = prompt.attempts().max(1);
    let mut attempt = 1;
    loop {
        let password = SecretBytes::new(
            prompt
                .master_password()
                .map_err(from_prompt_error)?
                .into_bytes(),
        );
        let outcome = agent.unlock(&password, stamp);
        drop(password);
        match outcome {
            Ok(()) => return Ok(()),
            Err(RequestError::Agent {
                code: ErrorCode::WrongPassword,
                ..
            }) if attempt < total => {
                attempt += 1;
                prompt.wrong_password(attempt, total);
            }
            Err(error) => {
                tracing::debug!(%error, "unlock failed");
                return Err(from_request_in(Answering::Unlock, &error));
            }
        }
    }
}
