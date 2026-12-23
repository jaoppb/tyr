//! The check order of `cli-surface.md` section 3.8 after usage (which clap settles first) for the
//! read and write commands: the local state (the account and the cache), then the agent, then the
//! key.

use std::io::Write;

use tyr_agent_client::{AgentStatus, BlockingAgent, ErrorCode, RequestError, SecretBytes};
use tyr_cipher_json::JsonCipherReader;
use tyr_identity::{Identity, account_status, identity};
use tyr_ipc::LockState;
use tyr_prompt::CredentialPrompt;
use tyr_store::StateDir;
use tyr_vault::load_view;
use tyr_vault_domain::VaultView;

use crate::error::{
    Answering, CliError, from_load_error, from_prompt_error, from_request_in, from_state_error,
};
use crate::globals::Globals;
use crate::lock::connect;
use crate::prompter::Prompter;

/// What a command needs before it runs.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Needs {
    /// A logged-in account.
    pub account: bool,
    /// A reachable, compatible agent.
    pub agent: bool,
    /// An unlocked vault key.
    pub key: bool,
}

/// The checks. Each returns the error the command reports when it fails.
pub trait Probes {
    /// Is the local state usable? Is there a logged-in account, and for a read command a cache?
    ///
    /// # Errors
    ///
    /// The state errors, `not_logged_in` when there is no account, `not_synced` when a read
    /// command finds no cache.
    fn account(&mut self) -> Result<(), CliError>;

    /// Is the agent reachable and compatible?
    ///
    /// # Errors
    ///
    /// `agent_unavailable` or `agent_version_mismatch`.
    fn agent(&mut self) -> Result<(), CliError>;

    /// Is the vault key available?
    ///
    /// # Errors
    ///
    /// `vault_locked` when it is not.
    fn key(&mut self) -> Result<(), CliError>;
}

/// Run the needed probes in the order account (the local state), agent, key; stop at the first
/// failure.
///
/// # Errors
///
/// The error of the first failing probe.
pub fn run(needs: Needs, probes: &mut impl Probes) -> Result<(), CliError> {
    if needs.account {
        probes.account()?;
    }
    if needs.agent {
        probes.agent()?;
    }
    if needs.key {
        probes.key()?;
    }
    Ok(())
}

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

/// The two requests of an unlock, on the agent.
pub trait Unlocker {
    /// The state of the profile. Does not restart the agent's idle timer.
    ///
    /// # Errors
    ///
    /// [`RequestError`] when the agent cannot answer.
    fn status(&mut self) -> Result<AgentStatus, RequestError>;

    /// Hand the agent the master password with the stamp of that state.
    ///
    /// # Errors
    ///
    /// [`RequestError`] when the agent refuses or cannot answer.
    fn unlock(&mut self, password: &SecretBytes, stamp: Option<&str>) -> Result<(), RequestError>;
}

impl Unlocker for BlockingAgent {
    fn status(&mut self) -> Result<AgentStatus, RequestError> {
        Self::status(self)
    }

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

/// The key probe (`cli-surface.md` section 3.8, step 3).
///
/// One `status` request. Unlocked: done. Locked and `prompt_possible`: ask for the master
/// password and unlock on the same connection, up to 3 attempts when the prompt allows retries.
/// Locked and no prompt: `vault_locked`, and nothing is asked or sent.
///
/// # Errors
///
/// `vault_locked` (no prompt), the errors of [`unlock_with_retries`] and the request errors of
/// the `status` request.
pub fn ensure_unlocked(
    agent: &mut impl Unlocker,
    prompt: &mut (impl CredentialPrompt + UnlockPrompt),
    prompt_possible: bool,
) -> Result<(), CliError> {
    let status = agent.status().map_err(|error| {
        tracing::debug!(%error, "status failed");
        from_request_in(Answering::Request, &error)
    })?;
    match status.state {
        LockState::Unlocked => Ok(()),
        LockState::Locked if !prompt_possible => Err(CliError::vault_locked()),
        LockState::Locked => unlock_with_retries(agent, prompt, status.stamp.as_deref()),
    }
}

/// The probes of the read commands (`item list`, `folder list`, and the commands of #38).
///
/// The account probe is the local state step: the state, the account and the session, then the
/// whole cache through [`load_view`], all before any socket use. The agent probe connects
/// (never starts the agent) and keeps the connection; the key probe is [`ensure_unlocked`] with
/// the terminal prompt. After a successful [`run`], [`ReadProbes::finish`] yields what the
/// command works on.
pub struct ReadProbes<'a, E> {
    state: &'a StateDir,
    globals: Globals,
    stderr: &'a mut E,
    snapshot: Option<VaultView>,
    agent: Option<BlockingAgent>,
    before: Option<Identity>,
}

impl<'a, E: Write> ReadProbes<'a, E> {
    /// Probes over `state`, warning on `stderr` when the socket location is unsafe.
    pub const fn new(state: &'a StateDir, globals: Globals, stderr: &'a mut E) -> Self {
        Self {
            state,
            globals,
            stderr,
            snapshot: None,
            agent: None,
            before: None,
        }
    }

    /// The cache the account probe read, when it has run.
    #[must_use]
    pub const fn cache(&self) -> Option<&VaultView> {
        self.snapshot.as_ref()
    }

    /// The identity the account probe read, when it has run.
    #[must_use]
    pub const fn identity(&self) -> Option<&Identity> {
        self.before.as_ref()
    }

    /// The connected agent, when the agent probe has run.
    #[must_use]
    pub fn into_agent(self) -> Option<BlockingAgent> {
        self.agent
    }

    /// The cache, the connected agent and the identity read before any prompt, when every probe
    /// passed (`local-state.md` section 6, step 1).
    #[must_use]
    pub fn finish_for_write(self) -> Option<(VaultView, BlockingAgent, Identity)> {
        match (self.snapshot, self.agent, self.before) {
            (Some(snapshot), Some(agent), Some(before)) => Some((snapshot, agent, before)),
            _ => None,
        }
    }

    /// The cache and the connected agent, when every probe passed.
    #[must_use]
    pub fn finish(self) -> Option<(VaultView, BlockingAgent)> {
        self.snapshot.zip(self.agent)
    }
}

impl<E: Write> Probes for ReadProbes<'_, E> {
    fn account(&mut self) -> Result<(), CliError> {
        // A session without an account is unreadable, so this is not the session-only probe.
        if !account_status(self.state)
            .map_err(from_state_error)?
            .logged_in
        {
            return Err(CliError::not_logged_in());
        }
        self.before = identity(self.state).map_err(from_state_error)?;
        self.snapshot = Some(load_view(self.state, &JsonCipherReader).map_err(from_load_error)?);
        Ok(())
    }

    fn agent(&mut self) -> Result<(), CliError> {
        self.agent = Some(connect(self.globals, self.stderr)?);
        Ok(())
    }

    fn key(&mut self) -> Result<(), CliError> {
        let agent = self.agent.as_mut().ok_or_else(CliError::internal)?;
        let mut prompt = Prompter::choose(self.globals, false);
        let possible = prompt.can_prompt();
        ensure_unlocked(agent, &mut prompt, possible)
    }
}
