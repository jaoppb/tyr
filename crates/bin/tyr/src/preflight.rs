//! The check order of `cli-surface.md` section 3 after usage (which clap settles first): the
//! local state (an account, and for the read commands the cache), then the agent, then the key.

use std::io::Write;

use tyr_agent_client::{BlockingAgent, RequestError};
use tyr_cipher_json::JsonCipherReader;
use tyr_identity::{
    CustodyError, Identity, KeyCustody, LocalState, StateLock, UnlockError, account_status,
    identity, unlock,
};
use tyr_identity_domain::MasterPassword;
use tyr_ipc::LockState;
use tyr_prompt::{CredentialPrompt, PromptError};
use tyr_store::StateDir;
use tyr_vault::load_view;
use tyr_vault_domain::VaultView;

use crate::error::{
    CliError, from_load_error, from_prompt_error, from_request_error, from_state_error,
    from_unlock_error,
};
use crate::globals::Globals;
use crate::lock::connect;
use crate::prompter::Prompter;
use crate::state_lock::locker;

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

/// The probes of a command that needs an account only (`vault sync`).
///
/// The account probe reads the session. The agent and key probes fail as `internal`: such a
/// command never asks for them. The read commands use [`ReadProbes`].
#[derive(Debug)]
pub struct StateProbes<'a, S> {
    state: &'a S,
}

impl<'a, S: LocalState> StateProbes<'a, S> {
    /// Probes over `state`.
    #[must_use]
    pub const fn new(state: &'a S) -> Self {
        Self { state }
    }
}

impl<S: LocalState> Probes for StateProbes<'_, S> {
    fn account(&mut self) -> Result<(), CliError> {
        match self.state.load_session().map_err(from_state_error)? {
            Some(_) => Ok(()),
            None => Err(CliError::not_logged_in()),
        }
    }

    fn agent(&mut self) -> Result<(), CliError> {
        Err(CliError::internal())
    }

    fn key(&mut self) -> Result<(), CliError> {
        Err(CliError::internal())
    }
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

/// Why one attempt at unlocking failed: asking, or the use case.
enum Attempt {
    Prompt(PromptError),
    Unlock(UnlockError),
}

/// One attempt: the local state, then the master password, then [`unlock`], which checks under
/// the state lock that the account is still the one prompted for (`local-state.md` section 6).
fn unlock_once(
    state: &impl LocalState,
    custody: &mut impl KeyCustody,
    prompt: &mut impl CredentialPrompt,
    lock: &impl StateLock,
) -> Result<(), Attempt> {
    let failed = |error| Attempt::Unlock(UnlockError::State(error));
    if !account_status(state).map_err(failed)?.logged_in {
        return Err(Attempt::Unlock(UnlockError::NotSignedIn));
    }
    let before = identity(state).map_err(failed)?;
    let password = MasterPassword::new(
        prompt
            .master_password()
            .map_err(Attempt::Prompt)?
            .into_bytes(),
    );
    let still_current = || identity(state).is_ok_and(|now| now == before);
    unlock(state, custody, &password, &still_current, lock).map_err(Attempt::Unlock)
}

/// [`unlock`], asking again after a wrong master password while the prompt allows more attempts.
/// Any other error, a cancel included, ends the loop.
///
/// # Errors
///
/// As [`unlock`] and the prompt (each attempt takes the state lock anew); `wrong_password` after
/// the last attempt.
pub fn unlock_with_retries<P: CredentialPrompt + UnlockPrompt>(
    state: &impl LocalState,
    custody: &mut impl KeyCustody,
    prompt: &mut P,
    lock: &impl StateLock,
) -> Result<(), CliError> {
    let total = prompt.attempts().max(1);
    let mut attempt = 1;
    loop {
        match unlock_once(state, custody, prompt, lock) {
            Ok(()) => return Ok(()),
            Err(Attempt::Unlock(UnlockError::Custody(CustodyError::WrongPassword)))
                if attempt < total =>
            {
                attempt += 1;
                prompt.wrong_password(attempt, total);
            }
            Err(Attempt::Prompt(error)) => return Err(from_prompt_error(error)),
            Err(Attempt::Unlock(error)) => {
                tracing::debug!(%error, "unlock failed");
                return Err(from_unlock_error(error));
            }
        }
    }
}

/// What the key probe asks the agent.
pub trait LockQuery {
    /// Whether the agent holds the key. Does not restart the agent's idle timer.
    ///
    /// # Errors
    ///
    /// [`RequestError`] when the agent cannot answer.
    fn lock_state(&mut self) -> Result<LockState, RequestError>;
}

impl LockQuery for BlockingAgent {
    fn lock_state(&mut self) -> Result<LockState, RequestError> {
        self.status().map(|status| status.state)
    }
}

/// The key probe (`cli-surface.md` section 3.8, step 3).
///
/// One `status` request. Unlocked: done. Locked and `prompt_possible`: ask for the master password and unlock on the same connection,
/// up to 3 attempts when the prompt allows retries. Locked and no prompt: `vault_locked`, and nothing is asked or sent.
///
/// # Errors
///
/// `vault_locked` (no prompt), the prompt and custody errors as for `vault unlock`
/// (`wrong_password`, `cancelled`, `usage`, `unsupported`, `agent_unavailable`, `internal`) and
/// the request errors of the `status` request.
pub fn ensure_unlocked<A: LockQuery + KeyCustody>(
    agent: &mut A,
    state: &impl LocalState,
    prompt: &mut (impl CredentialPrompt + UnlockPrompt),
    prompt_possible: bool,
    lock: &impl StateLock,
) -> Result<(), CliError> {
    match agent.lock_state().map_err(|error| {
        tracing::debug!(%error, "status failed");
        from_request_error(&error)
    })? {
        LockState::Unlocked => Ok(()),
        LockState::Locked if !prompt_possible => Err(CliError::vault_locked()),
        LockState::Locked => unlock_with_retries(state, agent, prompt, lock),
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
    needs_encrypt: bool,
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
            needs_encrypt: false,
        }
    }

    /// The command encrypts: an agent without the `encrypt` capability is exit 12, before the key
    /// probe (`cli-surface.md` section 3.18).
    #[must_use]
    pub const fn needing_encrypt(mut self) -> Self {
        self.needs_encrypt = true;
        self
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
        let agent = connect(self.globals, self.stderr)?;
        if self.needs_encrypt && !agent.supports_encrypt() {
            return Err(CliError::agent_version_mismatch());
        }
        self.agent = Some(agent);
        Ok(())
    }

    fn key(&mut self) -> Result<(), CliError> {
        let agent = self.agent.as_mut().ok_or_else(CliError::internal)?;
        let mut prompt = Prompter::choose(self.globals, false);
        let possible = prompt.can_prompt();
        ensure_unlocked(
            agent,
            self.state,
            &mut prompt,
            possible,
            &locker(self.state),
        )
    }
}
