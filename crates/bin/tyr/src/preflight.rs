//! The check order of `cli-surface.md` section 3 after usage (which clap settles first): an
//! account, then the agent, then the key.

use tyr_identity::LocalState;

use crate::error::{CliError, from_state_error};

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
    /// Is there a logged-in account?
    ///
    /// # Errors
    ///
    /// `not_logged_in` when there is none.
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

/// Run the needed probes in the order account, agent, key; stop at the first failure.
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

/// The probes backed by what exists today.
///
/// The account probe reads the local state. The agent and key probes are not implemented yet and
/// fail as `internal`; no command needs them so far, so [`Needs`] never asks for them.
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
