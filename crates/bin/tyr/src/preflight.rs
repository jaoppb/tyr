//! The check order of `cli-surface.md` section 3 after usage (which clap settles first): an
//! account, then the agent, then the key.

use crate::error::CliError;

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
