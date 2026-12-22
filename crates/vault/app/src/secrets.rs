//! The item-secret input port: how a write command asks for the password, the TOTP secret or the
//! notes of an item (`cli-surface.md` sections 3.19 and 5).
//!
//! The adapter (`tyr-prompt`) implements it over the terminal, standard input, the configured
//! pinentry or nothing. A value is returned as it was given, in a zeroizing [`Plaintext`]; the
//! limits, the trimming of a TOTP secret and the refusal of an empty value are the caller's.
//! No error carries what was typed (`TM-LEAK-2`).

use thiserror::Error;
use tyr_vault_domain::Plaintext;

/// Why a secret could not be had. No variant carries data.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
pub enum ItemSecretError {
    /// There is nothing to ask on: no terminal, no input, or prompting is off.
    #[error("no prompt is possible")]
    Unavailable,
    /// The person cancelled.
    #[error("cancelled")]
    Cancelled,
    /// The value is longer than the limit.
    #[error("the input is too long")]
    TooLong,
    /// The configured pinentry program has unsafe ownership or permissions.
    #[error("the pinentry program is unsafe")]
    PinentryUnsafe,
    /// The configured pinentry program could not be used.
    #[error("the pinentry program could not be used")]
    PinentryFailed,
    /// Any other failure.
    #[error("the prompt failed")]
    Failed,
}

/// Where the secrets of an item come from. Each method is called at most once per command.
pub trait ItemSecretInput {
    /// The new password, as given (never trimmed).
    ///
    /// # Errors
    ///
    /// [`ItemSecretError`].
    fn password(&mut self) -> Result<Plaintext, ItemSecretError>;

    /// The TOTP secret, as given.
    ///
    /// # Errors
    ///
    /// [`ItemSecretError`].
    fn totp_secret(&mut self) -> Result<Plaintext, ItemSecretError>;

    /// The notes, as given.
    ///
    /// # Errors
    ///
    /// [`ItemSecretError`].
    fn notes(&mut self) -> Result<Plaintext, ItemSecretError>;
}
