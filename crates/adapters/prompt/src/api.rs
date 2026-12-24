//! What asking a person answers: the port of the credentials, its errors and the zeroizing values
//! it hands out. It has no dependency on the contexts, so that the binary that prompts converts
//! them into what it sends (`crate-layout.md` section 4).

use std::fmt;

use thiserror::Error;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

/// Why a value could not be asked for. Carries no data.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
pub enum PromptError {
    /// There is nothing to ask on: no terminal, no input, or prompting is off.
    #[error("no prompt is possible")]
    Unavailable,
    /// The user cancelled (Ctrl-C).
    #[error("cancelled")]
    Cancelled,
    /// The line was longer than the limit.
    #[error("the input line is too long")]
    TooLong,
    /// Any other failure.
    #[error("the prompt failed")]
    Failed,
    /// The configured pinentry program or its directory has unsafe ownership or permissions.
    #[error("the pinentry program is unsafe")]
    PinentryUnsafe,
    /// The configured pinentry program could not be used.
    #[error("the pinentry program could not be used")]
    PinentryFailed,
}

/// A typed master password. SECRET: wiped on drop, never printed (`TM-MEM-12`).
pub struct Password(Vec<u8>);

impl Password {
    /// Take ownership of `bytes`.
    #[must_use]
    pub const fn new(bytes: Vec<u8>) -> Self {
        Self(bytes)
    }

    /// The bytes.
    #[must_use]
    pub fn expose_bytes(&self) -> &[u8] {
        &self.0
    }

    /// The bytes, moved out without a copy, for a type that wipes them itself.
    #[must_use]
    pub fn into_bytes(mut self) -> Vec<u8> {
        std::mem::take(&mut self.0)
    }
}

/// A typed two-factor code. SECRET: wiped on drop, never printed.
pub struct Code(String);

impl Code {
    /// Take ownership of `text`.
    #[must_use]
    pub const fn new(text: String) -> Self {
        Self(text)
    }

    /// The text.
    #[must_use]
    pub fn expose_str(&self) -> &str {
        &self.0
    }

    /// The text, moved out without a copy, for a type that wipes it itself.
    #[must_use]
    pub fn into_text(mut self) -> String {
        std::mem::take(&mut self.0)
    }
}

macro_rules! wiped {
    ($name:ident) => {
        impl Drop for $name {
            fn drop(&mut self) {
                self.0.zeroize();
            }
        }

        impl ZeroizeOnDrop for $name {}

        impl fmt::Debug for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str(concat!(stringify!($name), "(..)"))
            }
        }
    };
}

wiped!(Password);
wiped!(Code);

/// Asking the user for the credentials of a login.
pub trait CredentialPrompt {
    /// The email address.
    ///
    /// # Errors
    ///
    /// [`PromptError`].
    fn email(&mut self) -> Result<String, PromptError>;

    /// The master password.
    ///
    /// # Errors
    ///
    /// [`PromptError`].
    fn master_password(&mut self) -> Result<Password, PromptError>;

    /// The two-factor code.
    ///
    /// # Errors
    ///
    /// [`PromptError`].
    fn totp_code(&mut self) -> Result<Code, PromptError>;
}

/// A value typed or piped for an item: its password, TOTP secret or notes. Wiped when dropped;
/// `Debug` shows none of it.
pub struct Typed(Zeroizing<Vec<u8>>);

impl Typed {
    /// Take ownership of `bytes`.
    #[must_use]
    pub fn new(bytes: Vec<u8>) -> Self {
        Self(Zeroizing::new(bytes))
    }

    /// The bytes.
    #[must_use]
    pub fn expose_bytes(&self) -> &[u8] {
        &self.0
    }

    /// The bytes, moved out with no copy, still to be wiped by the new owner.
    #[must_use]
    pub fn into_bytes(mut self) -> Vec<u8> {
        std::mem::take(&mut *self.0)
    }
}

impl std::fmt::Debug for Typed {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Typed(..)")
    }
}

/// Why a secret of an item could not be had. No variant carries data.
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
///
/// A value is returned as it was given; the limits, the trimming of a TOTP secret and the refusal of
/// an empty value are the caller's.
pub trait ItemSecretInput {
    /// The new password, as given (never trimmed).
    ///
    /// # Errors
    ///
    /// [`ItemSecretError`].
    fn password(&mut self) -> Result<Typed, ItemSecretError>;

    /// The TOTP secret, as given.
    ///
    /// # Errors
    ///
    /// [`ItemSecretError`].
    fn totp_secret(&mut self) -> Result<Typed, ItemSecretError>;

    /// The notes, as given.
    ///
    /// # Errors
    ///
    /// [`ItemSecretError`].
    fn notes(&mut self) -> Result<Typed, ItemSecretError>;
}
