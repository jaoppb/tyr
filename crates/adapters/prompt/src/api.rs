//! What asking a person answers: the port of the credentials, its errors and the zeroizing values
//! it hands out. It has no dependency on the contexts, so that the binary that prompts converts
//! them into what it sends (`crate-layout.md` section 4).

use std::fmt;

use thiserror::Error;
use zeroize::{Zeroize, ZeroizeOnDrop};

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
