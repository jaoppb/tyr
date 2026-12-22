//! The ports of signing in: the server, the password hash, the prompt and the device identifier.
//!
//! No error carries data (`TM-LEAK-1`, `TM-LEAK-2`).

use thiserror::Error;
use tyr_identity_domain::{
    AccessToken, CaFile, DeviceId, Email, Kdf, MasterPassword, MasterPasswordHash,
    ProtectedUserKey, RefreshToken, ServerUrl, TotpCode,
};

use crate::{CustodyError, StateError};

/// Where to talk to: the server and the extra CA file that account trusts (`TM-NET-4`).
#[derive(Debug, Clone, Copy)]
pub struct Endpoint<'a> {
    /// The server.
    pub server: &'a ServerUrl,
    /// The extra CA file, when one is configured.
    pub ca_file: Option<&'a CaFile>,
}

/// Why a server call failed, classified by status and structure, never by message text.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
pub enum ServerError {
    /// The server answered `400`: what that means depends on the request.
    #[error("the server rejected the request")]
    Rejected,
    /// The server refused the client version of a password grant: it requires a newer client.
    #[error("the server requires a newer client")]
    ClientVersionRefused,
    /// The server answered `429`.
    #[error("the server is limiting requests")]
    RateLimited,
    /// A connection, name resolution or timeout failure.
    #[error("the server cannot be reached")]
    Unreachable,
    /// The server's certificate was not accepted, or the CA file is unusable.
    #[error("the server's certificate was not accepted")]
    Certificate,
    /// Any other answer.
    #[error("the server answered something not understood")]
    NotUnderstood,
}

/// What a password grant answers.
#[derive(Debug)]
pub enum GrantOutcome {
    /// Signed in.
    SignedIn {
        /// The access token: memory only.
        access_token: AccessToken,
        /// The refresh token.
        refresh_token: RefreshToken,
        /// The protected user key.
        protected_key: ProtectedUserKey,
    },
    /// A second factor is needed.
    SecondFactorRequired {
        /// Whether TOTP is among the providers the account offers.
        totp_offered: bool,
    },
}

/// The Bitwarden server, for sign-in and token refresh.
pub trait ServerAccess {
    /// The KDF of the account.
    ///
    /// # Errors
    ///
    /// [`ServerError`].
    fn prelogin(&mut self, endpoint: &Endpoint<'_>, email: &Email) -> Result<Kdf, ServerError>;

    /// The password grant, with the second-factor code when there is one.
    ///
    /// # Errors
    ///
    /// [`ServerError`]; [`ServerError::Rejected`] is the answer to a wrong password or code and
    /// [`ServerError::ClientVersionRefused`] a client below the server's version floor.
    fn password_grant(
        &mut self,
        endpoint: &Endpoint<'_>,
        email: &Email,
        hash: &MasterPasswordHash,
        device: &DeviceId,
        code: Option<&TotpCode>,
    ) -> Result<GrantOutcome, ServerError>;

    /// Exchange a refresh token for a new access token and a new refresh token.
    ///
    /// # Errors
    ///
    /// [`ServerError`]; [`ServerError::Rejected`] is an expired or revoked token.
    fn refresh(
        &mut self,
        endpoint: &Endpoint<'_>,
        token: &RefreshToken,
    ) -> Result<(AccessToken, RefreshToken), ServerError>;
}

/// Computing the master password hash, which needs the KDF, which runs in the agent.
pub trait PasswordHasher {
    /// The hash sent to the server.
    ///
    /// # Errors
    ///
    /// [`CustodyError`]; [`CustodyError::Unsupported`] for an unknown KDF.
    fn password_hash(
        &mut self,
        password: &MasterPassword,
        email: &Email,
        kdf: &Kdf,
    ) -> Result<MasterPasswordHash, CustodyError>;
}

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
    fn master_password(&mut self) -> Result<MasterPassword, PromptError>;

    /// The two-factor code.
    ///
    /// # Errors
    ///
    /// [`PromptError`].
    fn totp_code(&mut self) -> Result<TotpCode, PromptError>;
}

/// New device identifiers (`TM-ASSET-2`).
pub trait DeviceIds {
    /// A fresh random identifier.
    ///
    /// # Errors
    ///
    /// [`StateError::Io`] when the random source fails.
    fn generate(&mut self) -> Result<DeviceId, StateError>;
}
