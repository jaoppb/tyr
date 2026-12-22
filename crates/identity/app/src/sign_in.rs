//! The sign-in and token-refresh use cases (`cli-surface.md` section 3.1, `bitwarden-contracts.md`
//! sections 5 to 8).

use thiserror::Error;
use tyr_identity_domain::{
    AccessToken, Account, CaFile, DeviceId, Email, Kdf, MasterPasswordHash, ProtectedUserKey,
    RefreshToken, ServerUrl, Session,
};

use crate::server::{
    CredentialPrompt, DeviceIds, Endpoint, GrantOutcome, PasswordHasher, PromptError, ServerAccess,
    ServerError,
};
use crate::{
    CustodyError, KeyCustody, LocalState, LockError, StateError, StateLock, account_status,
};

/// What the command line asked for, already validated.
#[derive(Debug, Default)]
pub struct SignInRequest {
    /// `--server`.
    pub server: Option<ServerUrl>,
    /// `--email`.
    pub email: Option<Email>,
    /// `--ca-file`.
    pub ca_file: Option<CaFile>,
}

/// A completed sign-in. `guard` is the state lock, still held: the caller keeps it until the
/// first sync has ended (`local-state.md` section 6).
#[derive(Debug)]
pub struct SignedIn<G> {
    /// What holds the state lock.
    pub guard: G,
    /// The account's email.
    pub email: Email,
    /// The access token, for the first sync (#35); dropped unused until then.
    pub access_token: AccessToken,
}

/// Why signing in failed. No variant carries data.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
pub enum SignInError {
    /// A session exists already.
    #[error("already signed in")]
    AlreadySignedIn,
    /// No server from the request or the state.
    #[error("a server is required")]
    ServerRequired,
    /// The email asked for on the prompt is not an email.
    #[error("the email is not valid")]
    InvalidEmail,
    /// The state could not be used.
    #[error(transparent)]
    State(#[from] StateError),
    /// The state lock was not free within the bound; nothing was given to the agent.
    #[error("another command is changing the state")]
    StateBusy,
    /// A value could not be asked for.
    #[error(transparent)]
    Prompt(#[from] PromptError),
    /// The server could not be used.
    #[error(transparent)]
    Server(ServerError),
    /// The server rejected the password.
    #[error("wrong password")]
    WrongPassword,
    /// The server rejected the second-factor code.
    #[error("wrong two-factor code")]
    WrongTotpCode,
    /// The account needs a second factor other than TOTP.
    #[error("unsupported second factor")]
    UnsupportedSecondFactor,
    /// The key the server delivered does not verify under the password.
    #[error("the key from the server does not verify")]
    KeyRejected,
    /// The key's keeper failed.
    #[error(transparent)]
    Custody(CustodyError),
}

impl From<LockError> for SignInError {
    fn from(error: LockError) -> Self {
        match error {
            LockError::Busy => Self::StateBusy,
            LockError::State(error) => Self::State(error),
        }
    }
}

/// The server and CA file a request resolves to: what the request says; for the CA file, with a
/// server named, nothing else, so a new server never inherits the old one's CA.
fn resolve_target(
    request_server: Option<ServerUrl>,
    request_ca_file: Option<CaFile>,
    stored: Option<&Account>,
) -> Result<(ServerUrl, Option<CaFile>), SignInError> {
    if let Some(url) = request_server {
        return Ok((url, request_ca_file));
    }
    let stored = stored.ok_or(SignInError::ServerRequired)?;
    Ok((
        stored.server.clone(),
        request_ca_file.or_else(|| stored.ca_file.clone()),
    ))
}

/// The password grant and, when the account asks for one, the TOTP round (one attempt).
fn grant(
    server: &mut impl ServerAccess,
    prompt: &mut impl CredentialPrompt,
    endpoint: &Endpoint<'_>,
    credentials: (&Email, &MasterPasswordHash, &DeviceId),
) -> Result<Granted, SignInError> {
    let (email, hash, device_id) = credentials;
    let first = server
        .password_grant(endpoint, email, hash, device_id, None)
        .map_err(|error| match error {
            ServerError::Rejected => SignInError::WrongPassword,
            other => SignInError::Server(other),
        })?;
    let outcome = match first {
        GrantOutcome::SecondFactorRequired {
            totp_offered: false,
        } => return Err(SignInError::UnsupportedSecondFactor),
        GrantOutcome::SecondFactorRequired { totp_offered: true } => {
            let code = prompt.totp_code()?;
            server
                .password_grant(endpoint, email, hash, device_id, Some(&code))
                .map_err(|error| match error {
                    ServerError::Rejected => SignInError::WrongTotpCode,
                    other => SignInError::Server(other),
                })?
        }
        signed_in @ GrantOutcome::SignedIn { .. } => signed_in,
    };
    match outcome {
        GrantOutcome::SignedIn {
            access_token,
            refresh_token,
            protected_key,
        } => Ok(Granted {
            access_token,
            refresh_token,
            protected_key,
        }),
        GrantOutcome::SecondFactorRequired { .. } => Err(SignInError::WrongTotpCode),
    }
}

struct Granted {
    access_token: AccessToken,
    refresh_token: RefreshToken,
    protected_key: ProtectedUserKey,
}

/// Sign in: nothing is written until the keeper holds the key, so a failure before that leaves
/// the state as it was. One attempt, no retry.
///
/// The state lock is taken after the prompts and the server sign-in and before the key reaches
/// the keeper; under it no session may exist ([`SignInError::AlreadySignedIn`]). The guard is
/// returned in [`SignedIn`]; on any error it is released.
///
/// # Errors
///
/// [`SignInError`].
pub fn sign_in<St, Sv, Ag, Pr, Dv, Lk>(
    request: SignInRequest,
    state: &mut St,
    server: &mut Sv,
    agent: &mut Ag,
    prompt: &mut Pr,
    devices: &mut Dv,
    lock: &Lk,
) -> Result<SignedIn<Lk::Guard>, SignInError>
where
    St: LocalState,
    Sv: ServerAccess,
    Ag: PasswordHasher + KeyCustody,
    Pr: CredentialPrompt,
    Dv: DeviceIds,
    Lk: StateLock,
{
    let status = account_status(state)?;
    if status.logged_in {
        return Err(SignInError::AlreadySignedIn);
    }
    let stored = status.account;
    let (server_url, ca_file) = resolve_target(request.server, request.ca_file, stored.as_ref())?;
    let email = match (request.email, &stored) {
        (Some(email), _) => email,
        (None, Some(stored)) => stored.email.clone(),
        (None, None) => Email::parse(&prompt.email()?).map_err(|_| SignInError::InvalidEmail)?,
    };
    let password = prompt.master_password()?;
    let endpoint = Endpoint {
        server: &server_url,
        ca_file: ca_file.as_ref(),
    };
    let kdf = server
        .prelogin(&endpoint, &email)
        .map_err(SignInError::Server)?;
    let hash = agent
        .password_hash(&password, &email, &kdf)
        .map_err(SignInError::Custody)?;
    let device_id = match stored {
        Some(stored) => stored.device_id,
        None => devices.generate()?,
    };
    let granted = grant(server, prompt, &endpoint, (&email, &hash, &device_id))?;
    drop(hash);
    let Kdf::Known(params) = kdf else {
        return Err(SignInError::Custody(CustodyError::Unsupported));
    };
    let guard = lock.acquire()?;
    if account_status(state)?.logged_in {
        return Err(SignInError::AlreadySignedIn);
    }
    agent
        .unlock(&password, &email, &params, &granted.protected_key)
        .map_err(|error| match error {
            CustodyError::WrongPassword => SignInError::KeyRejected,
            other => SignInError::Custody(other),
        })?;
    drop(password);
    let account = Account {
        server: server_url,
        email: email.clone(),
        device_id,
        ca_file,
    };
    let session = Session {
        refresh_token: granted.refresh_token,
        kdf: params,
        protected_key: granted.protected_key,
    };
    if let Err(error) = state
        .save_account(&account)
        .and_then(|()| state.save_session(&session))
    {
        // Best effort: the key must not stay in the agent for a login that did not persist.
        // arch-lint: allow(no-silent-result-drop)
        agent.lock().ok();
        return Err(SignInError::State(error));
    }
    Ok(SignedIn {
        guard,
        email,
        access_token: granted.access_token,
    })
}

/// Why refreshing the session failed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
pub enum RefreshError {
    /// There is no session.
    #[error("not signed in")]
    NotSignedIn,
    /// The server rejected the refresh token; the session file is kept.
    #[error("the session expired")]
    SessionExpired,
    /// The server could not be used.
    #[error(transparent)]
    Server(ServerError),
    /// The state could not be used.
    #[error(transparent)]
    State(#[from] StateError),
}

/// Refresh the session: the new refresh token replaces the stored one, with the same KDF and
/// key, before the access token is returned.
///
/// # Errors
///
/// [`RefreshError`].
pub fn refresh_session(
    state: &mut impl LocalState,
    server: &mut impl ServerAccess,
) -> Result<AccessToken, RefreshError> {
    let status = account_status(state)?;
    let (Some(account), true) = (status.account, status.logged_in) else {
        return Err(RefreshError::NotSignedIn);
    };
    let session = state.load_session()?.ok_or(RefreshError::NotSignedIn)?;
    let endpoint = Endpoint {
        server: &account.server,
        ca_file: account.ca_file.as_ref(),
    };
    let (access_token, refresh_token) =
        server
            .refresh(&endpoint, &session.refresh_token)
            .map_err(|error| match error {
                ServerError::Rejected => RefreshError::SessionExpired,
                other => RefreshError::Server(other),
            })?;
    state.save_session(&Session {
        refresh_token,
        kdf: session.kdf,
        protected_key: session.protected_key,
    })?;
    Ok(access_token)
}
