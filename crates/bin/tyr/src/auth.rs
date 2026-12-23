//! `tyr auth login`, `tyr auth status` and `tyr auth logout` (`cli-surface.md` sections 3.1 to
//! 3.3).
//!
//! `status` and `logout` work on the local state only: no network, and the agent only to lock at
//! logout (`TM-MEM-4`). `login` uses the network and the agent. Nothing PRIVATE is logged above
//! debug level (`TM-LEAK-2`), and nothing SECRET at any level (`TM-LEAK-1`).

use std::io::Write;
use std::path::PathBuf;

use tyr_agent_client::{BlockingAgent, ConnectError, Unavailable};
use tyr_api::HttpServer;
use tyr_identity::{SignInOutcome, SignInRequest, SignedIn, account_status, sign_in, sign_out};
use tyr_identity_domain::{CaFile, Email, MasterPassword, ServerUrl, TotpCode};
use tyr_prompt::CredentialPrompt;
use tyr_store::{RandomDeviceIds, StateDir};

use crate::error::{
    CliError, from_connect_error, from_prompt_error, from_sign_in_error, from_sign_out_error,
    from_state_error,
};
use crate::globals::Globals;
use crate::output::{AuthLogin, AuthLogout, AuthStatus, warn};
use crate::preflight::{self, Needs, StateProbes};
use crate::prompter::Prompter;
use crate::state_lock::locker;
use crate::vault::{CacheCleanup, first_sync, warn_sync};

fn state_dir() -> Result<StateDir, CliError> {
    StateDir::from_env().map_err(from_state_error)
}

fn write_failed(error: &std::io::Error) -> CliError {
    tracing::debug!(kind = ?error.kind(), "cannot write stdout");
    CliError::internal()
}

/// Run `auth status`, writing the document on `stdout`.
///
/// # Errors
///
/// `internal` when the state is unsafe or unreadable, or stdout fails.
pub fn auth_status(globals: Globals, stdout: &mut impl Write) -> Result<(), CliError> {
    let state = state_dir()?;
    let status = account_status(&state).map_err(from_state_error)?;
    let account = status
        .account
        .as_ref()
        .map(|account| (account.server.as_str(), account.email.as_str()));
    AuthStatus::new(status.logged_in, account)
        .write(globals.json, globals.colors.out, stdout)
        .map_err(|error| write_failed(&error))
}

/// Run `auth logout`: no session is `not_logged_in`; lock through the agent when one answers;
/// then delete the vault cache; then delete the session file, last. Warnings go on `stderr`.
///
/// # Errors
///
/// `not_logged_in`, `agent_version_mismatch`, `agent_unavailable` (the agent broke off while
/// connecting or while locking), the custody errors, the state errors and `internal`; nothing is
/// deleted on any of them except a state error while deleting, and a failure stops there, so the
/// session is kept and the logout can be run again.
pub fn auth_logout(
    globals: Globals,
    stdout: &mut impl Write,
    stderr: &mut impl Write,
) -> Result<(), CliError> {
    let mut state = state_dir()?;
    preflight::run(
        Needs {
            account: true,
            ..Needs::default()
        },
        &mut StateProbes::new(&state),
    )?;
    let socket = tyr_ipc::socket_path_from_env();
    let mut agent = match BlockingAgent::connect(&socket) {
        Ok(agent) => Some(agent),
        // No agent, or one that cannot be trusted to talk to: no key is in memory to lock.
        Err(ConnectError::Unavailable(Unavailable::NoAgent)) => None,
        Err(ConnectError::Unavailable(Unavailable::UnsafeLocation(reason))) => {
            warn(
                &format!("not connecting to the agent: {reason}"),
                globals.json,
                globals.colors.err,
                stderr,
            );
            None
        }
        Err(error) => {
            tracing::debug!(%error, "cannot connect to the agent");
            return Err(from_connect_error(&error));
        }
    };
    let mut cleanup = CacheCleanup::new(state.clone());
    let lock = locker(&state);
    sign_out(&mut state, agent.as_mut(), &mut cleanup, &lock, || ()).map_err(|error| {
        tracing::debug!(%error, "sign-out failed");
        from_sign_out_error(error)
    })?;
    AuthLogout::write(globals.json, globals.colors.out, stdout)
        .map_err(|error| write_failed(&error))
}

/// What `auth login` was asked, as typed. The email and the CA path are PRIVATE (`TM-LEAK-2`):
/// its `Debug` prints no content.
#[derive(Default)]
pub struct LoginOptions {
    /// `--server`.
    pub server: Option<String>,
    /// `--email`.
    pub email: Option<String>,
    /// `--ca-file`.
    pub ca_file: Option<PathBuf>,
    /// `--password-stdin`.
    pub password_stdin: bool,
}

impl std::fmt::Debug for LoginOptions {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("LoginOptions(..)")
    }
}

/// The request of the command line, validated: no typed value is echoed in an error.
fn login_request(options: LoginOptions) -> Result<SignInRequest, CliError> {
    let server = options
        .server
        .map(|text| ServerUrl::parse(&text).map_err(|_| CliError::server_url_invalid()))
        .transpose()?;
    let email = options
        .email
        .map(|text| Email::parse(&text).map_err(|_| CliError::email_invalid()))
        .transpose()?;
    let ca_file = options
        .ca_file
        .map(|path| {
            let absolute = std::path::absolute(path).map_err(|_| CliError::ca_file_invalid())?;
            tyr_api::check_ca_file(&absolute).map_err(|_| CliError::ca_file_invalid())?;
            CaFile::new(absolute).map_err(|_| CliError::ca_file_invalid())
        })
        .transpose()?;
    Ok(SignInRequest {
        server,
        email,
        ca_file,
    })
}

/// Run `auth login`: flags, then the local state, then the agent, then the sign-in. It ends
/// logged in, unlocked and synced. A failed first sync keeps the login.
///
/// # Errors
///
/// `usage` for a bad flag or a first login without `--server`, `already_logged_in`, the state
/// errors, `agent_unavailable` or `agent_version_mismatch` (before any input is read or any
/// network is used), `prompt_required`, `cancelled`, the authentication errors, the server
/// errors, `unsupported` and `internal`. A failure of the sign-in leaves the state as it was; a
/// failure of the first sync keeps the login and reports `sync_failed`, `server_unreachable`,
/// `rate_limited` or `session_expired`.
pub fn auth_login(
    globals: Globals,
    options: LoginOptions,
    stdout: &mut impl Write,
    stderr: &mut impl Write,
) -> Result<(), CliError> {
    let password_stdin = options.password_stdin;
    let mut request = login_request(options)?;
    let mut state = state_dir()?;
    let status = account_status(&state).map_err(from_state_error)?;
    if status.logged_in {
        return Err(CliError::already_logged_in());
    }
    if request.server.is_none() && status.account.is_none() {
        return Err(CliError::server_required());
    }
    let socket = tyr_ipc::socket_path_from_env();
    let mut agent = BlockingAgent::connect(&socket).map_err(|error| {
        tracing::debug!(%error, "cannot connect to the agent");
        from_connect_error(&error)
    })?;
    let mut prompt = Prompter::choose(globals, password_stdin);
    if request.email.is_none() && status.account.is_none() {
        let text = prompt.email().map_err(from_prompt_error)?;
        request.email = Some(Email::parse(&text).map_err(|_| CliError::email_invalid())?);
    }
    let password = MasterPassword::new(
        prompt
            .master_password()
            .map_err(from_prompt_error)?
            .into_bytes(),
    );
    let lock = locker(&state);
    let mut server = HttpServer::new();
    let mut attempt = |code: Option<&TotpCode>| {
        sign_in(
            request.clone(),
            &password,
            code,
            &mut state,
            &mut server,
            &mut agent,
            &mut RandomDeviceIds,
            &lock,
        )
        .map_err(|error| {
            tracing::debug!(%error, "sign-in failed");
            from_sign_in_error(error)
        })
    };
    let mut outcome = attempt(None)?;
    if matches!(outcome, SignInOutcome::SecondFactorRequired) {
        let code = TotpCode::new(prompt.totp_code().map_err(from_prompt_error)?.into_text());
        outcome = attempt(Some(&code))?;
    }
    drop(password);
    let SignInOutcome::SignedIn(signed_in) = outcome else {
        return Err(CliError::wrong_totp_code());
    };
    // From here the login is kept whatever the first sync does (`cli-surface.md` section 3.1).
    // The lock is held through the first sync, which never takes it again.
    let SignedIn {
        guard,
        email,
        access_token,
    } = signed_in;
    let report = first_sync(&mut state, access_token)?;
    drop(guard);
    AuthLogin::new(report.items, report.folders, report.synced_at.to_rfc3339())
        .write(email.as_str(), globals.json, globals.colors.out, stdout)
        .map_err(|error| write_failed(&error))?;
    warn_sync(&report, globals, stderr);
    Ok(())
}
