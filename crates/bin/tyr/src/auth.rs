//! `tyr auth login`, `tyr auth status` and `tyr auth logout` (`cli-surface.md` sections 3.1 to
//! 3.3).
//!
//! Each is one or a few requests to the agent, which alone opens the state and talks to the server:
//! this process asks the person and prints. Nothing PRIVATE is logged above debug level
//! (`TM-LEAK-2`), and nothing SECRET at any level (`TM-LEAK-1`).

use std::io::Write;
use std::path::PathBuf;

use tyr_agent_client::{
    BlockingAgent, ErrorCode, RequestError, SecretBytes, SignInFields, SignInOk, SyncOk,
};
use tyr_prompt::CredentialPrompt;

use crate::error::{Answering, CliError, from_agent_error, from_prompt_error, from_request_in};
use crate::globals::Globals;
use crate::lock::{connect, say_when_slow};
use crate::output::{AuthLogin, AuthLogout, AuthStatus, write_auth_list};
use crate::prompter::Prompter;
use crate::vault::warn_sync;

fn write_failed(error: &std::io::Error) -> CliError {
    tracing::debug!(kind = ?error.kind(), "cannot write stdout");
    CliError::internal()
}

fn refused(answering: Answering) -> impl Fn(RequestError) -> CliError {
    move |error| {
        tracing::debug!(%error, "request refused");
        from_request_in(answering, &error)
    }
}

/// Run `auth status`, writing the document on `stdout`.
///
/// # Errors
///
/// `agent_unavailable`, `agent_version_mismatch`, the state errors and `internal`.
pub fn auth_status(
    globals: Globals,
    stdout: &mut impl Write,
    stderr: &mut impl Write,
) -> Result<(), CliError> {
    let mut agent = connect(globals, stderr)?;
    let account = agent.account().map_err(refused(Answering::Request))?;
    let shown = account.server.as_deref().zip(account.email.as_deref());
    AuthStatus::new(account.logged_in, shown)
        .write(globals.json, globals.colors.out, stdout)
        .map_err(|error| write_failed(&error))
}

/// Run `auth logout`: one `sign-out` request, of the selected profile or of every one with `all`.
///
/// # Errors
///
/// `not_logged_in`, `agent_unavailable`, `agent_version_mismatch`, the state errors, `state_busy`
/// and `internal`.
pub fn auth_logout(
    globals: Globals,
    all: bool,
    stdout: &mut impl Write,
    stderr: &mut impl Write,
) -> Result<(), CliError> {
    let mut agent = connect(globals, stderr)?;
    if all {
        agent.sign_out_all().map_err(refused(Answering::Request))?;
    } else {
        agent.sign_out().map_err(refused(Answering::Request))?;
    }
    AuthLogout::write(globals.json, globals.colors.out, stdout)
        .map_err(|error| write_failed(&error))
}

/// Run `auth list`: every profile the agent knows.
///
/// # Errors
///
/// `agent_unavailable`, `agent_version_mismatch`, the state errors and `internal`.
pub fn auth_list(
    globals: Globals,
    stdout: &mut impl Write,
    stderr: &mut impl Write,
) -> Result<(), CliError> {
    let mut agent = connect(globals, stderr)?;
    let profiles = agent.profiles().map_err(refused(Answering::Request))?;
    write_auth_list(&profiles, globals.json, stdout).map_err(|error| write_failed(&error))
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

/// The request of the command line: the server, the email and the CA file are checked by the
/// agent, and no typed value is echoed in an error.
fn login_fields(options: LoginOptions) -> Result<SignInFields, CliError> {
    let ca_file = options
        .ca_file
        .map(|path| {
            // The path crosses as text.
            match std::path::absolute(path).map(|path| path.into_os_string().into_string()) {
                Ok(Ok(path)) => Ok(path),
                Ok(Err(_)) | Err(_) => Err(CliError::ca_file_invalid()),
            }
        })
        .transpose()?;
    Ok(SignInFields {
        server: options.server,
        email: options.email,
        ca_file,
    })
}

/// The check before any secret is asked. A missing email is asked on the terminal and the check
/// sent again.
fn check(
    agent: &mut BlockingAgent,
    fields: &mut SignInFields,
    prompt: &mut Prompter,
) -> Result<(), CliError> {
    let missing_email = |error: &RequestError| {
        matches!(error, RequestError::Agent { code: ErrorCode::Usage, detail: Some(detail), .. }
            if detail == "email_required")
    };
    match agent.check_sign_in(fields) {
        Err(error) if missing_email(&error) => {
            let text = prompt.email().map_err(from_prompt_error)?;
            fields.email = Some(text);
            agent
                .check_sign_in(fields)
                .map_err(refused(Answering::SignIn))
        }
        other => other.map_err(refused(Answering::SignIn)),
    }
}

/// The email the person is logged in as: what was typed, else what the agent keeps.
fn email_of(agent: &mut BlockingAgent, fields: SignInFields) -> Result<String, CliError> {
    if let Some(email) = fields.email {
        return Ok(email);
    }
    let account = agent.account().map_err(refused(Answering::Request))?;
    account.email.ok_or_else(CliError::internal)
}

/// Run `auth login`. It ends logged in, unlocked and synced; a failed first sync keeps the login.
///
/// Usage, then the agent, then the check that needs no password, then the password and, when the
/// server wants it, the code.
///
/// # Errors
///
/// `usage` for a bad flag or a first login without `--server`, `already_logged_in`, the state
/// errors, `agent_unavailable` or `agent_version_mismatch` (before any input is read),
/// `prompt_required`, `cancelled`, the authentication errors, the server errors, `unsupported`
/// and `internal`. A failure of the sign-in leaves the state as it was; a failure of the first
/// sync keeps the login and reports `sync_failed`, `server_unreachable`, `rate_limited` or
/// `session_expired`.
pub fn auth_login(
    globals: Globals,
    options: LoginOptions,
    stdout: &mut impl Write,
    stderr: &mut impl Write,
) -> Result<(), CliError> {
    let password_stdin = options.password_stdin;
    let mut fields = login_fields(options)?;
    let mut agent = connect(globals, stderr)?;
    say_when_slow(&mut agent, globals);
    let mut prompt = Prompter::choose(globals, password_stdin);
    check(&mut agent, &mut fields, &mut prompt)?;
    let password = SecretBytes::new(
        prompt
            .master_password()
            .map_err(from_prompt_error)?
            .into_bytes(),
    );
    let mut answer = agent
        .sign_in(&fields, &password, None)
        .map_err(refused(Answering::SignIn))?;
    if answer == SignInOk::TwoFactorRequired {
        let code = SecretBytes::new(
            prompt
                .totp_code()
                .map_err(from_prompt_error)?
                .into_text()
                .into_bytes(),
        );
        answer = agent
            .sign_in(&fields, &password, Some(&code))
            .map_err(refused(Answering::SignIn))?;
    }
    drop(password);
    let SignInOk::SignedIn {
        sync, sync_error, ..
    } = answer
    else {
        return Err(CliError::wrong_totp_code());
    };
    let sync = sync.ok_or_else(|| {
        sync_error.map_or_else(CliError::internal, |error| {
            from_agent_error(Answering::FirstSync, error.code, error.detail.as_deref())
        })
    })?;
    write_login(&mut agent, fields, &sync, globals, stdout)?;
    warn_sync(&sync, globals, stderr);
    Ok(())
}

fn write_login(
    agent: &mut BlockingAgent,
    fields: SignInFields,
    sync: &SyncOk,
    globals: Globals,
    stdout: &mut impl Write,
) -> Result<(), CliError> {
    let email = email_of(agent, fields)?;
    AuthLogin::new(sync.items, sync.folders, sync.synced_at.clone())
        .write(&email, globals.json, globals.colors.out, stdout)
        .map_err(|error| write_failed(&error))
}
