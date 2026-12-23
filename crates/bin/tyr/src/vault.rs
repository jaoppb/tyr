//! `tyr vault sync` (`cli-surface.md` section 3.6), and the sync the write commands still run in
//! this process until #196.
//!
//! Nothing SECRET is logged at any level (`TM-LEAK-1`) and nothing PRIVATE above debug level
//! (`TM-LEAK-2`).

use std::io::Write;
use std::time::{SystemTime, UNIX_EPOCH};

use tyr_agent_client::SyncOk;
use tyr_api::{HttpServer, HttpVault};
use tyr_cipher_json::JsonCipherReader;
use tyr_cipherstring::CipherString;
use tyr_identity::{LocalState, RefreshError, ServerError, StateError, refresh_session};
use tyr_identity_domain::AccessToken;
use tyr_store::StateDir;
use tyr_vault::{
    AccessTokenSource, AccountKeyCheck, Clock, ServerFailure, StoreError, SyncError, TokenError,
    sync,
};
use tyr_vault_domain::SyncTime;

use crate::error::{Answering, CliError, from_request_in};
use crate::globals::Globals;
use crate::lock::{connect, say_when_slow};
use crate::output::{VaultSync, blob_message, dropped_message, warn};

const fn store_error(error: StateError) -> StoreError {
    match error {
        StateError::Unsafe => StoreError::Unsafe,
        StateError::Unreadable => StoreError::Unreadable,
        StateError::Io => StoreError::Io,
    }
}

const fn failure(error: ServerError) -> ServerFailure {
    match error {
        ServerError::RateLimited => ServerFailure::RateLimited,
        ServerError::Unreachable => ServerFailure::Unreachable,
        ServerError::Certificate => ServerFailure::Certificate,
        ServerError::Rejected | ServerError::ClientVersionRefused | ServerError::NotUnderstood => {
            ServerFailure::NotUnderstood
        }
    }
}

/// The access token for the vault, over Identity's `refresh_session`. It starts with none, so
/// every run begins with one refresh (the access token is never on disk), and a refresh rotates
/// the stored refresh token.
pub(crate) struct Tokens {
    state: StateDir,
    server: HttpServer,
    held: Option<AccessToken>,
}

impl Tokens {
    pub(crate) const fn new(state: StateDir) -> Self {
        Self {
            state,
            server: HttpServer::new(),
            held: None,
        }
    }

    fn refresh(&mut self) -> Result<AccessToken, TokenError> {
        refresh_session(&mut self.state, &mut self.server).map_err(|error| match error {
            RefreshError::NotSignedIn => TokenError::NotSignedIn,
            RefreshError::SessionExpired => TokenError::SessionExpired,
            RefreshError::Server(error) => TokenError::Server(failure(error)),
            RefreshError::State(error) => TokenError::State(store_error(error)),
        })
    }
}

impl AccessTokenSource for Tokens {
    type Token = AccessToken;

    fn current(&mut self) -> Result<AccessToken, TokenError> {
        self.held.take().map_or_else(|| self.refresh(), Ok)
    }

    fn renew(&mut self) -> Result<AccessToken, TokenError> {
        self.held = None;
        self.refresh()
    }
}

/// The server's account key must be the session's protected key, compared as wire text.
struct SessionKey(String);

impl AccountKeyCheck for SessionKey {
    fn is_current(&self, server_key: Option<&CipherString>) -> Result<bool, StoreError> {
        Ok(server_key.is_some_and(|key| key.to_wire() == self.0))
    }
}

/// The system clock, in whole seconds.
struct SystemClock;

impl Clock for SystemClock {
    fn now(&self) -> SyncTime {
        let secs = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |elapsed| elapsed.as_secs());
        // A clock past the year 9999 has no use here: it reads as the epoch, never as an error.
        // arch-lint: allow(no-silent-result-drop)
        SyncTime::from_unix_secs(secs).unwrap_or(SyncTime::EPOCH)
    }
}

/// Sync with `tokens` against the account and session kept in `state`.
pub(crate) fn run_sync(
    state: &mut StateDir,
    tokens: &mut Tokens,
) -> Result<tyr_vault::SyncReport, SyncError> {
    let (Some(account), Some(session)) = (
        state
            .load_account()
            .map_err(store_error)
            .map_err(SyncError::State)?,
        state
            .load_session()
            .map_err(store_error)
            .map_err(SyncError::State)?,
    ) else {
        return Err(SyncError::NotSignedIn);
    };
    sync(
        tokens,
        &mut HttpVault::new(account.server, account.ca_file),
        &SessionKey(session.protected_key.to_wire()),
        &JsonCipherReader,
        state,
        &SystemClock,
    )
}

/// Run `vault sync`, writing the document on `stdout` and warnings on `stderr`: one `sync`
/// request.
///
/// # Errors
///
/// `agent_unavailable`, `agent_version_mismatch`, the state errors, `not_logged_in`,
/// `session_expired`, `server_unreachable`, `rate_limited`, `sync_failed`, `state_busy` and
/// `internal`. On any of them the previous cache is as it was.
pub fn vault_sync(
    globals: Globals,
    stdout: &mut impl Write,
    stderr: &mut impl Write,
) -> Result<(), CliError> {
    let mut agent = connect(globals, stderr)?;
    say_when_slow(&mut agent, globals);
    let report = agent.sync().map_err(|error| {
        tracing::debug!(%error, "sync failed");
        from_request_in(Answering::Sync, &error)
    })?;
    VaultSync::new(report.items, report.folders, report.synced_at.clone())
        .write(globals.json, globals.colors.out, stdout)
        .map_err(|error| {
            tracing::debug!(kind = ?error.kind(), "cannot write stdout");
            CliError::internal()
        })?;
    warn_sync(&report, globals, stderr);
    Ok(())
}

/// The warnings of a sync: the entries left out and the blob ciphers, each with its count only.
pub fn warn_sync(report: &SyncOk, globals: Globals, stderr: &mut impl Write) {
    if report.skipped > 0 {
        warn(
            &dropped_message(report.skipped),
            globals.json,
            globals.colors.err,
            stderr,
        );
    }
    if report.unreadable > 0 {
        warn(
            &blob_message(report.unreadable),
            globals.json,
            globals.colors.err,
            stderr,
        );
    }
}
