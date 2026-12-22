//! `tyr vault sync` (`cli-surface.md` section 3.6) and the glue the vault needs from Identity.
//!
//! The command works on the local state and the network only: it never opens the agent socket.
//! Nothing SECRET is logged at any level (`TM-LEAK-1`) and nothing PRIVATE above debug level
//! (`TM-LEAK-2`).

use std::io::Write;
use std::time::{SystemTime, UNIX_EPOCH};

use tyr_api::{HttpServer, HttpVault};
use tyr_cipher_json::JsonCipherReader;
use tyr_cipherstring::CipherString;
use tyr_identity::{
    LocalState, RefreshError, ServerError, SignOutCleanup, StateError, refresh_session,
};
use tyr_identity_domain::AccessToken;
use tyr_store::StateDir;
use tyr_vault::{
    AccessTokenSource, AccountKeyCheck, Clock, ServerFailure, SnapshotStore, StoreError, SyncError,
    SyncReport, TokenError, sync,
};
use tyr_vault_domain::SyncTime;

use crate::error::{CliError, from_lock_error, from_state_error, from_sync_error};
use crate::globals::Globals;
use crate::output::{VaultSync, blob_message, dropped_message, warn};
use crate::preflight::{self, Needs, StateProbes};
use crate::state_lock::locker;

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

/// The access token for the vault, over Identity's `refresh_session`. It may hold a token; a
/// run of `vault sync` starts with none, so every run begins with one refresh (the access token
/// is never on disk), and a refresh rotates the stored refresh token.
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

    /// A source that holds `token`, the one a password grant just returned: `current()` hands
    /// it out, and a refresh happens only when the server rejects it.
    const fn with_token(state: StateDir, token: AccessToken) -> Self {
        Self {
            state,
            server: HttpServer::new(),
            held: Some(token),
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

/// What `auth logout` has Vault forget: the cache (`TM-MEM-4`).
pub struct CacheCleanup {
    cache: StateDir,
}

impl CacheCleanup {
    /// A cleanup over the cache kept in `cache`.
    #[must_use]
    pub const fn new(cache: StateDir) -> Self {
        Self { cache }
    }
}

impl SignOutCleanup for CacheCleanup {
    fn forget(&mut self) -> Result<(), StateError> {
        self.cache.delete().map_err(|error| match error {
            StoreError::Unsafe => StateError::Unsafe,
            StoreError::Unreadable => StateError::Unreadable,
            StoreError::Io => StateError::Io,
        })
    }
}

fn write_failed(error: &std::io::Error) -> CliError {
    tracing::debug!(kind = ?error.kind(), "cannot write stdout");
    CliError::internal()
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

/// The first sync of `auth login`: delete any leftover cache, then sync with the access token
/// the password grant returned. A failure keeps the login; the caller reports it.
///
/// # Errors
///
/// The errors of a sync, mapped for `auth login` (`from_first_sync_error`).
pub fn first_sync(
    state: &mut StateDir,
    token: AccessToken,
) -> Result<tyr_vault::SyncReport, CliError> {
    state.delete().map_err(crate::error::from_store_error)?;
    let mut tokens = Tokens::with_token(state.clone(), token);
    run_sync(state, &mut tokens).map_err(|error| {
        tracing::debug!(%error, "first sync failed");
        crate::error::from_first_sync_error(error)
    })
}

/// Run `vault sync`, writing the document on `stdout` and warnings on `stderr`.
///
/// # Errors
///
/// The state errors (`internal`), `not_logged_in` before any network use, `session_expired`,
/// `server_unreachable`, `rate_limited`, `sync_failed` and `internal`. On any of them the
/// previous cache is as it was.
pub fn vault_sync(
    globals: Globals,
    stdout: &mut impl Write,
    stderr: &mut impl Write,
) -> Result<(), CliError> {
    let mut state = StateDir::from_env().map_err(from_state_error)?;
    preflight::run(
        Needs {
            account: true,
            ..Needs::default()
        },
        &mut StateProbes::new(&state),
    )?;
    // The lock is held until the rename of `vault.json` ends; `run_sync` reads the session and
    // the cache after it, so a sync that waited behind a logout finds no session.
    let _held = tyr_identity::StateLock::acquire(&locker(&state)).map_err(from_lock_error)?;
    let mut tokens = Tokens::new(state.clone());
    let report = run_sync(&mut state, &mut tokens).map_err(|error| {
        tracing::debug!(%error, "sync failed");
        from_sync_error(error)
    })?;
    VaultSync::new(report.items, report.folders, report.synced_at.to_rfc3339())
        .write(globals.json, globals.colors.out, stdout)
        .map_err(|error| write_failed(&error))?;
    warn_sync(&report, globals, stderr);
    Ok(())
}

/// The warnings of a sync: the entries left out and the blob ciphers, each with its count only.
pub fn warn_sync(report: &SyncReport, globals: Globals, stderr: &mut impl Write) {
    if report.dropped > 0 {
        warn(
            &dropped_message(report.dropped),
            globals.json,
            globals.colors.err,
            stderr,
        );
    }
    if report.blobs > 0 {
        warn(
            &blob_message(report.blobs),
            globals.json,
            globals.colors.err,
            stderr,
        );
    }
}
