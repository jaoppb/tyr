//! The write seam: one request to the server for a write, how its answer is classified, and the
//! one repeat after a `401` (`cli-surface.md` section 8, `bitwarden-contracts.md` sections 21.8
//! and 21.9).
//!
//! Every write of `v0.3.0` goes through [`send_write`]: the leaf modules of the item and folder
//! writes build a [`WriteRequest`] and read the [`Applied`] answer, and never change this. No
//! error carries data (`TM-LEAK-1`, `TM-LEAK-2`); the body of a request holds ciphertext only.

use core::fmt;

use thiserror::Error;

use crate::{AccessTokenSource, ServerFailure, StoreError, TokenError};

/// The method of a write request.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Method {
    /// `POST`.
    Post,
    /// `PUT`.
    Put,
    /// `DELETE`.
    Delete,
}

/// One write: a method, a path below the server (`/api/folders`), and a JSON body or none.
#[derive(Clone, PartialEq, Eq)]
pub struct WriteRequest {
    /// The method.
    pub method: Method,
    /// The path, starting with `/api/`.
    pub path: String,
    /// The JSON body, when the write has one.
    pub body: Option<String>,
}

impl fmt::Debug for WriteRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("WriteRequest")
            .field("method", &self.method)
            .finish_non_exhaustive()
    }
}

/// The server accepted the write (`2xx`). The body is what it sent back: a full object, or empty
/// (`bitwarden-contracts.md` section 21.7). Whether it is what the write expects is the leaf
/// module's to decide.
#[derive(Clone, PartialEq, Eq)]
pub struct Applied {
    /// The answer body, at most 1 MiB.
    pub body: Vec<u8>,
}

impl fmt::Debug for Applied {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Applied(..)")
    }
}

/// How one attempt of a write failed, classified by status and structure (section 21.8).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
pub enum WriteFailure {
    /// `401`: no write was applied; the access token is no longer good.
    #[error("the access token was refused")]
    Unauthorized,
    /// `400` or `422` with a JSON error body: not applied.
    #[error("the server rejected the change")]
    Rejected,
    /// `400` or `422` that is not a JSON error (the server could not read the body): not applied,
    /// and a bug of `tyr`.
    #[error("the server could not read the request")]
    Unreadable,
    /// `429`: nothing was applied.
    #[error("the server is limiting requests")]
    RateLimited,
    /// The connection failed before the request left: nothing was applied.
    #[error("the server cannot be reached")]
    Unreachable,
    /// The certificate was not accepted: no request was sent.
    #[error("the server's certificate was not accepted")]
    Certificate,
    /// The request was sent and the answer is unusable: a timeout or a dropped connection, a
    /// `3xx`, a `5xx` or a body over 1 MiB. The write may have been applied.
    #[error("the outcome is unknown")]
    OutcomeUnknown,
}

/// The server, for a write: one attempt.
pub trait WriteServer<Token> {
    /// Send `request` with `token`, once.
    ///
    /// # Errors
    ///
    /// [`WriteFailure`].
    fn send(&mut self, token: &Token, request: &WriteRequest) -> Result<Applied, WriteFailure>;
}

/// Why a write did not end in an accepted answer.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
pub enum WriteError {
    /// There is no session.
    #[error("not signed in")]
    NotSignedIn,
    /// The refresh token was rejected, or the access token again after one refresh.
    #[error("the session expired")]
    SessionExpired,
    /// Not applied; the server said so with a JSON error.
    #[error("the server rejected the change")]
    Rejected,
    /// Not applied; the server could not read the body.
    #[error("the server could not read the request")]
    Unreadable,
    /// Nothing was applied.
    #[error("the server is limiting requests")]
    RateLimited,
    /// Nothing was applied.
    #[error("the server cannot be reached")]
    Unreachable,
    /// Nothing was sent.
    #[error("the server's certificate was not accepted")]
    Certificate,
    /// The write may have been applied (section 21.9). Never repeated.
    #[error("the outcome is unknown")]
    OutcomeUnknown,
    /// The state could not be used.
    #[error(transparent)]
    State(StoreError),
}

impl From<TokenError> for WriteError {
    /// A token that could not be had means no write was sent. An answer of the token endpoint
    /// that is not understood is reported as the server being unreachable: nothing was applied.
    fn from(error: TokenError) -> Self {
        match error {
            TokenError::NotSignedIn => Self::NotSignedIn,
            TokenError::SessionExpired => Self::SessionExpired,
            TokenError::Server(ServerFailure::RateLimited) => Self::RateLimited,
            TokenError::Server(ServerFailure::Certificate) => Self::Certificate,
            TokenError::Server(ServerFailure::Unreachable | ServerFailure::NotUnderstood) => {
                Self::Unreachable
            }
            TokenError::State(error) => Self::State(error),
        }
    }
}

impl From<WriteFailure> for WriteError {
    fn from(failure: WriteFailure) -> Self {
        match failure {
            WriteFailure::Unauthorized => Self::SessionExpired,
            WriteFailure::Rejected => Self::Rejected,
            WriteFailure::Unreadable => Self::Unreadable,
            WriteFailure::RateLimited => Self::RateLimited,
            WriteFailure::Unreachable => Self::Unreachable,
            WriteFailure::Certificate => Self::Certificate,
            WriteFailure::OutcomeUnknown => Self::OutcomeUnknown,
        }
    }
}

/// Send `request`. A `401` renews the token once and sends once more; a second `401` is
/// [`WriteError::SessionExpired`]. No other failure is repeated (D4): a write is repeated only
/// when it cannot have been applied.
///
/// # Errors
///
/// [`WriteError`].
pub fn send_write<T: AccessTokenSource>(
    tokens: &mut T,
    server: &mut impl WriteServer<T::Token>,
    request: &WriteRequest,
) -> Result<Applied, WriteError> {
    let token = tokens.current()?;
    match server.send(&token, request) {
        Err(WriteFailure::Unauthorized) => {
            drop(token);
            let token = tokens.renew()?;
            server.send(&token, request).map_err(WriteError::from)
        }
        other => other.map_err(WriteError::from),
    }
}
