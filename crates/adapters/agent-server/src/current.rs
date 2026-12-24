//! The account epoch in front of every request to the server: an operation of an account that is
//! gone sends nothing more (`local-state.md` section 6.2).

use std::cell::Cell;
use std::sync::Arc;

use tyr_identity_domain::AccessToken;
use tyr_vault::{
    AccessTokenSource, Applied, FetchError, Fetched, ServerFailure, TokenError, VaultServer,
    WriteFailure, WriteRequest, WriteServer,
};

use crate::backend::Backend;
use crate::state::Shared;

/// The epoch one operation started under, and what it did to the server.
pub struct Current<'a, B: Backend> {
    shared: &'a Arc<Shared<B>>,
    epoch: u64,
    /// A write request was handed to the server.
    sent: Cell<bool>,
}

impl<'a, B: Backend> Current<'a, B> {
    pub const fn new(shared: &'a Arc<Shared<B>>, epoch: u64) -> Self {
        Self {
            shared,
            epoch,
            sent: Cell::new(false),
        }
    }

    /// The epoch the operation started under.
    pub const fn epoch(&self) -> u64 {
        self.epoch
    }

    /// Whether the account is still the one the operation started with.
    pub fn is_current(&self) -> bool {
        self.shared.profile.stamp().epoch() == self.epoch
    }

    /// Whether that account was signed out, or replaced, since.
    pub fn signed_out(&self) -> bool {
        self.shared.profile.stamp().signed_out_since(self.epoch)
    }

    /// Whether a write was sent.
    pub const fn sent(&self) -> bool {
        self.sent.get()
    }

    /// `port`, behind the epoch.
    pub const fn guard<T>(&self, port: T) -> Guarded<'_, 'a, B, T> {
        Guarded {
            current: self,
            port,
        }
    }
}

/// A port of the server that is closed once the account is gone.
pub struct Guarded<'c, 'a, B: Backend, T> {
    current: &'c Current<'a, B>,
    port: T,
}

impl<B: Backend, T: AccessTokenSource<Token = AccessToken>> AccessTokenSource
    for Guarded<'_, '_, B, T>
{
    type Token = AccessToken;

    fn current(&mut self) -> Result<AccessToken, TokenError> {
        if !self.current.is_current() {
            return Err(TokenError::NotSignedIn);
        }
        self.port.current()
    }

    fn renew(&mut self) -> Result<AccessToken, TokenError> {
        if !self.current.is_current() {
            return Err(TokenError::NotSignedIn);
        }
        self.port.renew()
    }
}

impl<B: Backend, T: VaultServer<AccessToken>> VaultServer<AccessToken> for Guarded<'_, '_, B, T> {
    fn fetch(&mut self, token: &AccessToken) -> Result<Fetched, FetchError> {
        if !self.current.is_current() {
            return Err(FetchError::Failure(ServerFailure::Unreachable));
        }
        self.port.fetch(token)
    }
}

impl<B: Backend, T: WriteServer<AccessToken>> WriteServer<AccessToken> for Guarded<'_, '_, B, T> {
    fn send(
        &mut self,
        token: &AccessToken,
        request: &WriteRequest,
    ) -> Result<Applied, WriteFailure> {
        if !self.current.is_current() {
            return Err(WriteFailure::Unreachable);
        }
        self.current.sent.set(true);
        self.port.send(token, request)
    }
}
