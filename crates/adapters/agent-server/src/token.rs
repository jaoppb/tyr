//! The access token of a profile (`local-state.md` sections 6.3 and 6.6): held in memory between
//! runs, shared by the syncs, the writes and the notification channel, and refreshed by one at a
//! time. Whoever waited for a refresh takes its result, a failure included, and sends nothing.
//!
//! The lock order is: the queue, the token refresh, the commit lock. The stamp, which holds the
//! token, is never locked across a request.

use std::sync::{Arc, Mutex, MutexGuard};

use tyr_identity_domain::AccessToken;
use tyr_vault::{AccessTokenSource, TokenError};

use crate::backend::Backend;
use crate::state::Shared;

/// How the refreshes of a profile ended.
#[derive(Debug, Default)]
struct Ended {
    count: u64,
    /// The epoch and the failure of the last one, when it failed.
    failure: Option<(u64, TokenError)>,
}

/// The one refresh of a profile.
#[derive(Debug, Default)]
pub struct Refresh {
    running: Mutex<()>,
    ended: Mutex<Ended>,
}

fn guard<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    match mutex.lock() {
        Ok(guard) => guard,
        Err(poisoned) => poisoned.into_inner(),
    }
}

/// The token source of one operation of the account of `epoch`: the token in hand, or a refresh
/// through `inner`.
pub struct SharedToken<B, T> {
    shared: Arc<Shared<B>>,
    epoch: u64,
    inner: T,
    /// The number of the token this operation was last given.
    used: u64,
}

impl<B: Backend, T: AccessTokenSource<Token = AccessToken>> SharedToken<B, T> {
    pub fn new(shared: &Arc<Shared<B>>, epoch: u64, inner: T) -> Self {
        Self {
            shared: Arc::clone(shared),
            epoch,
            inner,
            used: 0,
        }
    }

    /// The token in hand for this epoch, unless it is the one `refused`.
    fn in_hand(&mut self, refused: Option<u64>) -> Option<AccessToken> {
        let stamp = self.shared.profile.stamp();
        if stamp.epoch() != self.epoch {
            return None;
        }
        let (token, number) = stamp.token()?;
        drop(stamp);
        if refused == Some(number) {
            return None;
        }
        self.used = number;
        Some(token)
    }

    /// A token that is not the one `refused`: another's refresh, or one of its own.
    fn refreshed(&mut self, refused: Option<u64>) -> Result<AccessToken, TokenError> {
        let shared = Arc::clone(&self.shared);
        let refresh = &shared.profile.refresh;
        let seen = guard(&refresh.ended).count;
        let _one = guard(&refresh.running);
        {
            let ended = guard(&refresh.ended);
            if ended.count != seen
                && let Some((epoch, error)) = ended.failure
                && epoch == self.epoch
            {
                return Err(error);
            }
        }
        if let Some(token) = self.in_hand(refused) {
            return Ok(token);
        }
        if shared.profile.stamp().epoch() != self.epoch {
            return Err(TokenError::NotSignedIn);
        }
        let result = self.inner.renew();
        if let Ok(token) = &result {
            let mut stamp = shared.profile.stamp();
            if stamp.epoch() == self.epoch {
                self.used = stamp.hold(token);
            }
        }
        let mut ended = guard(&refresh.ended);
        ended.count = ended.count.wrapping_add(1);
        ended.failure = result.as_ref().err().map(|error| (self.epoch, *error));
        result
    }
}

impl<B: Backend, T: AccessTokenSource<Token = AccessToken>> AccessTokenSource
    for SharedToken<B, T>
{
    type Token = AccessToken;

    fn current(&mut self) -> Result<AccessToken, TokenError> {
        self.in_hand(None).map_or_else(|| self.refreshed(None), Ok)
    }

    fn renew(&mut self) -> Result<AccessToken, TokenError> {
        let refused = Some(self.used);
        self.refreshed(refused)
    }
}
