//! The state of one profile: its key slot, its account stamp and epoch, its copy of the state and
//! the queue of its syncs and writes (`ipc-contract.md` section 6.1).

use std::sync::{Arc, Mutex, MutexGuard};

use base64ct::{Base64UrlUnpadded, Encoding};
use tokio::sync::watch;
use tyr_identity_domain::AccessToken;
use tyr_ipc::{ErrorBody, SyncOk};
use tyr_key_bridge::SlotRef;

use crate::memory::Memory;
use crate::token::Refresh;

/// What a run of a sync answers.
pub type SyncAnswer = Result<SyncOk, ErrorBody>;

/// Where a run puts its answer; `None` until it has one.
pub type SyncSender = watch::Sender<Option<SyncAnswer>>;

/// What a request that joins a run waits on.
pub type SyncReceiver = watch::Receiver<Option<SyncAnswer>>;

/// The account stamp (`local-state.md` section 6.2) and the epoch that moves with it.
#[derive(Debug, Default)]
pub struct Stamp {
    value: Option<String>,
    epoch: u64,
    /// The last move was into the error mode, not a sign-out or a sign-in.
    failed: bool,
    /// The access token of the epoch (`local-state.md` section 6.6), wiped when the epoch ends.
    token: Option<AccessToken>,
    /// Counts the tokens held, so that they are told apart without comparing a secret.
    generation: u64,
}

impl Stamp {
    /// The stamp, `None` with no session.
    pub fn value(&self) -> Option<&str> {
        self.value.as_deref()
    }

    /// The account epoch (`local-state.md` section 6.2).
    pub const fn epoch(&self) -> u64 {
        self.epoch
    }

    fn moved(&mut self) {
        self.epoch = self.epoch.wrapping_add(1);
        self.token = None;
        tracing::debug!(epoch = self.epoch, "account stamp moved");
    }

    /// The access token in hand and its number.
    pub fn token(&self) -> Option<(AccessToken, u64)> {
        self.token.as_ref().map(|token| {
            (
                AccessToken::new(token.expose_str().to_owned()),
                self.generation,
            )
        })
    }

    /// Hold `token` for the present epoch; its number.
    pub fn hold(&mut self, token: &AccessToken) -> u64 {
        self.generation = self.generation.wrapping_add(1);
        self.token = Some(AccessToken::new(token.expose_str().to_owned()));
        self.generation
    }

    /// A stamp made of `bytes`: URL-safe base64 with no padding.
    pub fn draw(&mut self, bytes: [u8; 16]) -> String {
        let value = Base64UrlUnpadded::encode_string(&bytes);
        self.value = Some(value.clone());
        self.failed = false;
        self.moved();
        value
    }

    /// The account this was is gone: a sign-out, or a sign-in that failed. The epoch moves
    /// whether or not there was a stamp, so that all work in flight is stale.
    pub fn end(&mut self) {
        self.value = None;
        self.failed = false;
        self.moved();
    }

    /// The profile entered the error mode (`local-state.md` section 8.2): all work in flight is
    /// stale here too, and what it says is the state's error, not a sign-out.
    pub fn fail(&mut self) {
        self.end();
        self.failed = true;
    }

    /// Whether the account of `epoch` is gone because it was signed out or replaced.
    pub const fn signed_out_since(&self, epoch: u64) -> bool {
        self.epoch != epoch && !self.failed
    }

    /// No session: no stamp.
    pub fn clear(&mut self) {
        if self.value.take().is_some() {
            self.moved();
        }
    }
}

/// The slot of the user key and the idle deadline, and which slot of the block it is.
pub struct HeldSlot {
    pub slot: SlotRef,
    pub index: Option<usize>,
}

/// The state of one profile.
pub struct Profile {
    slot: Mutex<HeldSlot>,
    stamp: Mutex<Stamp>,
    /// The copy of the state and the commit lock.
    pub memory: Memory,
    /// The one token refresh in flight.
    pub refresh: Refresh,
    /// The syncs and writes, one at a time, first come first served (6.4).
    pub queue: Arc<tokio::sync::Mutex<()>>,
}

fn guard<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    match mutex.lock() {
        Ok(guard) => guard,
        Err(poisoned) => poisoned.into_inner(),
    }
}

impl Profile {
    /// The state over `slot`, which is not one of the block.
    pub fn new(slot: SlotRef, memory: Memory) -> Self {
        Self {
            slot: Mutex::new(HeldSlot { slot, index: None }),
            stamp: Mutex::default(),
            memory,
            refresh: Refresh::default(),
            queue: Arc::new(tokio::sync::Mutex::new(())),
        }
    }

    /// The slot, locked. Never held across a use of the keyring that waits.
    pub fn slot(&self) -> MutexGuard<'_, HeldSlot> {
        guard(&self.slot)
    }

    /// The stamp, locked. Never held across a network call.
    pub fn stamp(&self) -> MutexGuard<'_, Stamp> {
        guard(&self.stamp)
    }
}

#[cfg(test)]
mod tests {
    use std::time::{Duration, Instant};

    use tyr_keyring::{Clock, Keyring};
    use tyr_keyring_domain::IdleTimeout;

    use tyr_key_bridge::KeySlot;

    use super::*;

    struct Real;

    impl Clock for Real {
        fn now(&self) -> Instant {
            Instant::now()
        }
    }

    fn profile() -> Profile {
        let idle = IdleTimeout::new(Duration::from_mins(15)).unwrap();
        Profile::new(
            KeySlot::new(Keyring::new(idle, Arc::new(Real))),
            Memory::default(),
        )
    }

    #[test]
    fn a_stamp_is_url_safe_and_changes_the_epoch_when_it_moves() {
        let profile = profile();
        let first = profile.stamp().draw([0xfb; 16]);
        assert_eq!(first.len(), 22);
        assert!(
            first
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
        );
        assert_eq!(profile.stamp().value(), Some(first.as_str()));
        let second = profile.stamp().draw([1; 16]);
        assert_ne!(first, second);
        profile.stamp().clear();
        assert_eq!(profile.stamp().value(), None);
        assert_eq!(profile.stamp().epoch, 3);
        profile.stamp().clear();
        assert_eq!(profile.stamp().epoch, 3, "nothing moved");
        profile
            .stamp()
            .hold(&AccessToken::new("SYNTHETIC".to_owned()));
        assert!(profile.stamp().token().is_some());
        profile.stamp().end();
        assert!(profile.stamp().token().is_none(), "wiped with its epoch");
    }
}
