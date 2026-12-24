//! The entry of one profile: its key slot, its account stamp and epoch, its copy of the state,
//! the queue of its syncs and writes, and the sync that is running. Only the default profile
//! exists (`ipc-contract.md` section 6.1).

use std::sync::{Arc, Mutex, MutexGuard};

use base64ct::{Base64UrlUnpadded, Encoding};
use tokio::sync::watch;
use tyr_ipc::{ErrorBody, SyncOk};
use tyr_key_bridge::KeySlot;

use crate::memory::Memory;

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
        tracing::debug!(epoch = self.epoch, "account stamp moved");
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

/// The entry of one profile.
pub struct Profile {
    /// The user key and the idle deadline.
    pub slot: Arc<KeySlot>,
    stamp: Mutex<Stamp>,
    /// The copy of the state and the commit lock.
    pub memory: Memory,
    /// The syncs and writes, one at a time, first come first served (6.4).
    pub queue: Arc<tokio::sync::Mutex<()>>,
    running: Mutex<Option<SyncReceiver>>,
}

fn guard<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    match mutex.lock() {
        Ok(guard) => guard,
        Err(poisoned) => poisoned.into_inner(),
    }
}

impl Profile {
    /// The entry over `slot`.
    pub fn new(slot: Arc<KeySlot>) -> Self {
        Self {
            slot,
            stamp: Mutex::default(),
            memory: Memory::default(),
            queue: Arc::new(tokio::sync::Mutex::new(())),
            running: Mutex::new(None),
        }
    }

    /// The stamp, locked. Never held across a network call.
    pub fn stamp(&self) -> MutexGuard<'_, Stamp> {
        guard(&self.stamp)
    }

    /// The running sync to join, or a new run registered as the running one: one step, so that
    /// two callers never both start one. The sender is `Some` for a new run.
    pub fn join_or_start(&self) -> (Option<SyncSender>, SyncReceiver) {
        let mut running = guard(&self.running);
        let in_flight = running
            .as_ref()
            .filter(|receiver| receiver.borrow().is_none() && receiver.has_changed().is_ok())
            .cloned();
        if let Some(receiver) = in_flight {
            return (None, receiver);
        }
        let (sender, receiver) = watch::channel(None);
        *running = Some(receiver.clone());
        drop(running);
        (Some(sender), receiver)
    }

    /// Register a run as the running sync, in place of any earlier one.
    pub fn replace_sync(&self) -> SyncSender {
        let (sender, receiver) = watch::channel(None);
        *guard(&self.running) = Some(receiver);
        sender
    }
}

#[cfg(test)]
mod tests {
    use std::time::{Duration, Instant};

    use tyr_keyring::{Clock, Keyring};
    use tyr_keyring_domain::IdleTimeout;

    use super::*;

    struct Real;

    impl Clock for Real {
        fn now(&self) -> Instant {
            Instant::now()
        }
    }

    fn profile() -> Profile {
        let idle = IdleTimeout::new(Duration::from_mins(15)).unwrap();
        Profile::new(KeySlot::new(Keyring::new(idle, Arc::new(Real))))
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
    }

    #[test]
    fn a_run_is_joined_until_it_has_answered_or_is_gone() {
        let profile = profile();
        let (sender, _) = profile.join_or_start();
        let sender = sender.unwrap();
        assert!(profile.join_or_start().0.is_none(), "joined");
        sender
            .send(Some(Err(ErrorBody {
                code: tyr_ipc::ErrorCode::Internal,
                message: String::new(),
                detail: None,
                stamp: None,
                candidates: Box::default(),
                skipped: None,
                synced: None,
            })))
            .unwrap();
        let (sender, _) = profile.join_or_start();
        drop(sender.unwrap());
        assert!(profile.join_or_start().0.is_some(), "a gone run is over");
    }
}
