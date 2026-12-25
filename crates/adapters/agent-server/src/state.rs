//! What the agent shares and what one profile has, and the watcher that locks at the idle
//! deadline.

use std::any::Any;
use std::sync::{Arc, Mutex};
use std::time::Instant;

use std::time::{SystemTime, UNIX_EPOCH};
use tokio::sync::Notify;
use tokio::task::JoinHandle;
use tokio::time::sleep_until;
use tyr_identity::{LockError, StateLock};

use tyr_key_bridge::{KdfTurn, KeySlot};
use tyr_keyring::{Clock, Keyring, WallClock};

use crate::Timings;
use crate::backend::Backend;
use crate::background::Background;
use crate::link::Link;
use crate::profile::Profile;

/// The production clock: the runtime's, so that tests on paused time drive it.
pub struct TokioClock;

impl Clock for TokioClock {
    fn now(&self) -> Instant {
        tokio::time::Instant::now().into_std()
    }
}

/// The production wall clock: the system time. Tests inject a fixed one.
pub struct SystemWallClock;

impl WallClock for SystemWallClock {
    fn unix_secs(&self) -> Option<u64> {
        // A clock before the epoch gives no second.
        let Ok(elapsed) = SystemTime::now().duration_since(UNIX_EPOCH) else {
            return None;
        };
        Some(elapsed.as_secs())
    }
}

/// What belongs to the agent and not to one profile: the turn at the KDF, the `flock` on the state
/// directory and the ports of the binary.
pub struct Agent<B> {
    /// One KDF at a time (`ipc-contract.md` section 8).
    pub turn: Arc<KdfTurn>,
    /// The ports of the binary.
    pub backend: B,
    /// The `flock` on the state directory, held for the life of the agent once it was had
    /// (`local-state.md` section 6.1).
    flock: Mutex<Option<Box<dyn Any + Send>>>,
}

impl<B: Backend> Agent<B> {
    pub fn new(backend: B) -> Arc<Self> {
        Arc::new(Self {
            turn: KdfTurn::new(),
            backend,
            flock: Mutex::new(None),
        })
    }

    /// Take the `flock` on the state directory, once, without waiting (`local-state.md` section
    /// 6.1).
    ///
    /// # Errors
    ///
    /// [`LockError::Busy`] when another process holds it.
    pub fn hold_directory(&self) -> Result<(), LockError> {
        let mut held = match self.flock.lock() {
            Ok(held) => held,
            Err(poisoned) => poisoned.into_inner(),
        };
        if held.is_none() {
            *held = Some(Box::new(self.backend.lock()?.acquire()?));
        }
        drop(held);
        Ok(())
    }
}

/// One profile as a use case sees it: its own state, and what belongs to the agent. A use case is
/// given the entry of one profile and has no way to reach another.
pub struct Entry<B> {
    pub agent: Arc<Agent<B>>,
    /// The state of the profile.
    pub profile: Profile,
    /// The periodic sync of the profile.
    pub background: Background,
    /// The notification channel of the profile.
    pub channel: Link,
    rearm: Notify,
}

impl<B: Backend> Entry<B> {
    pub fn new(agent: Arc<Agent<B>>, keyring: Keyring, timings: Timings) -> Arc<Self> {
        Arc::new(Self {
            agent,
            profile: Profile::new(KeySlot::new(keyring)),
            background: Background::new(timings),
            channel: Link::new(timings.notifications),
            rearm: Notify::new(),
        })
    }
}

impl<B> Entry<B> {
    /// The ports of the binary.
    pub fn backend(&self) -> &B {
        &self.agent.backend
    }

    /// Run `use_keyring` with the keyring locked. Never held across an `.await` or a KDF.
    pub fn with<T>(&self, use_keyring: impl FnOnce(&mut Keyring) -> T) -> T {
        self.profile.slot.with(use_keyring)
    }

    /// Tell the watcher that the deadline moved.
    pub fn rearm(&self) {
        self.rearm.notify_one();
    }
}

/// One task that sleeps until the deadline and locks the keyring then, so that the key is
/// dropped even when no request arrives (`TM-MEM-2`, `TM-MEM-3`).
pub fn spawn_watcher<B: Backend>(entry: Arc<Entry<B>>) -> JoinHandle<()> {
    tokio::spawn(async move {
        loop {
            let deadline = entry.profile.slot.deadline();
            match deadline {
                None => entry.rearm.notified().await,
                Some(deadline) => {
                    tokio::select! {
                        () = sleep_until(tokio::time::Instant::from_std(deadline)) => {
                            if entry.profile.slot.expire_if_due() {
                                tracing::info!("idle timeout: locked");
                            }
                        }
                        () = entry.rearm.notified() => {}
                    }
                }
            }
        }
    })
}
