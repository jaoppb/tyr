//! State shared by every connection: the key slot, the turn at the KDF and the watcher that locks
//! at the idle deadline.

use std::any::Any;
use std::sync::{Arc, Mutex};
use std::time::Instant;

use std::time::{SystemTime, UNIX_EPOCH};
use tokio::sync::Notify;
use tokio::task::JoinHandle;
use tokio::time::sleep_until;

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

/// What every connection shares: the profile entry, the turn at the KDF, the watcher's wake-up and
/// the ports of the binary.
pub struct Shared<B> {
    /// The one profile (`ipc-contract.md` section 6.1).
    pub profile: Profile,
    /// One KDF at a time (`ipc-contract.md` section 8).
    pub turn: Arc<KdfTurn>,
    /// The periodic sync of the profile.
    pub background: Background,
    /// The notification channel of the profile.
    pub channel: Link,
    /// The ports of the binary.
    pub backend: B,
    /// The `flock` on the state directory, held for the life of the agent once it was had
    /// (`local-state.md` section 6.1).
    pub flock: Mutex<Option<Box<dyn Any + Send>>>,
    rearm: Notify,
}

impl<B: Backend> Shared<B> {
    pub fn new(keyring: Keyring, backend: B, timings: Timings) -> Arc<Self> {
        Arc::new(Self {
            profile: Profile::new(KeySlot::new(keyring)),
            turn: KdfTurn::new(),
            background: Background::new(timings),
            channel: Link::new(timings.notifications),
            backend,
            flock: Mutex::new(None),
            rearm: Notify::new(),
        })
    }
}

impl<B> Shared<B> {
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
pub fn spawn_watcher<B: Backend>(shared: Arc<Shared<B>>) -> JoinHandle<()> {
    tokio::spawn(async move {
        loop {
            let deadline = shared.profile.slot.deadline();
            match deadline {
                None => shared.rearm.notified().await,
                Some(deadline) => {
                    tokio::select! {
                        () = sleep_until(tokio::time::Instant::from_std(deadline)) => {
                            if shared.profile.slot.expire_if_due() {
                                tracing::info!("idle timeout: locked");
                            }
                        }
                        () = shared.rearm.notified() => {}
                    }
                }
            }
        }
    })
}
