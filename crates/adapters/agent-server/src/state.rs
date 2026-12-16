//! State shared by every connection: the keyring behind a mutex, the single-permit KDF gate and
//! the watcher that locks at the idle deadline.

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::Instant;

use std::time::{SystemTime, UNIX_EPOCH};
use tokio::sync::{Notify, Semaphore};
use tokio::task::JoinHandle;
use tokio::time::sleep_until;

use tyr_keyring::{Clock, Keyring, WallClock};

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

pub struct Shared {
    keyring: Mutex<Keyring>,
    /// One KDF at a time (`ipc-contract.md` section 8).
    pub kdf_gate: Arc<Semaphore>,
    rearm: Notify,
    stopped: AtomicBool,
}

impl Shared {
    pub fn new(keyring: Keyring) -> Arc<Self> {
        Arc::new(Self {
            keyring: Mutex::new(keyring),
            kdf_gate: Arc::new(Semaphore::new(1)),
            rearm: Notify::new(),
            stopped: AtomicBool::new(false),
        })
    }

    /// Run `use_keyring` with the keyring locked. Never held across an `.await` or a KDF.
    pub fn with<T>(&self, use_keyring: impl FnOnce(&mut Keyring) -> T) -> T {
        // A poisoned lock only means another thread panicked; the keyring itself stays valid.
        let mut guard: MutexGuard<'_, Keyring> = match self.keyring.lock() {
            Ok(guard) => guard,
            Err(poisoned) => poisoned.into_inner(),
        };
        use_keyring(&mut guard)
    }

    /// Lock for good: the server is shutting down (`TM-MEM-5`). A KDF that finishes later finds
    /// the agent stopped and its key is dropped instead of held.
    pub fn stop(&self) {
        self.stopped.store(true, Ordering::SeqCst);
        self.with(Keyring::lock);
    }

    /// Whether [`Shared::stop`] was called.
    pub fn is_stopped(&self) -> bool {
        self.stopped.load(Ordering::SeqCst)
    }

    /// Tell the watcher that the deadline moved.
    pub fn rearm(&self) {
        self.rearm.notify_one();
    }
}

/// One task that sleeps until the deadline and locks the keyring then, so that the key is
/// dropped even when no request arrives (`TM-MEM-2`, `TM-MEM-3`).
pub fn spawn_watcher(shared: Arc<Shared>) -> JoinHandle<()> {
    tokio::spawn(async move {
        loop {
            let deadline = shared.with(|keyring| keyring.deadline());
            match deadline {
                None => shared.rearm.notified().await,
                Some(deadline) => {
                    tokio::select! {
                        () = sleep_until(tokio::time::Instant::from_std(deadline)) => {
                            if shared.with(Keyring::expire_if_due) {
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
