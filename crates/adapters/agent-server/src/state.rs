//! What the ports and the key of the profile are, what the profile has, and the watcher that locks at the idle
//! deadline.

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Instant;

use std::time::{SystemTime, UNIX_EPOCH};
use tokio::sync::Notify;
use tokio::task::JoinHandle;
use tokio::time::sleep_until;
use tracing::{Instrument, Span};
use tyr_key_bridge::{KdfTurn, KeySlot, SlotRef};
use tyr_keyring::{Clock, Keyring, Status, WallClock};

use crate::Timings;
use crate::backend::Backend;
use crate::background::Background;
use crate::link::Link;
use crate::memory::Memory;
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

/// The name a request with no profile means.
pub const DEFAULT: &str = "default";

/// What the profile is served with: the turn at the KDF, shared with the other processes, and the
/// ports of the binary.
pub struct Agent<B> {
    /// One KDF at a time (`ipc-contract.md` section 8).
    pub turn: Arc<KdfTurn>,
    /// The ports of the binary.
    pub backend: B,
}

/// One profile as a use case sees it: its own state, and the ports.
pub struct Entry<B> {
    pub agent: Arc<Agent<B>>,
    name: Box<str>,
    /// Entered by every task and thread of the profile, so that each line says which it is (P2).
    span: Span,
    /// The state of the profile.
    pub profile: Profile,
    /// The periodic sync of the profile.
    pub background: Background,
    /// The notification channel of the profile.
    pub channel: Link,
    rearm: Notify,
    /// Whether the profile exists: it has an account, or a state that cannot be read.
    known: AtomicBool,
}

impl<B: Backend> Entry<B> {
    /// The profile `name`, whose files have to be read. `keyring` holds its key, in a slot whose
    /// address does not change while the profile lives (`TM-MEM-9`, `TM-MEM-10`).
    pub fn new(agent: Arc<Agent<B>>, name: &str, keyring: Keyring, timings: Timings) -> Arc<Self> {
        Arc::new(Self {
            agent,
            name: name.into(),
            span: tracing::error_span!("agent", profile = %name),
            profile: Profile::new(KeySlot::new(keyring), Memory::default()),
            background: Background::new(timings),
            channel: Link::new(timings.notifications),
            rearm: Notify::new(),
            known: AtomicBool::new(false),
        })
    }
}

impl<B> Entry<B> {
    /// The name, which is PUBLIC.
    pub const fn name(&self) -> &str {
        &self.name
    }

    pub fn span(&self) -> Span {
        self.span.clone()
    }

    pub fn is_known(&self) -> bool {
        self.known.load(Ordering::SeqCst)
    }

    pub fn set_known(&self, exists: bool) {
        self.known.store(exists, Ordering::SeqCst);
    }

    /// The ports of the binary.
    pub fn backend(&self) -> &B {
        &self.agent.backend
    }

    /// The slot of the user key.
    pub fn slot(&self) -> SlotRef {
        self.profile.slot()
    }

    /// The state of the key after the idle deadline was applied. A request can be the first to
    /// find the deadline passed, before the watcher: it then writes the line of it.
    pub fn key_status(&self) -> Status {
        let slot = self.slot();
        if slot.expire_if_due() {
            tracing::info!(parent: &self.span, "idle timeout: locked");
        }
        slot.status()
    }

    /// Run `use_keyring` with the keyring locked. Never held across an `.await` or a KDF.
    pub fn with<T>(&self, use_keyring: impl FnOnce(&mut Keyring) -> T) -> T {
        self.slot().with(use_keyring)
    }

    /// Tell the watcher that the deadline moved.
    pub fn rearm(&self) {
        self.rearm.notify_one();
    }
}

/// One task that sleeps until the deadline and locks the keyring then, so that the key is
/// dropped even when no request arrives (`TM-MEM-2`, `TM-MEM-3`).
pub fn spawn_watcher<B: Backend>(entry: Arc<Entry<B>>) -> JoinHandle<()> {
    let span = entry.span();
    tokio::spawn(
        async move {
            loop {
                let slot = entry.slot();
                let deadline = slot.deadline();
                match deadline {
                    None => entry.rearm.notified().await,
                    Some(deadline) => {
                        tokio::select! {
                            () = sleep_until(tokio::time::Instant::from_std(deadline)) => {
                                if entry.slot().expire_if_due() {
                                    tracing::info!("idle timeout: locked");
                                }
                            }
                            () = entry.rearm.notified() => {}
                        }
                    }
                }
            }
        }
        .instrument(span),
    )
}
