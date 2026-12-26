//! What the agent shares and what one profile has, and the watcher that locks at the idle
//! deadline.

use std::any::Any;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::Instant;

use std::time::{SystemTime, UNIX_EPOCH};
use tokio::sync::Notify;
use tokio::task::JoinHandle;
use tokio::time::sleep_until;
use tracing::{Instrument, Span};
use tyr_identity::{LockError, StateError, StateLock};

use tyr_key_bridge::{KdfTurn, KeySlot, SlotBlock, SlotRef};
use tyr_keyring::{Clock, Keyring, Status, WallClock};
use tyr_keyring_domain::IdleTimeout;

use crate::Settings;
use crate::backend::Backend;
use crate::background::Background;
use crate::link::Link;
use crate::memory::Memory;
use crate::profile::Profile;
use crate::table::MAX_PROFILES;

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

/// The name of the profile every agent has, in the state directory itself.
pub const DEFAULT: &str = "default";

/// The slots of the keys: one block, protected once while empty (`TM-MEM-9`, K1), and which of
/// them a profile holds.
pub struct Slots {
    block: SlotBlock,
    used: Mutex<Vec<bool>>,
    /// Never holds a key: what the slot of a profile without one is made from.
    template: Mutex<Keyring>,
}

impl Slots {
    fn new(template: Keyring, count: usize) -> Self {
        let idle = template.idle_timeout();
        Self {
            block: SlotBlock::new((0..count).map(|_| template.sibling(idle))),
            used: Mutex::new(vec![false; count]),
            template: Mutex::new(template),
        }
    }

    /// Every slot of the block.
    pub fn all(&self) -> &[KeySlot] {
        self.block.slots()
    }

    /// The idle timeout of the settings of no profile.
    fn base_timeout(&self) -> IdleTimeout {
        guard(&self.template).idle_timeout()
    }

    /// A slot that protects nothing and never holds a key: of a profile that has no slot.
    fn detached(&self, idle: IdleTimeout) -> SlotRef {
        KeySlot::new(guard(&self.template).sibling(idle))
    }

    /// A free slot of the block, with the idle timeout of its profile.
    fn take(&self, idle: IdleTimeout) -> Option<(SlotRef, usize)> {
        let (index, slot) = {
            let mut used = guard(&self.used);
            let index = used.iter().position(|used| !used)?;
            let slot = self.block.slot(index)?;
            used[index] = true;
            drop(used);
            (index, slot)
        };
        slot.with(|keyring| keyring.set_idle_timeout(idle));
        Some((slot, index))
    }

    fn free(&self, index: usize) {
        guard(&self.used)[index] = false;
    }
}

fn guard<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    match mutex.lock() {
        Ok(guard) => guard,
        Err(poisoned) => poisoned.into_inner(),
    }
}

/// What belongs to the agent and not to one profile: the turn at the KDF, the `flock` on the state
/// directory, the key slots and the ports of the binary.
pub struct Agent<B> {
    /// One KDF at a time (`ipc-contract.md` section 8).
    pub turn: Arc<KdfTurn>,
    /// The ports of the binary.
    pub backend: B,
    pub slots: Slots,
    /// The `flock` on the state directory, held for the life of the agent once it was had
    /// (`local-state.md` section 6.1).
    flock: Mutex<Option<Box<dyn Any + Send>>>,
    /// The one profile of a worker (`ipc-contract.md` section 11). `None` in the one agent.
    pub only: Option<Box<str>>,
}

impl<B: Backend> Agent<B> {
    pub fn new(backend: B, keyring: Keyring) -> Arc<Self> {
        Arc::new(Self {
            turn: KdfTurn::new(),
            backend,
            slots: Slots::new(keyring, MAX_PROFILES),
            flock: Mutex::new(None),
            only: None,
        })
    }

    /// The agent of one profile: one key slot, and a turn at the KDF shared with other processes.
    /// It never takes the `flock` on the state directory, which is its supervisor's.
    pub fn worker(backend: B, keyring: Keyring, profile: &str, turn: Arc<KdfTurn>) -> Arc<Self> {
        Arc::new(Self {
            turn,
            backend,
            slots: Slots::new(keyring, 1),
            flock: Mutex::new(None),
            only: Some(profile.into()),
        })
    }

    /// Take the `flock` on the state directory, once, without waiting (`local-state.md` section
    /// 6.1).
    ///
    /// # Errors
    ///
    /// [`LockError::Busy`] when another process holds it.
    pub fn hold_directory(&self) -> Result<(), LockError> {
        if self.only.is_some() {
            return Ok(());
        }
        let mut held = guard(&self.flock);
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
    name: Box<str>,
    /// Entered by every task and thread of the profile, so that each line says which it is (P2).
    span: Span,
    idle_timeout: IdleTimeout,
    /// The state of the profile.
    pub profile: Profile,
    /// The periodic sync of the profile.
    pub background: Background,
    /// The notification channel of the profile.
    pub channel: Link,
    rearm: Notify,
    /// Whether the profile exists: it has an account, or a state that cannot be read.
    known: AtomicBool,
    /// A sign-in that will create the profile was admitted.
    admitted: AtomicBool,
    /// The defect above the profiles, for a name the agent does not hold: its files are never
    /// read.
    above: Option<StateError>,
}

impl<B: Backend> Entry<B> {
    fn build(
        agent: &Arc<Agent<B>>,
        name: &str,
        settings: &Settings,
        memory: Memory,
        above: Option<StateError>,
    ) -> Arc<Self> {
        let (idle_timeout, timings) = settings.of(name, agent.slots.base_timeout());
        Arc::new(Self {
            agent: Arc::clone(agent),
            name: name.into(),
            span: tracing::error_span!("agent", profile = %name),
            idle_timeout,
            profile: Profile::new(agent.slots.detached(idle_timeout), memory),
            background: Background::new(timings),
            channel: Link::new(timings.notifications),
            rearm: Notify::new(),
            known: AtomicBool::new(false),
            admitted: AtomicBool::new(false),
            above,
        })
    }

    /// The entry of a profile whose files have to be read.
    pub fn new(agent: &Arc<Agent<B>>, name: &str, settings: &Settings) -> Arc<Self> {
        Self::build(agent, name, settings, Memory::default(), None)
    }

    /// The entry of a sign-in of a new name: it holds nothing, and nothing of it is read.
    pub fn pending(agent: &Arc<Agent<B>>, name: &str, settings: &Settings) -> Arc<Self> {
        Self::build(agent, name, settings, Memory::empty(), None)
    }

    /// The entry of a name the agent does not hold, with the defect above the profiles if any.
    pub fn absent(
        agent: &Arc<Agent<B>>,
        name: &str,
        settings: &Settings,
        above: Option<StateError>,
    ) -> Arc<Self> {
        let memory = above.map_or_else(Memory::empty, Memory::failed);
        Self::build(agent, name, settings, memory, above)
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

    /// The defect above the profiles that stands for this entry, which has no files.
    pub const fn above(&self) -> Option<StateError> {
        self.above
    }

    pub fn is_known(&self) -> bool {
        self.known.load(Ordering::SeqCst)
    }

    pub fn set_known(&self, exists: bool) {
        self.known.store(exists, Ordering::SeqCst);
    }

    pub fn is_admitted(&self) -> bool {
        self.admitted.load(Ordering::SeqCst)
    }

    pub fn set_admitted(&self, admitted: bool) {
        self.admitted.store(admitted, Ordering::SeqCst);
    }

    /// The ports of the binary.
    pub fn backend(&self) -> &B {
        &self.agent.backend
    }

    /// The slot of the user key.
    pub fn slot(&self) -> SlotRef {
        self.profile.slot().slot.clone()
    }

    /// Whether the profile holds a slot of the block.
    pub fn has_slot(&self) -> bool {
        self.profile.slot().index.is_some()
    }

    /// Give the profile a slot of the block; `false` when none is free.
    pub fn ensure_slot(&self) -> bool {
        let mut held = self.profile.slot();
        if held.index.is_none() {
            let Some((slot, index)) = self.agent_slots().take(self.idle_timeout) else {
                return false;
            };
            held.slot = slot;
            held.index = Some(index);
            drop(held);
            self.rearm();
        }
        true
    }

    /// Give the slot back, empty.
    pub fn release_slot(&self) {
        let mut held = self.profile.slot();
        if let Some(index) = held.index.take() {
            held.slot.lock();
            held.slot = self.agent_slots().detached(self.idle_timeout);
            self.agent_slots().free(index);
            drop(held);
            self.rearm();
        }
    }

    fn agent_slots(&self) -> &Slots {
        &self.agent.slots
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
