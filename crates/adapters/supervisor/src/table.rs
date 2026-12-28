//! The profile table: for each profile its number, its listening private socket and the state of
//! its worker, and the places reserved by a sign-in under a new name (`ipc-contract.md` section
//! 11.6).
//!
//! Two locks. The map is held for a lookup or one change in memory, never across a disk or a
//! socket call. `admission` is held while a place is given or taken back, which binds a socket or
//! looks for `account.json`: a `lock` never takes it (`TM-MEM-14`).

use std::collections::BTreeMap;
use std::io;
use std::os::unix::net::UnixListener;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use tokio::runtime::Handle;
use tokio::sync::watch;
use tokio::task::JoinHandle;
use tyr_state_dir::StateRoot;

use crate::Config;
use crate::launcher::{Process, Settings};
use crate::sockets::{PROFILES_MAX, PrivateDir};

/// Where the worker of a profile stands.
#[derive(Clone)]
pub enum Phase {
    /// Being started.
    Starting,
    /// Started.
    Running(Arc<dyn Process>),
    /// Dead, and waiting out its backoff.
    Waiting,
    /// Of another build: not started again (`ipc-contract.md` section 11.3).
    Refused,
}

/// What is watched of a worker.
#[derive(Clone)]
pub struct Status {
    pub phase: Phase,
    /// How often a worker of the profile has ended or failed to start.
    pub deaths: u64,
    /// A lock found it silent before its process was known.
    pub doomed: bool,
}

/// One profile.
pub struct Slot {
    pub name: String,
    pub settings: Settings,
    /// Bound once; each start of a worker passes a duplicate.
    pub listener: UnixListener,
    pub path: PathBuf,
    pub status: watch::Sender<Status>,
    /// Counts the requests that found the worker waiting.
    pub wake: watch::Sender<u64>,
    stopping: AtomicBool,
    /// Names the slot among those that had the name, for the private connections kept.
    pub id: u64,
    /// Its place, 0 to 7, which names its private socket.
    number: u8,
    /// No `account.json` was seen yet: the place goes back when the last request in flight ends
    /// without one.
    reserved: AtomicBool,
    /// The requests in flight that keep a reserved worker. Changed under `admission`.
    holds: AtomicUsize,
}

impl Slot {
    /// Start a waiting worker at once.
    pub fn wake(&self) {
        if matches!(self.status.borrow().phase, Phase::Waiting) {
            self.wake.send_modify(|count| *count += 1);
        }
    }

    /// `SIGKILL` the worker without waiting for anything; one that is still being started is
    /// killed as soon as it is (`TM-MEM-14`).
    pub fn kill(&self) {
        self.status.send_modify(|status| match &status.phase {
            Phase::Running(process) => process.kill(),
            Phase::Starting => status.doomed = true,
            Phase::Waiting | Phase::Refused => {}
        });
    }

    /// Stop a worker of another build and start none again.
    pub fn refuse(&self) {
        self.status.send_if_modified(|status| {
            if matches!(status.phase, Phase::Refused) {
                return false;
            }
            if let Phase::Running(process) = &status.phase {
                process.terminate();
            }
            status.phase = Phase::Refused;
            tracing::warn!(
                profile = %self.name,
                "the worker is of another build; restart the agent"
            );
            true
        });
    }

    pub fn refused(&self) -> bool {
        matches!(self.status.borrow().phase, Phase::Refused)
    }

    pub fn stopping(&self) -> bool {
        self.stopping.load(Ordering::SeqCst)
    }

    pub fn reserved(&self) -> bool {
        self.reserved.load(Ordering::SeqCst)
    }

    /// Send `SIGTERM` to the worker and start none again.
    fn stop(&self) {
        self.stopping.store(true, Ordering::SeqCst);
        if let Phase::Running(process) = &self.status.borrow().phase {
            process.terminate();
        }
        // Ends a backoff that would outlive the slot.
        self.wake.send_modify(|count| *count += 1);
    }
}

/// Keeps the worker of a reserved place while a request is with it. Dropping it, or
/// [`Hold::release`], gives the place back when this was the last one and no `account.json`
/// followed.
pub struct Hold(Option<(Arc<Table>, Arc<Slot>)>);

impl Hold {
    /// Let go, and return once the place was kept or given back.
    pub async fn release(mut self) {
        if let Some(released) = self.start()
            && let Err(error) = released.await
        {
            tracing::warn!(%error, "a reservation was not ended");
        }
    }

    fn start(&mut self) -> Option<JoinHandle<()>> {
        let (table, slot) = self.0.take()?;
        // With no runtime the process is ending, and its workers with it.
        // arch-lint: allow(no-silent-result-drop)
        let runtime = Handle::try_current().ok()?;
        Some(runtime.spawn_blocking(move || table.release(&slot)))
    }
}

impl Drop for Hold {
    fn drop(&mut self) {
        // Nothing waits for it: the handle is let go.
        drop(self.start());
    }
}

/// What a sign-in of a name is given.
pub struct Reservation {
    pub slot: Arc<Slot>,
    /// `None` for a profile that exists.
    pub hold: Option<Hold>,
    /// The place is new: the caller keeps a worker for it.
    pub new: bool,
}

/// Every profile the supervisor holds.
pub struct Table {
    pub private: PrivateDir,
    pub config: Config,
    root: Option<StateRoot>,
    slots: Mutex<BTreeMap<String, Arc<Slot>>>,
    admission: Mutex<()>,
    next_id: AtomicU64,
    /// The supervisor is stopping: no place is given any more.
    closed: AtomicBool,
}

impl Table {
    pub const fn new(private: PrivateDir, config: Config, root: Option<StateRoot>) -> Self {
        Self {
            private,
            config,
            root,
            slots: Mutex::new(BTreeMap::new()),
            admission: Mutex::new(()),
            next_id: AtomicU64::new(0),
            closed: AtomicBool::new(false),
        }
    }

    fn slots(&self) -> MutexGuard<'_, BTreeMap<String, Arc<Slot>>> {
        // The map is only read or inserted into, which a panic cannot leave halfway.
        // arch-lint: allow(no-silent-result-drop)
        self.slots.lock().unwrap_or_else(PoisonError::into_inner)
    }

    pub fn get(&self, name: &str) -> Option<Arc<Slot>> {
        self.slots().get(name).cloned()
    }

    pub fn all(&self) -> Vec<Arc<Slot>> {
        self.slots().values().cloned().collect()
    }

    fn admission(&self) -> MutexGuard<'_, ()> {
        // It guards no value of its own.
        self.admission
            .lock()
            // arch-lint: allow(no-silent-result-drop)
            .unwrap_or_else(PoisonError::into_inner)
    }

    /// Give a profile that exists a place and its listener. `None` when it has them already, or
    /// none is left.
    pub fn add(&self, name: &str) -> io::Result<Option<Arc<Slot>>> {
        let _admission = self.admission();
        if self.get(name).is_some() {
            return Ok(None);
        }
        self.create(name, false)
    }

    /// The place of a `sign-in` of `name`: the one it has, or a new one. `None` when 8 are
    /// taken or reserved. Blocks: run it off the runtime.
    pub fn reserve(self: &Arc<Self>, name: &str) -> io::Result<Option<Reservation>> {
        let _admission = self.admission();
        if self.closed.load(Ordering::SeqCst) {
            return Err(io::Error::other("the supervisor is stopping"));
        }
        if let Some(slot) = self.get(name) {
            let hold = self.hold_admitted(&slot);
            return Ok(Some(Reservation {
                slot,
                hold,
                new: false,
            }));
        }
        Ok(self.create(name, true)?.map(|slot| {
            let hold = self.hold_admitted(&slot);
            Reservation {
                slot,
                hold,
                new: true,
            }
        }))
    }

    /// The place of `name` for one request, held while it is only reserved. Blocks for a
    /// reserved place.
    pub fn hold(self: &Arc<Self>, name: &str) -> Option<(Arc<Slot>, Option<Hold>)> {
        let slot = self.get(name)?;
        if !slot.reserved() {
            return Some((slot, None));
        }
        let _admission = self.admission();
        // It may have been given back while this waited.
        let slot = self.get(name)?;
        let hold = self.hold_admitted(&slot);
        Some((slot, hold))
    }

    fn hold_admitted(self: &Arc<Self>, slot: &Arc<Slot>) -> Option<Hold> {
        slot.reserved().then(|| {
            slot.holds.fetch_add(1, Ordering::SeqCst);
            Hold(Some((Arc::clone(self), Arc::clone(slot))))
        })
    }

    fn release(&self, slot: &Slot) {
        let _admission = self.admission();
        if slot.holds.fetch_sub(1, Ordering::SeqCst) > 1 || !slot.reserved() {
            return;
        }
        // One that cannot be looked for counts as existing (`local-state.md` section 8.2).
        let exists = self.root.as_ref().is_some_and(|root| {
            // arch-lint: allow(no-silent-result-drop)
            root.account_exists(&slot.name).unwrap_or(true)
        });
        if exists {
            slot.reserved.store(false, Ordering::SeqCst);
            return;
        }
        slot.stop();
        // The socket file goes before the number is free again.
        self.private.release(slot.number);
        self.slots().remove(&slot.name);
    }

    /// Give `name`, which has no place, the lowest free one. The caller holds `admission`; the
    /// map is not held while the socket is bound, so that a `lock` never waits for it
    /// (`TM-MEM-14`).
    fn create(&self, name: &str, reserved: bool) -> io::Result<Option<Arc<Slot>>> {
        let number = {
            let slots = self.slots();
            (0..PROFILES_MAX).find(|number| slots.values().all(|slot| slot.number != *number))
        };
        let Some(number) = number else {
            return Ok(None);
        };
        let (listener, path) = self.private.listen(number)?;
        let status = Status {
            phase: Phase::Starting,
            deaths: 0,
            doomed: false,
        };
        let slot = Arc::new(Slot {
            name: name.to_owned(),
            settings: self.config.of(name),
            listener,
            path,
            status: watch::Sender::new(status),
            wake: watch::Sender::new(0),
            stopping: AtomicBool::new(false),
            id: self.next_id.fetch_add(1, Ordering::Relaxed),
            number,
            reserved: AtomicBool::new(reserved),
            holds: AtomicUsize::new(0),
        });
        self.slots().insert(name.to_owned(), Arc::clone(&slot));
        Ok(Some(slot))
    }

    /// Send `SIGTERM` to every worker and start none again.
    pub fn stop(&self) {
        self.closed.store(true, Ordering::SeqCst);
        for slot in self.all() {
            slot.stop();
        }
    }
}
