//! The profile table: for each profile its number, its listening private socket and the state of
//! its worker.

use std::collections::BTreeMap;
use std::io;
use std::os::unix::net::UnixListener;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use tokio::sync::watch;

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
    pub stopping: AtomicBool,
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
}

/// Every profile the supervisor holds.
pub struct Table {
    pub private: PrivateDir,
    pub config: Config,
    slots: Mutex<BTreeMap<String, Arc<Slot>>>,
}

impl Table {
    pub const fn new(private: PrivateDir, config: Config) -> Self {
        Self {
            private,
            config,
            slots: Mutex::new(BTreeMap::new()),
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

    /// Give `name` a number and its listener. `None` when it has them already, or none is left.
    /// Only one caller adds at a time; the map is not held while the socket is bound, so that a
    /// `lock` never waits for it (`TM-MEM-14`).
    pub fn add(&self, name: &str) -> io::Result<Option<Arc<Slot>>> {
        let (held, count) = {
            let slots = self.slots();
            (slots.contains_key(name), slots.len())
        };
        let number = u8::try_from(count)
            // More profiles than a number holds is more than the cap.
            // arch-lint: allow(no-silent-result-drop)
            .ok()
            .filter(|number| *number < PROFILES_MAX);
        let (false, Some(number)) = (held, number) else {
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
        });
        self.slots().insert(name.to_owned(), Arc::clone(&slot));
        Ok(Some(slot))
    }

    /// Send `SIGTERM` to every worker and start none again.
    pub fn stop(&self) {
        for slot in self.all() {
            slot.stopping.store(true, Ordering::SeqCst);
            if let Phase::Running(process) = &slot.status.borrow().phase {
                process.terminate();
            }
        }
    }
}
