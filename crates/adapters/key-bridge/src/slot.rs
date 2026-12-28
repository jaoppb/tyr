//! The slot and the turn at the key derivation.

use std::fs::File;
use std::io;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::Instant;

use tyr_keyring::{Keyring, Status, VerifiedUserKey};

/// One key derivation at a time for the whole agent (`ipc-contract.md` section 8): every slot
/// shares the same turn. Across the processes of the workers it is the `flock` on a file.
#[derive(Debug, Default)]
pub struct KdfTurn {
    /// Among the threads of this process: a `flock` does not exclude a second holder of the same
    /// open file.
    threads: Mutex<()>,
    processes: Option<File>,
}

/// Holding the turn. Dropping it lets the next derivation start.
#[derive(Debug)]
pub struct Turn<'a> {
    processes: Option<&'a File>,
    /// Released after the `flock`, since the fields drop after `drop`.
    _threads: MutexGuard<'a, ()>,
}

impl Drop for Turn<'_> {
    fn drop(&mut self) {
        if let Some(file) = self.processes {
            // Nothing to do when it fails: the kernel releases it with the process.
            // arch-lint: allow(no-silent-result-drop)
            file.unlock().ok();
        }
    }
}

impl KdfTurn {
    /// A new turn, free, within this process.
    #[must_use]
    pub fn new() -> Arc<Self> {
        Arc::new(Self::default())
    }

    /// A turn shared with every process that holds its own open description of the same file.
    #[must_use]
    pub fn shared(file: File) -> Arc<Self> {
        Arc::new(Self {
            threads: Mutex::new(()),
            processes: Some(file),
        })
    }

    /// Wait for the turn. Blocks: call it from a blocking thread.
    ///
    /// # Errors
    ///
    /// When the file cannot be locked: no derivation may run then.
    pub fn take(&self) -> io::Result<Turn<'_>> {
        // A derivation that panicked left nothing behind to protect.
        let threads = match self.threads.lock() {
            Ok(guard) => guard,
            Err(poisoned) => poisoned.into_inner(),
        };
        let processes = self.processes.as_ref();
        if let Some(file) = processes {
            file.lock()?;
        }
        Ok(Turn {
            processes,
            _threads: threads,
        })
    }
}

/// A slot on its own: it stays where it is while any reference to it lives, so that the memory
/// that holds the key can be protected once (`TM-MEM-9`, `TM-MEM-10`).
pub type SlotRef = Arc<KeySlot>;

/// The resident slot of one profile: the keyring, and whether the agent is stopping.
///
/// The slot's address does not change while it lives, so that the memory that holds the key can
/// be protected once (`TM-MEM-9`, `TM-MEM-10`).
#[derive(Debug)]
pub struct KeySlot {
    keyring: Mutex<Keyring>,
    stopped: AtomicBool,
}

impl KeySlot {
    /// A slot that holds `keyring`.
    #[must_use]
    #[allow(
        clippy::new_ret_no_self,
        reason = "a slot is only reached through its reference"
    )]
    pub fn new(keyring: Keyring) -> SlotRef {
        Arc::new(Self {
            keyring: Mutex::new(keyring),
            stopped: AtomicBool::new(false),
        })
    }

    /// Run `use_keyring` with the keyring locked. Never held across an `.await` or a KDF.
    pub fn with<R>(&self, use_keyring: impl FnOnce(&mut Keyring) -> R) -> R {
        // A poisoned lock only means another thread panicked; the keyring itself stays valid.
        let mut guard = match self.keyring.lock() {
            Ok(guard) => guard,
            Err(poisoned) => poisoned.into_inner(),
        };
        use_keyring(&mut guard)
    }

    /// Drop the key.
    pub fn lock(&self) {
        self.with(Keyring::lock);
    }

    /// The lock state and the idle timeout, after the idle deadline was applied.
    pub fn status(&self) -> Status {
        self.with(Keyring::report_status)
    }

    /// When the key is dropped if nothing uses it, or `None` while locked.
    pub fn deadline(&self) -> Option<Instant> {
        self.with(|keyring| keyring.deadline())
    }

    /// Lock when the deadline has passed. Returns whether it locked.
    pub fn expire_if_due(&self) -> bool {
        self.with(Keyring::expire_if_due)
    }

    /// Whether the slot holds the user key, without reading the clock or applying the deadline.
    pub fn holds_key(&self) -> bool {
        self.with(|keyring| keyring.holds_key())
    }

    /// Hold `key`, unless the slot was stopped, in which case it is dropped (and so wiped) and
    /// `false` is returned.
    pub fn install(&self, key: VerifiedUserKey) -> bool {
        self.with(|keyring| {
            if self.is_stopped() {
                return false;
            }
            keyring.unlock(key);
            true
        })
    }

    /// Lock for good: the agent is shutting down (`TM-MEM-5`). A derivation that finishes later
    /// finds the slot stopped and its key is dropped instead of held.
    pub fn stop(&self) {
        self.with(|keyring| {
            self.stopped.store(true, Ordering::SeqCst);
            keyring.lock();
        });
    }

    /// Whether [`KeySlot::stop`] was called.
    pub fn is_stopped(&self) -> bool {
        self.stopped.load(Ordering::SeqCst)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The one slot of a worker stays under one page, so it touches at most two
    /// (`threat-model.md` section 4).
    #[test]
    fn a_slot_is_smaller_than_a_page() {
        assert!(size_of::<KeySlot>() < 4096, "{}", size_of::<KeySlot>());
    }
}
