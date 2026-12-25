//! The state lock of `local-state.md` section 6 (`TM-DISK-11`): an exclusive advisory `flock` on
//! the `lock` file of the state directory.

use std::os::fd::OwnedFd;
use std::time::{Duration, Instant};

use rustix::fs::{FlockOperation, Mode, OFlags};
use rustix::io::Errno;
use tyr_identity::{LockError, StateError, StateLock};

use crate::{StateDir, check_entry, kind_of};

/// The name of the lock file.
const LOCK: &str = "lock";

/// How long a waiting process sleeps between two attempts.
const POLL: Duration = Duration::from_millis(20);

/// The longest any command waits for the lock: 45 seconds, past the 30 of a request to the server.
pub const LOCK_WAIT: Duration = Duration::from_secs(45);

/// The state lock held. The kernel releases it when this is dropped, or when the process dies.
#[derive(Debug)]
pub struct StateGuard {
    _file: OwnedFd,
}

/// A [`StateDir`] with the bound of the wait: the [`StateLock`] adapter.
#[derive(Debug, Clone)]
pub struct StateLocker {
    state: StateDir,
    wait: Duration,
}

impl StateLocker {
    /// The lock of `state`, waiting at most `wait` ([`LOCK_WAIT`] in production).
    #[must_use]
    pub const fn new(state: StateDir, wait: Duration) -> Self {
        Self { state, wait }
    }
}

impl StateLock for StateLocker {
    type Guard = StateGuard;

    fn acquire(&self) -> Result<StateGuard, LockError> {
        self.state.lock(self.wait)
    }
}

impl StateDir {
    /// Take the state lock, waiting at most `wait`. The directory is created `0700` and the
    /// `lock` file `0600` when they are absent; the file is opened without following a symbolic
    /// link and checked as every state file. Nothing is printed while waiting.
    ///
    /// # Errors
    ///
    /// [`LockError::Busy`] when the bound passes; [`LockError::State`] when the directory or the
    /// file is unsafe or cannot be used.
    pub fn lock(&self, wait: Duration) -> Result<StateGuard, LockError> {
        let dir = self.open_or_create_root()?;
        let flags = OFlags::RDONLY | OFlags::CREATE | OFlags::NOFOLLOW | OFlags::CLOEXEC;
        let fd = match rustix::fs::openat(&dir, LOCK, flags, Mode::from_raw_mode(0o600)) {
            Ok(fd) => fd,
            Err(Errno::LOOP) => {
                tracing::debug!("the lock file is a symbolic link");
                return Err(StateError::Unsafe.into());
            }
            Err(_) => return Err(StateError::Io.into()),
        };
        let stat = rustix::fs::fstat(&fd).map_err(|_| StateError::Io)?;
        check_entry(
            kind_of(stat.st_mode),
            stat.st_uid,
            stat.st_mode,
            rustix::process::geteuid().as_raw(),
        )
        .inspect_err(|_| tracing::debug!("the lock file is unsafe"))?;
        let deadline = Instant::now() + wait;
        loop {
            match rustix::fs::flock(&fd, FlockOperation::NonBlockingLockExclusive) {
                Ok(()) => return Ok(StateGuard { _file: fd }),
                Err(Errno::WOULDBLOCK) => {
                    if Instant::now() >= deadline {
                        return Err(LockError::Busy);
                    }
                    std::thread::sleep(POLL);
                }
                Err(Errno::INTR) => {}
                Err(_) => return Err(StateError::Io.into()),
            }
        }
    }
}
