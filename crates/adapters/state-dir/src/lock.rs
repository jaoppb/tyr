//! The state lock of `local-state.md` section 6 (`TM-DISK-11`): an exclusive advisory `flock` on
//! the `lock` file of the state directory.

use std::os::fd::OwnedFd;
use std::time::{Duration, Instant};

use rustix::fs::{FlockOperation, Mode, OFlags};
use rustix::io::Errno;

use crate::{Error, StateRoot, check_entry, kind_of};

/// The name of the lock file.
const LOCK: &str = "lock";

/// How long a waiting process sleeps between two attempts.
const POLL: Duration = Duration::from_millis(20);

/// The state lock held. The kernel releases it when this is dropped, or when the process dies.
#[derive(Debug)]
pub struct StateGuard {
    _file: OwnedFd,
}

impl StateRoot {
    /// Take the state lock, waiting at most `wait`. The directory is created `0700` and the
    /// `lock` file `0600` when they are absent; the file is opened without following a symbolic
    /// link and checked as every state file. Nothing is printed while waiting.
    ///
    /// # Errors
    ///
    /// [`Error::Busy`] when the bound passes; another [`Error`] when the directory or the file is
    /// unsafe or cannot be used.
    pub fn lock(&self, wait: Duration) -> Result<StateGuard, Error> {
        let dir = self.open_or_create_root()?;
        let flags = OFlags::RDONLY | OFlags::CREATE | OFlags::NOFOLLOW | OFlags::CLOEXEC;
        let fd = match rustix::fs::openat(&dir, LOCK, flags, Mode::from_raw_mode(0o600)) {
            Ok(fd) => fd,
            Err(Errno::LOOP) => {
                tracing::debug!("the lock file is a symbolic link");
                return Err(Error::Unsafe);
            }
            Err(_) => return Err(Error::Io),
        };
        let stat = rustix::fs::fstat(&fd).map_err(|_| Error::Io)?;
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
                        return Err(Error::Busy);
                    }
                    std::thread::sleep(POLL);
                }
                Err(Errno::INTR) => {}
                Err(_) => return Err(Error::Io),
            }
        }
    }
}
