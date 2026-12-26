//! The listening socket, published under its path only once it accepts connections.
//!
//! `bind(2)` creates the socket file and `listen(2)` is a later call: a connection made between
//! them is refused, which a client reads as "no agent". So the socket is bound and listens under a
//! temporary name in the same directory, and is then renamed into place (`ipc-contract.md`
//! section 8.1).

use std::collections::hash_map::RandomState;
use std::fs;
use std::hash::{BuildHasher, Hasher};
use std::io;
use std::path::{Path, PathBuf};
use std::sync::{Mutex, PoisonError};

use rustix::fs::{CWD, Mode, RenameFlags, renameat_with};
use tokio::net::UnixListener;

/// How many taken temporary names are tried before giving up.
const ATTEMPTS: u32 = 64;

/// The umask belongs to the process: two binds that overlap would restore it under each other.
static UMASK: Mutex<()> = Mutex::new(());

/// A socket that already listens, but not yet under its path. [`PendingSocket::publish`] is the
/// only way to get the listener; dropping it removes the temporary file.
pub struct PendingSocket {
    listener: UnixListener,
    temporary: TemporaryFile,
    path: PathBuf,
}

/// A file that is removed on drop unless it was renamed away.
struct TemporaryFile(Option<PathBuf>);

impl Drop for TemporaryFile {
    fn drop(&mut self) {
        let Some(path) = self.0.take() else { return };
        // The error that made the start fail is the one to report.
        // arch-lint: allow(no-error-swallowing)
        if let Err(error) = fs::remove_file(&path) {
            tracing::warn!(%error, "cannot remove the temporary socket file");
        }
    }
}

impl PendingSocket {
    /// Bind and listen under a temporary name beside `path`, with mode `0600` (`TM-SOCK-2`).
    /// Needs a tokio runtime.
    ///
    /// # Errors
    ///
    /// When `path` names no file or the socket cannot be bound.
    pub fn listen(path: &Path) -> io::Result<Self> {
        let name = path
            .file_name()
            .ok_or_else(|| io::Error::from(io::ErrorKind::InvalidInput))?;
        let mut taken = io::Error::from(io::ErrorKind::AddrInUse);
        for _ in 0..ATTEMPTS {
            // As long as the real name, so it fits `sun_path` exactly when the real path does.
            let other = random_name(name.len());
            if name == other.as_str() {
                continue;
            }
            let temporary = path.with_file_name(other);
            match bind_private(&temporary) {
                Ok(listener) => {
                    return Ok(Self {
                        listener,
                        temporary: TemporaryFile(Some(temporary)),
                        path: path.to_owned(),
                    });
                }
                Err(error) if error.kind() == io::ErrorKind::AddrInUse => taken = error,
                Err(error) => return Err(error),
            }
        }
        Err(taken)
    }

    /// Give the socket its path. Nothing that is already there is replaced.
    ///
    /// # Errors
    ///
    /// When `path` exists, or the filesystem cannot rename without replacing.
    pub fn publish(mut self) -> io::Result<UnixListener> {
        if let Some(temporary) = &self.temporary.0 {
            renameat_with(CWD, temporary, CWD, &self.path, RenameFlags::NOREPLACE)?;
            self.temporary.0 = None;
        }
        Ok(self.listener)
    }
}

/// Bind and listen at `path` with a socket file of mode `0600`.
fn bind_private(path: &Path) -> io::Result<UnixListener> {
    // Nothing is guarded but the umask, which a panic leaves as it was.
    // arch-lint: allow(no-silent-result-drop)
    let _guard = UMASK.lock().unwrap_or_else(PoisonError::into_inner);
    // A socket file is created with mode 0777 minus the umask, so umask 0177 makes it 0600 from
    // the moment it exists.
    let previous = rustix::process::umask(Mode::from_raw_mode(0o177));
    let bound = UnixListener::bind(path);
    rustix::process::umask(previous);
    bound
}

/// `length` random characters that are valid in a file name.
fn random_name(length: usize) -> String {
    const ALPHABET: &[u8; 36] = b"abcdefghijklmnopqrstuvwxyz0123456789";
    let seed = RandomState::new();
    (0..length)
        .map(|index| {
            let mut hasher = seed.build_hasher();
            hasher.write_usize(index);
            let [byte, ..] = hasher.finish().to_le_bytes();
            char::from(ALPHABET[usize::from(byte) % ALPHABET.len()])
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::{DirBuilderExt, MetadataExt, PermissionsExt};
    use std::os::unix::net::UnixStream;
    use std::sync::atomic::{AtomicU32, Ordering};

    fn scratch() -> PathBuf {
        static N: AtomicU32 = AtomicU32::new(0);
        let dir = std::env::temp_dir().join(format!(
            "tyr-listener-{}-{}",
            std::process::id(),
            N.fetch_add(1, Ordering::Relaxed)
        ));
        fs::DirBuilder::new().mode(0o700).create(&dir).unwrap();
        // The umask is process-wide and another test may be binding; set the mode explicitly.
        fs::set_permissions(&dir, fs::Permissions::from_mode(0o700)).unwrap();
        dir
    }

    fn files(dir: &Path) -> Vec<PathBuf> {
        fs::read_dir(dir)
            .unwrap()
            .map(|entry| entry.unwrap().path())
            .collect()
    }

    #[tokio::test]
    async fn the_path_appears_only_with_a_socket_that_accepts() {
        let dir = scratch();
        let path = dir.join("agent.sock");

        let pending = PendingSocket::listen(&path).unwrap();
        assert!(!path.exists(), "nothing to connect to before publish");
        let _listener = pending.publish().unwrap();

        UnixStream::connect(&path).expect("connects as soon as the file exists");
        assert_eq!(fs::symlink_metadata(&path).unwrap().mode() & 0o7777, 0o600);
        assert_eq!(files(&dir), std::slice::from_ref(&path));
        fs::remove_dir_all(dir).unwrap();
    }

    #[tokio::test]
    async fn publish_replaces_nothing_and_leaves_no_temporary_file() {
        let dir = scratch();
        let path = dir.join("agent.sock");
        let pending = PendingSocket::listen(&path).unwrap();
        fs::write(&path, b"someone else").unwrap();

        let error = pending.publish().unwrap_err();

        assert_eq!(error.kind(), io::ErrorKind::AlreadyExists);
        assert_eq!(fs::read(&path).unwrap(), b"someone else");
        assert_eq!(files(&dir), std::slice::from_ref(&path));
        fs::remove_dir_all(dir).unwrap();
    }

    #[tokio::test]
    async fn a_one_letter_name_is_never_bound_before_publish() {
        let dir = scratch();
        let path = dir.join("a");
        for _ in 0..200 {
            let pending = PendingSocket::listen(&path).unwrap();
            assert!(!path.exists());
            drop(pending);
        }
        assert_eq!(files(&dir), [] as [PathBuf; 0]);
        fs::remove_dir_all(dir).unwrap();
    }

    /// The temporary name must not decide which paths fit `sun_path`.
    #[tokio::test]
    async fn the_longest_path_that_binds_directly_still_binds() {
        let dir = scratch();
        let mut length = 1;
        let longest = loop {
            let next = dir.join("s".repeat(length + 1));
            match std::os::unix::net::UnixListener::bind(&next) {
                Ok(_) => fs::remove_file(next).unwrap(),
                Err(_) => break dir.join("s".repeat(length)),
            }
            length += 1;
        };

        let _listener = PendingSocket::listen(&longest).unwrap().publish().unwrap();
        UnixStream::connect(&longest).unwrap();

        let too_long = dir.join("s".repeat(length + 1));
        assert!(PendingSocket::listen(&too_long).is_err());
        fs::remove_dir_all(dir).unwrap();
    }
}
