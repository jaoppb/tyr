//! The listening socket, published under its path only once it accepts connections, and the check
//! of its path before it (`ipc-contract.md` section 8.1).
//!
//! `bind(2)` creates the socket file and `listen(2)` is a later call: a connection made between
//! them is refused, which a client reads as "no agent". So the socket is bound and listens under a
//! temporary name in the same directory, and is then renamed into place.

use std::collections::hash_map::RandomState;
use std::fs::{self, DirBuilder};
use std::hash::{BuildHasher, Hasher};
use std::io;
use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::sync::{Mutex, PoisonError};

use rustix::fs::{CWD, Mode, RenameFlags, renameat_with};
use thiserror::Error;

use crate::socket::{SafetyError, check_socket_dir, check_socket_file, socket_dir};

/// How many taken temporary names are tried before giving up.
const ATTEMPTS: u32 = 64;

/// The umask belongs to the process: two binds that overlap would restore it under each other.
static UMASK: Mutex<()> = Mutex::new(());

/// Why a socket path cannot be taken.
#[derive(Debug, Error)]
pub enum ClaimError {
    /// The socket location failed the safety check.
    #[error("unsafe socket location: {0}")]
    Unsafe(#[from] SafetyError),
    /// A live process already listens on the path.
    #[error("another process is already listening on {}", .0.display())]
    AlreadyListening(PathBuf),
    /// The directory or the file could not be set up.
    #[error("cannot set up the socket path: {0}")]
    Io(#[from] io::Error),
}

/// Make `path` ready for [`PendingSocket`]: create its directory (mode `0700`, last level only)
/// when it is missing, refuse an unsafe directory, remove a dead socket file and refuse a live
/// one.
///
/// The probe of the file is a blocking `connect`: an async caller runs this off the runtime.
///
/// # Errors
///
/// [`ClaimError`] when the location is unsafe, a live process owns the socket or setting up the
/// directory or the file fails.
pub fn claim_socket_path(path: &Path) -> Result<(), ClaimError> {
    ensure_socket_dir(socket_dir(path))?;
    match check_socket_file(path) {
        Ok(()) => match UnixStream::connect(path) {
            Ok(_) => Err(ClaimError::AlreadyListening(path.to_owned())),
            Err(e) if e.kind() == io::ErrorKind::ConnectionRefused => Ok(fs::remove_file(path)?),
            Err(e) => Err(e.into()),
        },
        Err(SafetyError::Missing(_)) => Ok(()),
        Err(other) => Err(other.into()),
    }
}

/// The socket a service manager passed to the agent is not the one it may serve. It carries no
/// path (`TM-LEAK-2`).
#[derive(Debug, Error, Clone, Copy, PartialEq, Eq)]
#[error("the socket passed to tyr-agent cannot be used")]
pub struct InheritedError;

/// Check the socket a service manager passed (`ipc-contract.md` section 8.1).
///
/// It must be a listening UNIX stream socket bound to `path`, in a directory that passes the directory
/// rule, its file a socket of this user with mode `0600`.
///
/// macOS has no call that says whether a socket listens (`SO_ACCEPTCONN` is not implemented), so
/// that one check is Linux only; `accept` fails on a socket that does not.
///
/// # Errors
///
/// [`InheritedError`] when any of it does not hold.
pub fn check_inherited(listener: &UnixListener, path: &Path) -> Result<(), InheritedError> {
    let ensure = |ok: bool| if ok { Ok(()) } else { Err(InheritedError) };
    let kind = rustix::net::sockopt::socket_type(listener).map_err(|_| InheritedError)?;
    ensure(kind == rustix::net::SocketType::STREAM)?;
    #[cfg(target_os = "linux")]
    ensure(rustix::net::sockopt::socket_acceptconn(listener).map_err(|_| InheritedError)?)?;
    // Fails for a socket of another family.
    let bound = listener.local_addr().map_err(|_| InheritedError)?;
    ensure(bound.as_pathname() == Some(path))?;
    check_socket_dir(socket_dir(path)).map_err(|_| InheritedError)?;
    check_socket_file(path).map_err(|_| InheritedError)?;
    let mode = fs::symlink_metadata(path)
        .map_err(|_| InheritedError)?
        .permissions()
        .mode();
    ensure(mode & 0o7777 == 0o600)
}

/// Create the socket directory (mode `0700`, last level only) when it is missing, and check it.
///
/// # Errors
///
/// [`ClaimError`] when it cannot be created or is unsafe.
pub fn ensure_socket_dir(dir: &Path) -> Result<(), ClaimError> {
    match check_socket_dir(dir) {
        Err(SafetyError::Missing(_)) => {
            DirBuilder::new().mode(0o700).create(dir)?;
            // The creation mode is reduced by the umask; make it exactly 0700 regardless.
            fs::set_permissions(dir, fs::Permissions::from_mode(0o700))?;
            Ok(check_socket_dir(dir)?)
        }
        other => Ok(other?),
    }
}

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
    /// Bind and listen under a temporary name beside `path`, with mode `0600` (`TM-SOCK-2`). The
    /// listener is a blocking one.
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
    use std::os::unix::fs::MetadataExt;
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

    #[test]
    fn the_path_appears_only_with_a_socket_that_accepts() {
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

    #[test]
    fn publish_replaces_nothing_and_leaves_no_temporary_file() {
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

    #[test]
    fn a_one_letter_name_is_never_bound_before_publish() {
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
    #[test]
    fn the_longest_path_that_binds_directly_still_binds() {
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

    fn inherited(dir: &Path) -> (UnixListener, PathBuf) {
        let path = dir.join("agent.sock");
        // As a service manager does: bound at the path itself, not renamed there.
        let listener = UnixListener::bind(&path).unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
        (listener, path)
    }

    #[test]
    fn a_passed_socket_of_the_computed_path_is_accepted() {
        let dir = scratch();
        let (listener, path) = inherited(&dir);
        assert_eq!(check_inherited(&listener, &path), Ok(()));
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn a_passed_socket_that_breaks_a_rule_is_refused() {
        let dir = scratch();
        let (listener, path) = inherited(&dir);
        assert_eq!(
            check_inherited(&listener, &path),
            Ok(()),
            "before anything is broken"
        );
        let other = dir.join("other.sock");
        assert_eq!(
            check_inherited(&listener, &other),
            Err(InheritedError),
            "path"
        );
        fs::set_permissions(&path, fs::Permissions::from_mode(0o660)).unwrap();
        assert_eq!(
            check_inherited(&listener, &path),
            Err(InheritedError),
            "mode"
        );
        fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
        fs::set_permissions(&dir, fs::Permissions::from_mode(0o750)).unwrap();
        assert_eq!(
            check_inherited(&listener, &path),
            Err(InheritedError),
            "directory"
        );
        fs::set_permissions(&dir, fs::Permissions::from_mode(0o700)).unwrap();
        fs::remove_file(&path).unwrap();
        assert_eq!(
            check_inherited(&listener, &path),
            Err(InheritedError),
            "no file"
        );
        fs::remove_dir_all(dir).unwrap();
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn a_passed_socket_that_does_not_listen_is_refused() {
        use rustix::net::{AddressFamily, SocketAddrUnix, SocketType, bind, socket};
        let dir = scratch();
        let path = dir.join("agent.sock");
        let fd = socket(AddressFamily::UNIX, SocketType::STREAM, None).unwrap();
        bind(&fd, &SocketAddrUnix::new(&path).unwrap()).unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
        assert_eq!(
            check_inherited(&UnixListener::from(fd), &path),
            Err(InheritedError)
        );
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn a_missing_directory_is_created_0700() {
        let parent = scratch();
        let path = parent.join("tyr").join("agent.sock");

        claim_socket_path(&path).unwrap();

        let mode = fs::metadata(socket_dir(&path)).unwrap().mode();
        assert_eq!(mode & 0o7777, 0o700);
        assert!(!path.exists());
        fs::remove_dir_all(parent).unwrap();
    }

    #[test]
    fn an_unsafe_directory_is_refused() {
        let dir = scratch();
        fs::set_permissions(&dir, fs::Permissions::from_mode(0o755)).unwrap();
        assert!(matches!(
            claim_socket_path(&dir.join("agent.sock")),
            Err(ClaimError::Unsafe(SafetyError::BadMode { .. }))
        ));
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn a_dead_socket_file_is_removed_and_a_live_one_refused() {
        let dir = scratch();
        let path = dir.join("agent.sock");
        let live = UnixListener::bind(&path).unwrap();
        assert!(matches!(
            claim_socket_path(&path),
            Err(ClaimError::AlreadyListening(_))
        ));
        assert!(path.exists());

        drop(live);
        claim_socket_path(&path).unwrap();
        assert!(!path.exists());

        fs::write(&path, b"not a socket").unwrap();
        assert!(matches!(
            claim_socket_path(&path),
            Err(ClaimError::Unsafe(SafetyError::NotSocket(_)))
        ));
        fs::remove_dir_all(dir).unwrap();
    }
}
