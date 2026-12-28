//! The private directory `<socket file name>.d/` beside the public socket, its sockets and the
//! `kdf` file (`ipc-contract.md` sections 8.2 and 11.2).

use std::fs::{self, DirBuilder, File, OpenOptions, Permissions};
use std::io;
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt, PermissionsExt};
use std::os::unix::net::{SocketAddr, UnixListener};
use std::path::{Path, PathBuf};

use tyr_ipc::{PendingSocket, check_socket_dir};

use crate::StartError;

/// The most profiles, and so private sockets (`ipc-contract.md` section 11.6).
pub const PROFILES_MAX: u8 = 8;

const KDF: &str = "kdf";

/// The private directory of one supervisor.
pub struct PrivateDir {
    path: PathBuf,
}

impl PrivateDir {
    /// The directory beside `socket`; refused when a socket in it would not fit a socket address.
    pub fn beside(socket: &Path) -> Result<Self, StartError> {
        let mut name = socket
            .file_name()
            .ok_or_else(|| io::Error::from(io::ErrorKind::InvalidInput))?
            .to_owned();
        name.push(".d");
        let path = socket.with_file_name(name);
        SocketAddr::from_pathname(path.join("0")).map_err(|_| StartError::PathTooLong)?;
        Ok(Self { path })
    }

    fn socket(&self, number: u8) -> PathBuf {
        self.path.join(number.to_string())
    }

    /// Create the directory `0700`, remove the stale sockets (`TM-SOCK-5`) and create `kdf` `0600`.
    pub fn prepare(&self) -> io::Result<()> {
        match DirBuilder::new().mode(0o700).create(&self.path) {
            // The creation mode is reduced by the umask; make it exactly 0700.
            Ok(()) => fs::set_permissions(&self.path, Permissions::from_mode(0o700))?,
            Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {}
            Err(error) => return Err(error),
        }
        check_socket_dir(&self.path).map_err(io::Error::other)?;
        for number in 0..PROFILES_MAX {
            remove_file(&self.socket(number))?;
        }
        let kdf = self.path.join(KDF);
        remove_file(&kdf)?;
        let file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&kdf)?;
        file.set_permissions(Permissions::from_mode(0o600))
    }

    /// Bind and listen on the socket of `number`, mode `0600`.
    pub fn listen(&self, number: u8) -> io::Result<(UnixListener, PathBuf)> {
        let path = self.socket(number);
        let listener = PendingSocket::listen(&path).and_then(PendingSocket::publish)?;
        Ok((listener, path))
    }

    /// Remove the socket of a place that was given back.
    pub fn release(&self, number: u8) {
        remove(&self.socket(number));
    }

    /// An open description of `kdf`, for one start of one worker.
    pub fn kdf(&self) -> io::Result<File> {
        File::open(self.path.join(KDF))
    }

    /// Remove the files and the directory.
    pub fn remove(&self) {
        for number in 0..PROFILES_MAX {
            remove(&self.socket(number));
        }
        remove(&self.path.join(KDF));
        // A directory with something else in it stays.
        // Logging is the handling: there is no caller to report to.
        // arch-lint: allow(no-error-swallowing)
        if let Err(error) = fs::remove_dir(&self.path) {
            tracing::debug!(%error, "the private directory stays");
        }
    }
}

fn remove_file(path: &Path) -> io::Result<()> {
    match fs::remove_file(path) {
        Err(error) if error.kind() != io::ErrorKind::NotFound => Err(error),
        _ => Ok(()),
    }
}

/// Remove one of the supervisor's files at exit.
pub fn remove(path: &Path) {
    // Best-effort cleanup; there is no caller left to report to.
    // arch-lint: allow(no-error-swallowing)
    if let Err(error) = remove_file(path) {
        tracing::warn!(%error, "cannot remove a socket file");
    }
}
