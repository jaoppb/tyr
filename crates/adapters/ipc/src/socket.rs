//! The socket path rule and the safety checks that both processes apply.
//!
//! Path rule: `ipc-contract.md` section 3. Safety: `TM-SOCK-1`, `TM-SOCK-5`, `TM-SOCK-6`,
//! `TM-SOCK-9` in `threat-model.md`. The socket path and its directory are PUBLIC data.

use std::ffi::OsString;
use std::fs;
use std::io;
use std::os::unix::fs::{FileTypeExt, MetadataExt};
use std::path::{Path, PathBuf};

use thiserror::Error;

/// Why a socket directory or file cannot be trusted.
#[derive(Debug, Error)]
pub enum SafetyError {
    /// The path does not exist.
    #[error("{} does not exist", .0.display())]
    Missing(PathBuf),
    /// The path is not a real directory.
    #[error("{} is not a real directory (a symbolic link or another file type)", .0.display())]
    NotDirectory(PathBuf),
    /// Another user owns the path.
    #[error("{} is not owned by the current user", .0.display())]
    NotOwned(PathBuf),
    /// The directory mode is not exactly 0700.
    #[error("{} has mode {mode:04o}, expected 0700", path.display())]
    BadMode {
        /// The directory.
        path: PathBuf,
        /// Its mode bits.
        mode: u32,
    },
    /// The path is not a socket.
    #[error("{} is not a socket", .0.display())]
    NotSocket(PathBuf),
    /// The path could not be inspected.
    #[error("cannot inspect {}: {source}", path.display())]
    Io {
        /// The path.
        path: PathBuf,
        /// The underlying error.
        source: io::Error,
    },
}

/// The effective user id of this process.
#[must_use]
pub fn current_uid() -> u32 {
    rustix::process::geteuid().as_raw()
}

/// Apply the path rule to already-read inputs. An empty value counts as unset.
///
/// 1. `TYR_AGENT_SOCK`, used as the full path.
/// 2. `$XDG_RUNTIME_DIR/tyr/agent.sock`.
/// 3. `$HOME/Library/Application Support/tyr/agent.sock`, when `macos_home` is given: the caller
///    gives it on macOS only.
/// 4. `<temp_dir>/tyr-<uid>/agent.sock`.
#[must_use]
pub fn resolve_socket_path(
    override_path: Option<OsString>,
    xdg_runtime_dir: Option<OsString>,
    macos_home: Option<OsString>,
    temp_dir: &Path,
    uid: u32,
) -> PathBuf {
    if let Some(path) = override_path.filter(|v| !v.is_empty()) {
        return PathBuf::from(path);
    }
    if let Some(dir) = xdg_runtime_dir.filter(|v| !v.is_empty()) {
        return PathBuf::from(dir).join("tyr").join("agent.sock");
    }
    if let Some(home) = macos_home.filter(|v| !v.is_empty()) {
        return PathBuf::from(home)
            .join("Library/Application Support/tyr")
            .join("agent.sock");
    }
    temp_dir.join(format!("tyr-{uid}")).join("agent.sock")
}

/// The socket path for this process, read from the environment.
#[must_use]
pub fn socket_path_from_env() -> PathBuf {
    resolve_socket_path(
        std::env::var_os("TYR_AGENT_SOCK"),
        std::env::var_os("XDG_RUNTIME_DIR"),
        std::env::var_os("HOME").filter(|_| cfg!(target_os = "macos")),
        &std::env::temp_dir(),
        current_uid(),
    )
}

/// The directory a socket path lives in (`.` for a bare file name).
#[must_use]
pub fn socket_dir(socket: &Path) -> &Path {
    match socket.parent() {
        Some(parent) if !parent.as_os_str().is_empty() => parent,
        _ => Path::new("."),
    }
}

fn inspect(path: &Path) -> Result<fs::Metadata, SafetyError> {
    fs::symlink_metadata(path).map_err(|source| {
        if source.kind() == io::ErrorKind::NotFound {
            SafetyError::Missing(path.to_owned())
        } else {
            SafetyError::Io {
                path: path.to_owned(),
                source,
            }
        }
    })
}

/// The directory rule: a real directory (not a symbolic link), owned by the current user, mode
/// exactly `0700`.
///
/// # Errors
///
/// Returns the [`SafetyError`] naming the first rule the directory breaks.
pub fn check_socket_dir(dir: &Path) -> Result<(), SafetyError> {
    let meta = inspect(dir)?;
    if !meta.file_type().is_dir() {
        return Err(SafetyError::NotDirectory(dir.to_owned()));
    }
    if meta.uid() != current_uid() {
        return Err(SafetyError::NotOwned(dir.to_owned()));
    }
    let mode = meta.mode() & 0o7777;
    if mode != 0o700 {
        return Err(SafetyError::BadMode {
            path: dir.to_owned(),
            mode,
        });
    }
    Ok(())
}

/// The socket file rule: a socket (not a symbolic link) owned by the current user.
///
/// # Errors
///
/// Returns the [`SafetyError`] naming the first rule the file breaks.
pub fn check_socket_file(path: &Path) -> Result<(), SafetyError> {
    let meta = inspect(path)?;
    if !meta.file_type().is_socket() {
        return Err(SafetyError::NotSocket(path.to_owned()));
    }
    if meta.uid() != current_uid() {
        return Err(SafetyError::NotOwned(path.to_owned()));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::{DirBuilderExt, PermissionsExt, symlink};
    use std::sync::atomic::{AtomicU32, Ordering};

    fn scratch() -> PathBuf {
        static N: AtomicU32 = AtomicU32::new(0);
        let dir = std::env::temp_dir().join(format!(
            "tyr-ipc-{}-{}",
            std::process::id(),
            N.fetch_add(1, Ordering::Relaxed)
        ));
        fs::DirBuilder::new().mode(0o700).create(&dir).unwrap();
        // The umask is process-wide and another test may be binding; set the mode explicitly.
        fs::set_permissions(&dir, fs::Permissions::from_mode(0o700)).unwrap();
        dir
    }

    // Mirrors the `Option<OsString>` an environment lookup yields.
    #[allow(clippy::unnecessary_wraps)]
    fn os(s: &str) -> Option<OsString> {
        Some(OsString::from(s))
    }

    #[test]
    fn the_override_wins() {
        let path = resolve_socket_path(
            os("/x/s.sock"),
            os("/run/user/1"),
            os("/Users/u"),
            Path::new("/tmp"),
            7,
        );
        assert_eq!(path, Path::new("/x/s.sock"));
    }

    #[test]
    fn xdg_runtime_dir_is_second() {
        let path = resolve_socket_path(
            None,
            os("/run/user/1"),
            os("/Users/u"),
            Path::new("/tmp"),
            7,
        );
        assert_eq!(path, Path::new("/run/user/1/tyr/agent.sock"));
    }

    #[test]
    fn the_temp_dir_is_the_fallback_and_empty_counts_as_unset() {
        let path = resolve_socket_path(os(""), os(""), os(""), Path::new("/tmp"), 7);
        assert_eq!(path, Path::new("/tmp/tyr-7/agent.sock"));
    }

    #[test]
    fn a_macos_home_names_a_path_that_stays() {
        let path = resolve_socket_path(None, None, os("/Users/u"), Path::new("/tmp"), 7);
        assert_eq!(
            path,
            Path::new("/Users/u/Library/Application Support/tyr/agent.sock")
        );
    }

    /// `sun_path` holds 104 bytes on macOS, the terminator included; a private socket adds `.d/N`.
    #[test]
    fn the_macos_path_and_its_private_sockets_fit_sun_path() {
        let home = format!("/Users/{}", "u".repeat(32));
        let path = resolve_socket_path(None, None, os(&home), Path::new("/tmp"), 7);
        assert!(
            path.as_os_str().len() + ".d/7".len() < 104,
            "{}",
            path.display()
        );
    }

    #[test]
    fn a_private_directory_passes() {
        let dir = scratch();
        check_socket_dir(&dir).unwrap();
        fs::remove_dir(dir).unwrap();
    }

    #[test]
    fn a_looser_mode_is_refused() {
        let dir = scratch();
        fs::set_permissions(&dir, fs::Permissions::from_mode(0o750)).unwrap();
        assert!(matches!(
            check_socket_dir(&dir),
            Err(SafetyError::BadMode { mode: 0o750, .. })
        ));
        fs::remove_dir(dir).unwrap();
    }

    #[test]
    fn a_symbolic_link_is_refused() {
        let dir = scratch();
        let link = dir.join("link");
        symlink(&dir, &link).unwrap();
        assert!(matches!(
            check_socket_dir(&link),
            Err(SafetyError::NotDirectory(_))
        ));
        fs::remove_file(link).unwrap();
        fs::remove_dir(dir).unwrap();
    }

    #[test]
    fn a_missing_directory_is_reported_as_missing() {
        let dir = scratch();
        assert!(matches!(
            check_socket_dir(&dir.join("none")),
            Err(SafetyError::Missing(_))
        ));
        fs::remove_dir(dir).unwrap();
    }

    #[test]
    fn a_regular_file_is_not_a_socket() {
        let dir = scratch();
        let file = dir.join("agent.sock");
        fs::write(&file, b"").unwrap();
        assert!(matches!(
            check_socket_file(&file),
            Err(SafetyError::NotSocket(_))
        ));
        fs::remove_file(file).unwrap();
        fs::remove_dir(dir).unwrap();
    }

    #[test]
    fn a_socket_owned_by_the_user_passes() {
        let dir = scratch();
        let path = dir.join("agent.sock");
        let _listener = std::os::unix::net::UnixListener::bind(&path).unwrap();
        check_socket_file(&path).unwrap();
        fs::remove_file(path).unwrap();
        fs::remove_dir(dir).unwrap();
    }
}
