//! The path of the file and its checked read (`TM-DISK-10`, `cli-surface.md` section 13.3).
//!
//! Reading follows symbolic links and checks the target. The path is PRIVATE: errors carry none,
//! and it is logged at debug level only (`TM-LEAK-2`).

mod check;

use std::ffi::OsStr;
use std::fs::File;
use std::io::Read;
use std::os::fd::OwnedFd;
use std::path::{Path, PathBuf};

use rustix::fs::{FileType, Mode, OFlags};
use rustix::io::Errno;
use toml_edit::DocumentMut;

pub use check::{EntryKind, holder_readable, readable, writable};

/// The most the file may hold.
pub const MAX_FILE_LEN: usize = 64 * 1024;

const FILE: &str = "config.toml";

/// Why the configuration could not be used. No variant carries a path or a value.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum FileError {
    /// Ownership, permissions or the kind of an entry fail `TM-DISK-10`, or a write was refused.
    #[error("the configuration file or its directory is unsafe")]
    Unsafe,
    /// The file is not valid, or no location is usable.
    #[error("the configuration file is not valid")]
    Invalid,
    /// An I/O failure other than the above.
    #[error("the configuration file could not be read or written")]
    Io,
}

/// The path of the file for the given `XDG_CONFIG_HOME` and `HOME`, or `None` when neither is
/// usable. An empty or relative value counts as unset.
#[must_use]
pub fn resolve_path(xdg_config_home: Option<&OsStr>, home: Option<&OsStr>) -> Option<PathBuf> {
    let usable = |value: Option<&OsStr>| {
        value
            .filter(|v| !v.is_empty() && Path::new(v).is_absolute())
            .map(PathBuf::from)
    };
    usable(xdg_config_home)
        .map(|base| base.join("tyr").join(FILE))
        .or_else(|| usable(home).map(|base| base.join(".config").join("tyr").join(FILE)))
}

/// The path the environment names.
///
/// # Errors
///
/// [`FileError::Invalid`] when neither `XDG_CONFIG_HOME` nor `HOME` is usable.
pub fn path_from_env() -> Result<PathBuf, FileError> {
    resolve_path(
        std::env::var_os("XDG_CONFIG_HOME").as_deref(),
        std::env::var_os("HOME").as_deref(),
    )
    .ok_or(FileError::Invalid)
}

/// The effective user of this process.
#[must_use]
pub fn user() -> u32 {
    rustix::process::geteuid().as_raw()
}

/// The kind of an entry with this `st_mode`.
#[must_use]
pub const fn kind_of(mode: rustix::fs::RawMode) -> EntryKind {
    match FileType::from_raw_mode(mode) {
        FileType::Directory => EntryKind::Directory,
        FileType::RegularFile => EntryKind::File,
        _ => EntryKind::Other,
    }
}

/// Open the directory of `path` (following symbolic links when `follow`), or `None` when it is
/// absent.
///
/// # Errors
///
/// [`FileError::Unsafe`] for a link that may not be followed or a place that is no directory,
/// [`FileError::Invalid`] without permission, else [`FileError::Io`].
pub fn open_dir(dir: &Path, follow: bool) -> Result<Option<OwnedFd>, FileError> {
    let mut flags = OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC;
    if !follow {
        flags |= OFlags::NOFOLLOW;
    }
    match rustix::fs::open(dir, flags, Mode::empty()) {
        Ok(fd) => Ok(Some(fd)),
        Err(Errno::NOENT) => Ok(None),
        Err(Errno::LOOP | Errno::NOTDIR) if !follow => Err(FileError::Unsafe),
        // Not a directory after following, or a loop of links: not usable as the file's place.
        Err(Errno::NOTDIR | Errno::LOOP) => Err(FileError::Unsafe),
        Err(Errno::ACCESS) => Err(FileError::Invalid),
        Err(_) => Err(FileError::Io),
    }
}

/// The directory of `path`.
///
/// # Errors
///
/// [`FileError::Invalid`] when the path has none.
pub fn parent_of(path: &Path) -> Result<&Path, FileError> {
    path.parent().ok_or(FileError::Invalid)
}

/// The contents of the open file of `size` bytes, at most [`MAX_FILE_LEN`].
///
/// # Errors
///
/// [`FileError::Invalid`] when it is over the bound or cannot be read.
pub fn read_bytes(fd: OwnedFd, size: u64) -> Result<Vec<u8>, FileError> {
    if size > MAX_FILE_LEN as u64 {
        return Err(FileError::Invalid);
    }
    let mut buffer = Vec::new();
    File::from(fd)
        .take(MAX_FILE_LEN as u64 + 1)
        .read_to_end(&mut buffer)
        .map_err(|_| FileError::Invalid)?;
    if buffer.len() > MAX_FILE_LEN {
        return Err(FileError::Invalid);
    }
    Ok(buffer)
}

/// The directory that holds `resolved` must pass [`holder_readable`] (`TM-DISK-10`).
fn holder_safe(resolved: &Path) -> Result<(), FileError> {
    let holder = resolved.parent().ok_or(FileError::Unsafe)?;
    let fd = open_dir(holder, true)?.ok_or(FileError::Unsafe)?;
    let stat = rustix::fs::fstat(&fd).map_err(|_| FileError::Io)?;
    if holder_readable(kind_of(stat.st_mode), stat.st_uid, stat.st_mode, user()) {
        Ok(())
    } else {
        tracing::debug!("the directory of a link target is unsafe");
        Err(FileError::Unsafe)
    }
}

/// Whether `path` itself is a symbolic link.
fn is_link(path: &Path) -> bool {
    rustix::fs::lstat(path)
        .is_ok_and(|stat| FileType::from_raw_mode(stat.st_mode) == FileType::Symlink)
}

/// Read and parse the file at `path` under the rule `TM-DISK-10`; `None` when the directory or
/// the file is absent.
///
/// # Errors
///
/// [`FileError::Unsafe`] when the directory or the file fails the rule; [`FileError::Invalid`]
/// when the file is not valid; [`FileError::Io`] for another I/O failure.
pub fn read(path: &Path) -> Result<Option<DocumentMut>, FileError> {
    let dir_path = parent_of(path)?;
    let Some(dir) = open_dir(dir_path, true)? else {
        return Ok(None);
    };
    if is_link(dir_path) {
        // A short blocking call in a blocking adapter.
        // arch-lint: allow(no-sync-io) reason="blocking adapter"
        holder_safe(&std::fs::canonicalize(dir_path).map_err(|_| FileError::Io)?)?;
    }
    let stat = rustix::fs::fstat(&dir).map_err(|_| FileError::Io)?;
    if !readable(
        kind_of(stat.st_mode),
        EntryKind::Directory,
        stat.st_uid,
        stat.st_mode,
        user(),
    ) {
        tracing::debug!("the configuration directory is unsafe");
        return Err(FileError::Unsafe);
    }
    let name = path.file_name().ok_or(FileError::Invalid)?;
    let fd = match rustix::fs::openat(&dir, name, OFlags::RDONLY | OFlags::CLOEXEC, Mode::empty()) {
        Ok(fd) => fd,
        Err(Errno::NOENT) => return Ok(None),
        Err(Errno::ACCESS) => return Err(FileError::Invalid),
        Err(_) => return Err(FileError::Io),
    };
    if is_link(path) {
        // arch-lint: allow(no-sync-io) reason="blocking adapter"
        holder_safe(&std::fs::canonicalize(path).map_err(|_| FileError::Io)?)?;
    }
    let stat = rustix::fs::fstat(&fd).map_err(|_| FileError::Io)?;
    if !readable(
        kind_of(stat.st_mode),
        EntryKind::File,
        stat.st_uid,
        stat.st_mode,
        user(),
    ) {
        tracing::debug!("the configuration file is unsafe");
        return Err(FileError::Unsafe);
    }
    let bytes = read_bytes(fd, stat.st_size.unsigned_abs())?;
    parse(bytes).map(Some)
}

/// The document in `bytes`.
///
/// # Errors
///
/// [`FileError::Invalid`] when they are not UTF-8 or not TOML.
pub fn parse(bytes: Vec<u8>) -> Result<DocumentMut, FileError> {
    let text = String::from_utf8(bytes).map_err(|_| FileError::Invalid)?;
    text.parse().map_err(|_| FileError::Invalid)
}
