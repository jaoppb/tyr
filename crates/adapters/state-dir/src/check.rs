//! The ownership and mode rules as pure functions, so every case is testable without root
//! (`TM-DISK-5`, `TM-DISK-7`).

use rustix::fs::{FileType, RawMode};

use crate::Error;

/// What the file system says an entry is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EntryKind {
    /// A directory.
    Directory,
    /// A regular file.
    File,
    /// A symbolic link.
    Symlink,
    /// Anything else (socket, device, FIFO).
    Other,
}

/// The kind that a mode says.
#[must_use]
pub const fn kind_of(mode: RawMode) -> EntryKind {
    match FileType::from_raw_mode(mode) {
        FileType::Directory => EntryKind::Directory,
        FileType::RegularFile => EntryKind::File,
        FileType::Symlink => EntryKind::Symlink,
        _ => EntryKind::Other,
    }
}

/// Check an entry of the state: `kind`, its owner and permission bits (`mode & 0o777` is used)
/// against `expected_uid`.
///
/// - A directory must be owned by the user with mode exactly `0700` (`TM-DISK-5`).
/// - A file must be regular, owned by the user, with no group or other permission bit
///   (`TM-DISK-7`).
///
/// # Errors
///
/// [`Error::Unsafe`] for anything else.
pub const fn check_entry(
    kind: EntryKind,
    owner: u32,
    mode: RawMode,
    expected_uid: u32,
) -> Result<(), Error> {
    if owner != expected_uid {
        return Err(Error::Unsafe);
    }
    let permissions = mode & 0o777;
    let allowed = match kind {
        EntryKind::Directory => permissions == 0o700,
        EntryKind::File => permissions.trailing_zeros() >= 6, // no group or other bit
        EntryKind::Symlink | EntryKind::Other => false,
    };
    if allowed { Ok(()) } else { Err(Error::Unsafe) }
}
