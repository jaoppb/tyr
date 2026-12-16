//! The ownership and mode rules as pure functions, so every case is testable without root
//! (`TM-DISK-5`, `TM-DISK-7`).

use tyr_identity::StateError;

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

/// Check an entry of the state: `kind`, its owner and permission bits (`mode & 0o777` is used)
/// against `expected_uid`.
///
/// - A directory must be owned by the user with mode exactly `0700` (`TM-DISK-5`).
/// - A file must be regular, owned by the user, with no group or other permission bit
///   (`TM-DISK-7`).
///
/// # Errors
///
/// [`StateError::Unsafe`] for anything else.
pub const fn check_entry(
    kind: EntryKind,
    owner: u32,
    mode: rustix::fs::RawMode,
    expected_uid: u32,
) -> Result<(), StateError> {
    if owner != expected_uid {
        return Err(StateError::Unsafe);
    }
    let permissions = mode & 0o777;
    let allowed = match kind {
        EntryKind::Directory => permissions == 0o700,
        EntryKind::File => permissions.trailing_zeros() >= 6, // no group or other bit
        EntryKind::Symlink | EntryKind::Other => false,
    };
    if allowed {
        Ok(())
    } else {
        Err(StateError::Unsafe)
    }
}
