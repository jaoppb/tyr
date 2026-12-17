//! The ownership and mode rules as pure functions, so every case is testable without root
//! (`TM-DISK-9`).

/// What the file system says an entry is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EntryKind {
    /// A directory.
    Directory,
    /// A regular file.
    File,
    /// Anything else.
    Other,
}

/// The rule for reading: the entry is the expected kind, owned by the user or by root, with no
/// group or other write bit. Reading is by anyone.
#[must_use]
pub const fn readable(
    kind: EntryKind,
    expected: EntryKind,
    owner: u32,
    mode: u32,
    user: u32,
) -> bool {
    same_kind(kind, expected) && (owner == user || owner == 0) && mode & 0o022 == 0
}

/// The rule for writing: as [`readable`], but root does not own it.
#[must_use]
pub const fn writable(
    kind: EntryKind,
    expected: EntryKind,
    owner: u32,
    mode: u32,
    user: u32,
) -> bool {
    same_kind(kind, expected) && owner == user && mode & 0o022 == 0
}

const fn same_kind(kind: EntryKind, expected: EntryKind) -> bool {
    matches!(
        (kind, expected),
        (EntryKind::Directory, EntryKind::Directory) | (EntryKind::File, EntryKind::File)
    )
}
