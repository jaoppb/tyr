//! The ownership and mode rules of `tyr-state-dir`, with the errors of the state.

use tyr_identity::StateError;
use tyr_state_dir::EntryKind;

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
    match tyr_state_dir::check_entry(kind, owner, mode, expected_uid) {
        Ok(()) => Ok(()),
        Err(_) => Err(StateError::Unsafe),
    }
}
