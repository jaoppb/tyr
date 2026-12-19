//! The check of the program before every start (`pinentry-protocol.md` section 3.1,
//! `TM-ACTOR-8`).

use std::fs;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};

use rustix::fs::{FileType, RawMode};
use tyr_identity::PromptError;

/// What the file system says an entry is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    /// A regular file.
    File,
    /// A directory.
    Directory,
    /// Anything else.
    Other,
}

/// The rule for the program: a regular file with an execute bit, owned by the user or by root,
/// with no group or other write bit.
#[must_use]
pub const fn program_rule(kind: Kind, owner: u32, mode: RawMode, user: u32) -> bool {
    matches!(kind, Kind::File) && mode & 0o111 != 0 && trusted(owner, mode, user)
}

/// The rule for the directory that holds the program: a directory owned by the user or by root
/// with no group or other write bit. There is no sticky-bit exception.
#[must_use]
pub const fn directory_rule(kind: Kind, owner: u32, mode: RawMode, user: u32) -> bool {
    matches!(kind, Kind::Directory) && trusted(owner, mode, user)
}

const fn trusted(owner: u32, mode: RawMode, user: u32) -> bool {
    (owner == user || owner == 0) && mode & 0o022 == 0
}

/// The mode in the platform's type (`u16` on macOS, `u32` elsewhere); unsafe when it does not
/// fit, which no real file system produces. It is never truncated.
fn mode_of(metadata: &fs::Metadata) -> Result<RawMode, PromptError> {
    RawMode::try_from(metadata.mode()).map_err(|_| PromptError::PinentryUnsafe)
}

fn kind_of(metadata: &fs::Metadata) -> Kind {
    match mode_of(metadata).map(FileType::from_raw_mode) {
        Ok(FileType::RegularFile) => Kind::File,
        Ok(FileType::Directory) => Kind::Directory,
        _ => Kind::Other,
    }
}

/// Resolve `program` to a canonical path and check it and its directory.
///
/// # Errors
///
/// [`PromptError::PinentryFailed`] when the path does not exist, cannot be read or is not a file;
/// [`PromptError::PinentryUnsafe`] when the ownership or the permissions of the file or of its
/// directory fail the rule.
pub fn resolve(program: &Path) -> Result<PathBuf, PromptError> {
    // A short blocking call in a blocking CLI adapter.
    // arch-lint: allow(no-sync-io) reason="blocking CLI adapter"
    let canonical = fs::canonicalize(program).map_err(|_| PromptError::PinentryFailed)?;
    let metadata = fs::metadata(&canonical).map_err(|_| PromptError::PinentryFailed)?;
    if kind_of(&metadata) != Kind::File {
        return Err(PromptError::PinentryFailed);
    }
    let directory = canonical.parent().ok_or(PromptError::PinentryFailed)?;
    let holder = fs::metadata(directory).map_err(|_| PromptError::PinentryFailed)?;
    let user = rustix::process::geteuid().as_raw();
    let file_mode = mode_of(&metadata)?;
    let directory_mode = mode_of(&holder)?;
    let file_ok = program_rule(kind_of(&metadata), metadata.uid(), file_mode, user);
    let directory_ok = directory_rule(kind_of(&holder), holder.uid(), directory_mode, user);
    if file_ok && directory_ok {
        Ok(canonical)
    } else {
        tracing::debug!("the pinentry program or its directory is unsafe");
        Err(PromptError::PinentryUnsafe)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_program_rule_is_a_truth_table() {
        let user = 1000;
        let table = [
            // (kind, owner, mode, holds)
            (Kind::File, user, 0o755, true),
            (Kind::File, user, 0o700, true),
            (Kind::File, user, 0o100, true),
            (Kind::File, 0, 0o755, true),
            (Kind::File, 4242, 0o755, false),
            (Kind::File, user, 0o644, false),
            (Kind::File, user, 0o775, false),
            (Kind::File, user, 0o757, false),
            (Kind::File, user, 0o720, false),
            (Kind::File, user, 0o702, false),
            (Kind::File, 0, 0o777, false),
            (Kind::Directory, user, 0o755, false),
            (Kind::Other, user, 0o755, false),
        ];
        for (kind, owner, mode, holds) in table {
            assert_eq!(
                program_rule(kind, owner, mode, user),
                holds,
                "{kind:?} {owner} {mode:o}"
            );
        }
    }

    #[test]
    fn the_directory_rule_has_no_sticky_exception() {
        let user = 1000;
        let table = [
            (Kind::Directory, user, 0o755, true),
            (Kind::Directory, 0, 0o555, true),
            (Kind::Directory, 0, 0o755, true),
            (Kind::Directory, 4242, 0o755, false),
            (Kind::Directory, user, 0o775, false),
            (Kind::Directory, user, 0o757, false),
            (Kind::Directory, 0, 0o1777, false),
            (Kind::Directory, 0, 0o1775, false),
            (Kind::File, user, 0o755, false),
        ];
        for (kind, owner, mode, holds) in table {
            assert_eq!(
                directory_rule(kind, owner, mode, user),
                holds,
                "{kind:?} {owner} {mode:o}"
            );
        }
    }
}
