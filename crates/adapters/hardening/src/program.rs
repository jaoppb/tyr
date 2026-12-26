//! The check of a program before every start (`TM-ACTOR-8`): the pinentry
//! (`pinentry-protocol.md` section 3.1) and the worker of the supervisor.

use std::fs;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};

use rustix::fs::{FileType, RawMode};
use thiserror::Error;

/// Why a program must not be started. It carries no path (`TM-LEAK-2`).
#[derive(Debug, Error, Clone, Copy, PartialEq, Eq)]
pub enum ProgramError {
    /// The path does not exist, cannot be read or is not a file.
    #[error("the program cannot be used")]
    Unusable,
    /// The ownership or the permissions of the file or of its directory fail the rule.
    #[error("the program or its directory is unsafe")]
    Unsafe,
}

/// What the file system says an entry is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Kind {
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
const fn program_rule(kind: Kind, owner: u32, mode: RawMode, user: u32) -> bool {
    matches!(kind, Kind::File) && mode & 0o111 != 0 && trusted(owner, mode, user)
}

/// The rule for the directory that holds the program: a directory owned by the user or by root
/// with no group or other write bit. There is no sticky-bit exception.
#[must_use]
const fn directory_rule(kind: Kind, owner: u32, mode: RawMode, user: u32) -> bool {
    matches!(kind, Kind::Directory) && trusted(owner, mode, user)
}

const fn trusted(owner: u32, mode: RawMode, user: u32) -> bool {
    (owner == user || owner == 0) && mode & 0o022 == 0
}

/// The mode in the platform's type (`u16` on macOS, `u32` elsewhere); unsafe when it does not
/// fit, which no real file system produces. It is never truncated.
fn mode_of(metadata: &fs::Metadata) -> Result<RawMode, ProgramError> {
    RawMode::try_from(metadata.mode()).map_err(|_| ProgramError::Unsafe)
}

fn kind_of(metadata: &fs::Metadata) -> Kind {
    match mode_of(metadata).map(FileType::from_raw_mode) {
        Ok(FileType::RegularFile) => Kind::File,
        Ok(FileType::Directory) => Kind::Directory,
        _ => Kind::Other,
    }
}

/// Resolve the links of `program` and check the file and its directory.
///
/// # Errors
///
/// [`ProgramError::Unusable`] when the path does not exist, cannot be read or is not a file;
/// [`ProgramError::Unsafe`] when the ownership or the permissions of the file or of its directory
/// fail the rule.
pub fn check_program(program: &Path) -> Result<PathBuf, ProgramError> {
    // Short blocking calls, made just before a process is started.
    // arch-lint: allow(no-sync-io) reason="a check before a process start"
    let canonical = fs::canonicalize(program).map_err(|_| ProgramError::Unusable)?;
    let metadata = fs::metadata(&canonical).map_err(|_| ProgramError::Unusable)?;
    if kind_of(&metadata) != Kind::File {
        return Err(ProgramError::Unusable);
    }
    let directory = canonical.parent().ok_or(ProgramError::Unusable)?;
    let holder = fs::metadata(directory).map_err(|_| ProgramError::Unusable)?;
    let user = rustix::process::geteuid().as_raw();
    let file_mode = mode_of(&metadata)?;
    let directory_mode = mode_of(&holder)?;
    let file_ok = program_rule(kind_of(&metadata), metadata.uid(), file_mode, user);
    let directory_ok = directory_rule(kind_of(&holder), holder.uid(), directory_mode, user);
    if file_ok && directory_ok {
        Ok(canonical)
    } else {
        Err(ProgramError::Unsafe)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::{PermissionsExt, symlink};
    use std::sync::atomic::{AtomicU32, Ordering};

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

    fn scratch() -> PathBuf {
        static N: AtomicU32 = AtomicU32::new(0);
        let dir = std::env::temp_dir().join(format!(
            "tyr-program-{}-{}",
            std::process::id(),
            N.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir(&dir).unwrap();
        chmod(&dir, 0o700);
        // The temporary directory of macOS is behind a link, which the check resolves.
        fs::canonicalize(dir).unwrap()
    }

    fn chmod(path: &Path, mode: u32) {
        fs::set_permissions(path, fs::Permissions::from_mode(mode)).unwrap();
    }

    #[test]
    fn a_program_is_checked_on_real_files() {
        let dir = scratch();
        let program = dir.join("program");
        fs::write(&program, b"").unwrap();
        chmod(&program, 0o700);
        let link = dir.join("link");
        symlink(&program, &link).unwrap();

        assert_eq!(check_program(&program), Ok(program.clone()));
        assert_eq!(check_program(&link), Ok(program.clone()));

        chmod(&program, 0o720);
        assert_eq!(check_program(&link), Err(ProgramError::Unsafe));
        chmod(&program, 0o700);

        chmod(&dir, 0o770);
        assert_eq!(check_program(&program), Err(ProgramError::Unsafe));
        chmod(&dir, 0o700);

        assert_eq!(check_program(&dir), Err(ProgramError::Unusable));
        assert_eq!(
            check_program(&dir.join("missing")),
            Err(ProgramError::Unusable)
        );
        fs::remove_dir_all(dir).unwrap();
    }
}
