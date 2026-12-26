//! The migration of `default` from the state directory itself to `profiles/default/`
//! (`local-state.md` section 8.1). No file is opened: each one is renamed.

use std::os::fd::OwnedFd;

use rustix::io::Errno;

use crate::dir::{create_below, exists, open_below};
use crate::{ACCOUNT, DEFAULT_PROFILE, Error, PROFILES, SESSION, StateGuard, StateRoot, VAULT};

/// The files of a profile in the order they are moved: `account.json` last, so that a move that
/// was killed halfway leaves no account in the new place and finishes at the next call.
const FILES: [&str; 3] = [VAULT, SESSION, ACCOUNT];

/// What [`StateRoot::migrate_default`] did.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Migration {
    /// The old place holds no file of `default`.
    NothingToDo,
    /// Every file of the old place is in `profiles/default/` now.
    Moved,
    /// Nothing was moved and nothing was removed, since `profiles/default/account.json` exists or
    /// a file is in both places: the caller warns.
    LeftInBoth,
}

impl StateRoot {
    /// Move the files of `default` to `profiles/default/`, all or nothing. The leftover temporary
    /// files of the old place are removed, unless nothing may be moved. The caller holds the state
    /// lock, `_lock`.
    ///
    /// # Errors
    ///
    /// [`Error`] when a directory is unsafe or a file cannot be looked for or moved. A later call
    /// moves what is left.
    pub fn migrate_default(&self, _lock: &StateGuard) -> Result<Migration, Error> {
        let Some(root) = self.open_root()? else {
            return Ok(Migration::NothingToDo);
        };
        let mut old = Vec::with_capacity(FILES.len());
        for name in FILES {
            if exists(&root, name)? {
                old.push(name);
            }
        }
        if old.is_empty() {
            self.sweep(None)?;
            return Ok(Migration::NothingToDo);
        }
        if let Some(profiles) = open_below(&root, PROFILES)?
            && let Some(new) = open_below(&profiles, DEFAULT_PROFILE)?
            && blocks(&new, &old)?
        {
            return Ok(Migration::LeftInBoth);
        }
        let profiles = create_below(&root, PROFILES)?;
        let new = create_below(&profiles, DEFAULT_PROFILE)?;
        for name in old {
            match rustix::fs::renameat(&root, name, &new, name) {
                Ok(()) | Err(Errno::NOENT) => {}
                Err(_) => return Err(Error::Io),
            }
        }
        self.sweep(None)?;
        for dir in [&new, &profiles, &root] {
            // Best effort: the renames are done.
            // arch-lint: allow(no-silent-result-drop)
            rustix::fs::fsync(dir).ok();
        }
        Ok(Migration::Moved)
    }
}

/// Whether what `new` holds forbids the move of the `old` files.
fn blocks(new: &OwnedFd, old: &[&str]) -> Result<bool, Error> {
    for name in std::iter::once(&ACCOUNT).chain(old) {
        if exists(new, name)? {
            return Ok(true);
        }
    }
    Ok(false)
}
