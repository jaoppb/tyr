//! `tyr-state-dir`: the state directory of `docs/architecture/local-state.md`, without what is in
//! its files (`TM-DISK-5`, `TM-DISK-7`, `TM-DISK-11`): the location rule, the ownership and mode
//! checks, the levels opened and created without following a symbolic link, the `lock` file, the
//! names of the profiles and the migration of `default`.
//!
//! It opens no state file for reading, so a process that links it and not `tyr-store` cannot read
//! one. Paths are logged at debug level only (`TM-LEAK-2`); errors carry no path and no content.

mod check;
mod dir;
mod lock;
mod migrate;

use thiserror::Error;

pub use check::{EntryKind, check_entry, kind_of};
pub use dir::{ACCOUNT, DEFAULT_PROFILE, PROFILES, SESSION, StateRoot, VAULT, resolve_state_dir};
pub use lock::StateGuard;
pub use migrate::Migration;

/// Why the state directory cannot be used.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
pub enum Error {
    /// The ownership, the mode or the type of an entry fails the rules.
    #[error("the state has unsafe ownership or permissions")]
    Unsafe,
    /// There is no usable location.
    #[error("the state cannot be read")]
    Unreadable,
    /// A system call failed.
    #[error("the state cannot be accessed")]
    Io,
    /// The bound passed with the lock held by another process.
    #[error("another process holds the state lock")]
    Busy,
}
