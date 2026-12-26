//! `tyr-store`: the account and the session on disk, as `docs/architecture/local-state.md`
//! defines them (`TM-DISK-3` to `TM-DISK-7`, `TM-MEM-4`).
//!
//! The state directory is opened without following a symbolic link and every file is reached
//! through that open directory, so a check and the use that follows it cannot be separated by a
//! swap. Nothing here accepts an access token (`TM-DISK-4`); paths are logged at debug level
//! only (`TM-LEAK-2`); errors carry no path and no content.

mod check;
mod device;
mod format;
mod lock;
mod vault_file;

use std::ffi::CString;
use std::fs::File;
use std::io::{Read, Write};
use std::os::fd::{AsFd, OwnedFd};
use std::path::PathBuf;

use rustix::fs::{AtFlags, Dir, Mode, OFlags};
use rustix::io::Errno;
use tyr_identity::{LocalState, StateError};
use tyr_identity_domain::{Account, Session};
use tyr_state_dir::{ACCOUNT, DEFAULT_PROFILE, SESSION, StateRoot, VAULT, kind_of};
use tyr_vault::{SnapshotStore, StoreError};
use tyr_vault_domain::Snapshot;
use zeroize::Zeroizing;

pub use check::check_entry;
pub use device::RandomDeviceIds;
pub use lock::{LOCK_WAIT, StateLocker};
pub use tyr_state_dir::{EntryKind, StateGuard, resolve_state_dir};

use format::{AccountFile, SessionRead, SessionWrite, VERSION};

/// The most `account.json` or `session.json` may hold.
pub const MAX_FILE_LEN: usize = 64 * 1024;

/// The most `vault.json` may hold.
pub const MAX_VAULT_FILE_LEN: usize = 64 * 1024 * 1024;

/// The state directory, and the [`LocalState`] kept in it.
#[derive(Debug, Clone)]
pub struct StateDir {
    root: StateRoot,
    /// The named profile whose files this is, `None` for the state directory itself.
    profile: Option<String>,
}

impl StateDir {
    /// The directory the environment names.
    ///
    /// # Errors
    ///
    /// [`StateError::Unreadable`] when neither `XDG_STATE_HOME` nor `HOME` is usable.
    pub fn from_env() -> Result<Self, StateError> {
        StateRoot::from_env().map(Self::of).map_err(state_error)
    }

    /// A state directory at `path`, which is the directory itself.
    #[must_use]
    pub const fn at(path: PathBuf) -> Self {
        Self::of(StateRoot::at(path))
    }

    const fn of(root: StateRoot) -> Self {
        Self {
            root,
            profile: None,
        }
    }

    /// The files of the profile `name` (`local-state.md` section 2.1): the state directory itself
    /// for `default`, else `profiles/<name>` in it, reached through the open directory above it.
    /// The caller checks that `name` follows the rule of a profile name.
    #[must_use]
    pub fn profile(&self, name: &str) -> Self {
        Self {
            root: self.root.clone(),
            profile: (name != DEFAULT_PROFILE).then(|| name.to_owned()),
        }
    }

    /// The files of the profile `name` in `profiles/<name>`, `default` included: the directory of
    /// the worker of that profile (`local-state.md` section 2.1). The caller checks that `name`
    /// follows the rule of a profile name.
    #[must_use]
    pub fn in_profiles(&self, name: &str) -> Self {
        Self {
            root: self.root.clone(),
            profile: Some(name.to_owned()),
        }
    }

    /// Create the directory of the profile, and those above it, each `0700`, when they are absent
    /// (`local-state.md` section 6.5, step 3).
    ///
    /// # Errors
    ///
    /// [`StateError`] when a level is unsafe or cannot be created.
    pub fn create(&self) -> Result<(), StateError> {
        self.open_or_create_dir().map(drop)
    }

    /// The names of the directories in `profiles`, sorted. Whether a name is a profile's is for the
    /// caller to say; an entry that is not a directory is left out, and nothing is ever removed.
    ///
    /// # Errors
    ///
    /// [`StateError`] when the state directory or `profiles` is unsafe or cannot be read.
    pub fn profile_names(&self) -> Result<Vec<String>, StateError> {
        self.root.profile_names().map_err(state_error)
    }

    /// Open the directory of the profile, checking each level. `None` when one is absent.
    fn open_dir(&self) -> Result<Option<OwnedFd>, StateError> {
        self.root
            .open_dir(self.profile.as_deref())
            .map_err(state_error)
    }

    /// Open the directory of the profile, creating each level with `0700` when it is absent.
    fn open_or_create_dir(&self) -> Result<OwnedFd, StateError> {
        self.root
            .open_or_create_dir(self.profile.as_deref())
            .map_err(state_error)
    }

    /// Read one file of the directory into a zeroizing buffer. `None` when absent.
    fn read_file(
        &self,
        name: &str,
        limit: usize,
    ) -> Result<Option<Zeroizing<Vec<u8>>>, StateError> {
        let Some(dir) = self.open_dir()? else {
            return Ok(None);
        };
        let flags = OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::CLOEXEC;
        let fd = match rustix::fs::openat(&dir, name, flags, Mode::empty()) {
            Ok(fd) => fd,
            Err(Errno::NOENT) => return Ok(None),
            Err(Errno::LOOP) => {
                tracing::debug!(file = name, "a state file is a symbolic link");
                return Err(StateError::Unsafe);
            }
            Err(_) => return Err(StateError::Io),
        };
        let stat = rustix::fs::fstat(&fd).map_err(|_| StateError::Io)?;
        check_entry(
            kind_of(stat.st_mode),
            stat.st_uid,
            stat.st_mode,
            rustix::process::geteuid().as_raw(),
        )
        .inspect_err(|_| tracing::debug!(file = name, "a state file is unsafe"))?;
        // A file that says it is over the limit is not read at all.
        let size = usize::try_from(stat.st_size).map_err(|_| StateError::Unreadable)?;
        if size > limit {
            return Err(StateError::Unreadable);
        }
        // One byte over the size tells a file that grew from one that did not. The capacity is
        // fixed up front, from the size and not from the limit, so the buffer is not
        // reallocated, which would leave a copy.
        let mut buffer = Zeroizing::new(Vec::with_capacity(size + 1));
        File::from(fd)
            .take(limit as u64 + 1)
            .read_to_end(&mut buffer)
            .map_err(|_| StateError::Io)?;
        if buffer.len() > limit {
            return Err(StateError::Unreadable);
        }
        Ok(Some(buffer))
    }

    /// Write `contents` as `name`: temporary file, `fsync`, rename, `fsync` of the directory.
    fn write_file(&self, name: &str, contents: &[u8]) -> Result<(), StateError> {
        let dir = self.open_or_create_dir()?;
        let temporary = format!(".{name}.tmp.{}", std::process::id());
        // A leftover of an earlier process with this id is ours to replace.
        match rustix::fs::unlinkat(&dir, &temporary, AtFlags::empty()) {
            Ok(()) | Err(Errno::NOENT) => {}
            Err(_) => return Err(StateError::Io),
        }
        let result = write_temporary(&dir, &temporary, contents).and_then(|()| {
            rustix::fs::renameat(&dir, &temporary, &dir, name).map_err(|_| StateError::Io)
        });
        if result.is_err() {
            // Nothing more can be done when the removal fails too.
            // arch-lint: allow(no-silent-result-drop)
            rustix::fs::unlinkat(&dir, &temporary, AtFlags::empty()).ok();
            return result;
        }
        // Best effort: the rename is already done.
        // arch-lint: allow(no-silent-result-drop)
        rustix::fs::fsync(&dir).ok();
        Ok(())
    }

    fn account_file(&self) -> Result<Option<AccountFile>, StateError> {
        let Some(bytes) = self.read_file(ACCOUNT, MAX_FILE_LEN)? else {
            return Ok(None);
        };
        serde_json::from_slice(&bytes)
            .map(Some)
            .map_err(|_| StateError::Unreadable)
    }
}

fn write_temporary(dir: &OwnedFd, name: &str, contents: &[u8]) -> Result<(), StateError> {
    let flags = OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL | OFlags::NOFOLLOW | OFlags::CLOEXEC;
    let fd = rustix::fs::openat(dir, name, flags, Mode::from_raw_mode(0o600))
        .map_err(|_| StateError::Io)?;
    // The umask can only clear bits; make the mode exactly 0600 whatever it was.
    rustix::fs::fchmod(&fd, Mode::from_raw_mode(0o600)).map_err(|_| StateError::Io)?;
    let mut file = File::from(fd);
    file.write_all(contents).map_err(|_| StateError::Io)?;
    file.sync_all().map_err(|_| StateError::Io)
}

impl LocalState for StateDir {
    fn load_account(&self) -> Result<Option<Account>, StateError> {
        self.account_file()?
            .map(AccountFile::into_account)
            .transpose()
    }

    fn load_session(&self) -> Result<Option<Session>, StateError> {
        let Some(bytes) = self.read_file(SESSION, MAX_FILE_LEN)? else {
            return Ok(None);
        };
        let session = serde_json::from_slice::<SessionRead<'_>>(&bytes)
            .map_err(|_| StateError::Unreadable)?
            .into_session()?;
        // A session without an account cannot be used.
        if self.account_file()?.is_none() {
            return Err(StateError::Unreadable);
        }
        Ok(Some(session))
    }

    fn save_account(&mut self, account: &Account) -> Result<(), StateError> {
        let mut buffer = Zeroizing::new(Vec::with_capacity(MAX_FILE_LEN));
        serde_json::to_writer(&mut *buffer, &AccountFile::from_account(account))
            .map_err(|_| StateError::Io)?;
        self.write_file(ACCOUNT, &buffer)
    }

    fn save_session(&mut self, session: &Session) -> Result<(), StateError> {
        let document = SessionWrite {
            version: VERSION,
            refresh_token: session.refresh_token.expose_str(),
            kdf: session.kdf.into(),
            protected_key: session.protected_key.to_wire(),
        };
        let mut buffer = Zeroizing::new(Vec::with_capacity(MAX_FILE_LEN));
        serde_json::to_writer(&mut *buffer, &document).map_err(|_| StateError::Io)?;
        self.write_file(SESSION, &buffer)
    }

    fn delete_session(&mut self) -> Result<(), StateError> {
        self.delete_file(SESSION)
    }
}

impl StateDir {
    /// Remove the temporary files that a killed process left (`local-state.md` section 8.1). The
    /// caller owns the directory. A missing directory holds none.
    ///
    /// # Errors
    ///
    /// [`StateError`] when the directory is unsafe or a file cannot be removed.
    pub fn sweep(&self) -> Result<(), StateError> {
        let Some(dir) = self.open_dir()? else {
            return Ok(());
        };
        let prefixes = [ACCOUNT, SESSION, VAULT].map(|name| format!(".{name}.tmp."));
        let leftovers: Vec<CString> = Dir::read_from(dir.as_fd())
            .map_err(|_| StateError::Io)?
            .filter_map(Result::ok)
            .map(|entry| entry.file_name().to_owned())
            .filter(|entry| {
                prefixes
                    .iter()
                    .any(|prefix| entry.to_bytes().starts_with(prefix.as_bytes()))
            })
            .collect();
        for name in leftovers {
            match rustix::fs::unlinkat(&dir, name.as_c_str(), AtFlags::empty()) {
                Ok(()) | Err(Errno::NOENT) => {}
                Err(_) => return Err(StateError::Io),
            }
        }
        Ok(())
    }
}

impl StateDir {
    /// Unlink `name` and every leftover `.<name>.tmp.*`. A missing file is fine.
    fn delete_file(&self, name: &str) -> Result<(), StateError> {
        let Some(dir) = self.open_dir()? else {
            return Ok(());
        };
        let prefix = format!(".{name}.tmp.");
        let leftovers: Vec<CString> = Dir::read_from(dir.as_fd())
            .map_err(|_| StateError::Io)?
            .filter_map(Result::ok)
            .map(|entry| entry.file_name().to_owned())
            .filter(|entry| entry.to_bytes().starts_with(prefix.as_bytes()))
            .collect();
        let file = CString::new(name).map_err(|_| StateError::Io)?;
        for name in std::iter::once(file).chain(leftovers) {
            match rustix::fs::unlinkat(&dir, name.as_c_str(), AtFlags::empty()) {
                Ok(()) | Err(Errno::NOENT) => {}
                Err(_) => return Err(StateError::Io),
            }
        }
        // Best effort: the files are already unlinked.
        // arch-lint: allow(no-silent-result-drop)
        rustix::fs::fsync(&dir).ok();
        Ok(())
    }
}

/// The error of the directory as the one of a state file. [`tyr_state_dir::Error::Busy`] is the
/// lock's, which [`StateDir::lock`] maps itself.
const fn state_error(error: tyr_state_dir::Error) -> StateError {
    match error {
        tyr_state_dir::Error::Unsafe => StateError::Unsafe,
        tyr_state_dir::Error::Unreadable => StateError::Unreadable,
        tyr_state_dir::Error::Io | tyr_state_dir::Error::Busy => StateError::Io,
    }
}

const fn store_error(error: StateError) -> StoreError {
    match error {
        StateError::Unsafe => StoreError::Unsafe,
        StateError::Unreadable => StoreError::Unreadable,
        StateError::Io => StoreError::Io,
    }
}

impl SnapshotStore for StateDir {
    fn load(&self) -> Result<Option<Snapshot>, StoreError> {
        self.read_file(VAULT, MAX_VAULT_FILE_LEN)
            .map_err(store_error)?
            .map(|bytes| vault_file::decode(&bytes))
            .transpose()
            .map(Option::flatten)
    }

    fn save(&mut self, snapshot: &Snapshot) -> Result<(), StoreError> {
        let buffer = vault_file::encode(snapshot)?;
        if buffer.len() > MAX_VAULT_FILE_LEN {
            return Err(StoreError::Io);
        }
        self.write_file(VAULT, &buffer).map_err(store_error)
    }

    fn delete(&mut self) -> Result<(), StoreError> {
        self.delete_file(VAULT).map_err(store_error)
    }
}
