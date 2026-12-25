//! The state of the profile as the agent holds it: the account, the session and the cache, read
//! once from disk and written through (`local-state.md` sections 4, 6 and 8). Memory is the
//! authority; every change is made to the file first and then here, under the commit lock and,
//! for work that started before a prompt or a request, only while the account epoch it started
//! under is current.

use std::cell::Cell;
use std::sync::{Arc, Mutex, MutexGuard};

use tyr_identity::{LocalState, LockError, SignOutCleanup, StateError, StateLock};
use tyr_identity_domain::{Account, RefreshToken, Session};
use tyr_vault::{SnapshotStore, StoreError};
use tyr_vault_domain::Snapshot;

use crate::backend::Backend;
use crate::background::now;
use crate::channel::Event as ChannelEvent;
use crate::state::Entry;

/// What the profile's files hold.
pub struct Files {
    account: Option<Account>,
    session: Option<Session>,
    /// The cache; an unreadable one is kept as that, so that a sync can replace it (8.2).
    cache: Result<Option<Snapshot>, StoreError>,
}

impl Files {
    /// Whether there is a session.
    pub const fn has_session(&self) -> bool {
        self.session.is_some()
    }
}

/// The copy in memory and the commit lock of the profile.
pub struct Memory {
    commit: Mutex<()>,
    /// An `Err` is the error mode: the files are read again when a request needs them.
    files: Mutex<Result<Files, StateError>>,
}

impl Memory {
    /// Nothing, and no file to read.
    pub const fn empty() -> Self {
        Self {
            commit: Mutex::new(()),
            files: Mutex::new(Ok(Files {
                account: None,
                session: None,
                cache: Ok(None),
            })),
        }
    }

    /// The error mode, of a defect above the profiles.
    pub const fn failed(error: StateError) -> Self {
        Self {
            commit: Mutex::new(()),
            files: Mutex::new(Err(error)),
        }
    }
}

impl Default for Memory {
    fn default() -> Self {
        Self {
            commit: Mutex::new(()),
            files: Mutex::new(Err(StateError::Io)),
        }
    }
}

fn guard<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    match mutex.lock() {
        Ok(guard) => guard,
        Err(poisoned) => poisoned.into_inner(),
    }
}

const fn state_error(error: StoreError) -> StateError {
    match error {
        StoreError::Unsafe => StateError::Unsafe,
        StoreError::Unreadable => StateError::Unreadable,
        StoreError::Io => StateError::Io,
    }
}

pub const fn store_error(error: StateError) -> StoreError {
    match error {
        StateError::Unsafe => StoreError::Unsafe,
        StateError::Unreadable => StoreError::Unreadable,
        StateError::Io => StoreError::Io,
    }
}

fn copy(session: &Session) -> Session {
    Session {
        refresh_token: RefreshToken::new(session.refresh_token.expose_str().to_owned()),
        kdf: session.kdf,
        protected_key: session.protected_key.clone(),
    }
}

impl<B: Backend> Entry<B> {
    /// The commit lock. Never held across a request to the server, a key derivation or a wait.
    pub fn commit_lock(&self) -> MutexGuard<'_, ()> {
        guard(&self.profile.memory.commit)
    }

    /// Read the files (the steps of `local-state.md` section 8.1).
    fn read_files(&self) -> Result<Files, StateError> {
        self.agent.hold_directory().map_err(|error| match error {
            LockError::Busy => {
                tracing::warn!("another process owns the state directory");
                StateError::Unreadable
            }
            LockError::State(error) => error,
        })?;
        self.backend().sweep(self.name())?;
        let state = self.backend().state(self.name())?;
        let account = state.load_account()?;
        let session = state.load_session()?;
        if session.is_some() && account.is_none() {
            return Err(StateError::Unreadable);
        }
        let cache = match self.backend().snapshots(self.name())?.load() {
            Err(StoreError::Unsafe) => return Err(StateError::Unsafe),
            cache => cache,
        };
        Ok(Files {
            account,
            session,
            cache,
        })
    }

    /// Load the profile when it is not loaded: at the start, and in the error mode at each request
    /// that needs the state. In the normal mode the files are never read again. A session draws an
    /// account stamp and starts the background work.
    ///
    /// # Errors
    ///
    /// The [`StateError`] of the files.
    pub fn load(&self) -> Result<(), StateError> {
        if guard(&self.profile.memory.files).is_ok() {
            return Ok(());
        }
        // A name the agent does not hold is never read.
        if let Some(error) = self.above() {
            return Err(error);
        }
        let _commit = self.commit_lock();
        if guard(&self.profile.memory.files).is_ok() {
            return Ok(());
        }
        let loaded = self.read_files().and_then(|files| {
            if files.has_session() {
                let bytes = self.backend().random_bytes().map_err(|_| StateError::Io)?;
                self.profile.stamp().draw(bytes);
            } else {
                self.profile.stamp().clear();
            }
            Ok(files)
        });
        match loaded {
            Ok(files) => {
                let session = files.has_session();
                self.set_known(files.account.is_some());
                // Before anything could unlock it: a key only goes into a slot of the block.
                if files.account.is_some() {
                    self.ensure_slot();
                } else if !self.is_admitted() {
                    self.release_slot();
                }
                *guard(&self.profile.memory.files) = Ok(files);
                if session {
                    self.background.start(now(self.backend()));
                    self.channel
                        .send(ChannelEvent::SessionReady, now(self.backend()));
                }
                Ok(())
            }
            Err(error) => {
                self.set_known(true);
                self.ensure_slot();
                *guard(&self.profile.memory.files) = Err(error);
                Err(error)
            }
        }
    }

    /// [`Entry::load`] under the span of the profile.
    ///
    /// # Errors
    ///
    /// The [`StateError`] of the files.
    pub fn load_logged(&self) -> Result<(), StateError> {
        self.span().in_scope(|| self.load())
    }

    /// The session is over: nothing is due and the channel closes.
    pub fn session_ended(&self) {
        let at = now(self.backend());
        self.background.signed_out(at);
        self.channel.send(ChannelEvent::SessionEnded, at);
    }

    /// The error mode, entered later (8.2): as at a sign-out, with nothing deleted. The caller
    /// holds the commit lock.
    fn enter_error(&self, error: StateError) {
        *guard(&self.profile.memory.files) = Err(error);
        self.profile.stamp().fail();
        self.slot().lock();
        self.session_ended();
    }

    /// Forget the copy in memory, so that the files are read again: what a sign-out that stopped
    /// halfway does.
    pub fn unload(&self) {
        let _commit = self.commit_lock();
        *guard(&self.profile.memory.files) = Err(StateError::Io);
    }

    /// Read the loaded files.
    ///
    /// # Errors
    ///
    /// The [`StateError`] of the error mode.
    pub fn files<T>(&self, read: impl FnOnce(&Files) -> T) -> Result<T, StateError> {
        match &*guard(&self.profile.memory.files) {
            Ok(files) => Ok(read(files)),
            Err(error) => Err(*error),
        }
    }
}

/// The ports of the state over the copy in memory, for one operation.
pub struct View<B> {
    entry: Arc<Entry<B>>,
    /// The account epoch the operation started under; `None` when the caller holds the commit
    /// lock itself (sign-in and sign-out).
    epoch: Option<u64>,
    /// Set when a change was refused because the epoch moved.
    refused: Cell<bool>,
}

impl<B: Backend> View<B> {
    /// The view of an operation that commits under the epoch it started with.
    pub fn since(entry: &Arc<Entry<B>>, epoch: u64) -> Self {
        Self {
            entry: Arc::clone(entry),
            epoch: Some(epoch),
            refused: Cell::new(false),
        }
    }

    /// The view of a caller that holds the commit lock, or changes nothing.
    pub fn held(entry: &Arc<Entry<B>>) -> Self {
        Self {
            entry: Arc::clone(entry),
            epoch: None,
            refused: Cell::new(false),
        }
    }

    /// Make one change: the file, then memory. Refused when the epoch moved.
    fn commit(
        &self,
        change: impl FnOnce(&mut Files) -> Result<(), StateError>,
    ) -> Result<(), StateError> {
        let _commit = match self.epoch {
            Some(epoch) => {
                let commit = self.entry.commit_lock();
                if self.entry.profile.stamp().epoch() != epoch {
                    self.refused.set(true);
                    return Err(StateError::Io);
                }
                Some(commit)
            }
            None => None,
        };
        // A read that arrives meanwhile waits for this one change, and sees it whole or not.
        let changed = {
            let mut files = guard(&self.entry.profile.memory.files);
            match &mut *files {
                Ok(files) => change(files),
                Err(error) => return Err(*error),
            }
        };
        if changed == Err(StateError::Unsafe) {
            self.entry.enter_error(StateError::Unsafe);
        }
        changed
    }

    /// Whether a change was refused as stale.
    pub const fn was_refused(&self) -> bool {
        self.refused.get()
    }
}

impl<B: Backend> LocalState for View<B> {
    fn load_account(&self) -> Result<Option<Account>, StateError> {
        self.entry.files(|files| files.account.clone())
    }

    fn load_session(&self) -> Result<Option<Session>, StateError> {
        self.entry.files(|files| files.session.as_ref().map(copy))
    }

    /// Only a sign-in writes the account: any cache left from before, and its leftovers, goes
    /// first, so that one account's cache is never under another's session (6.5).
    fn save_account(&mut self, account: &Account) -> Result<(), StateError> {
        self.commit(|files| {
            self.entry
                .backend()
                .snapshots(self.entry.name())?
                .delete()
                .map_err(state_error)?;
            files.cache = Ok(None);
            self.entry
                .backend()
                .state(self.entry.name())?
                .save_account(account)?;
            files.account = Some(account.clone());
            self.entry.set_known(true);
            Ok(())
        })
    }

    fn save_session(&mut self, session: &Session) -> Result<(), StateError> {
        self.commit(|files| {
            self.entry
                .backend()
                .state(self.entry.name())?
                .save_session(session)?;
            files.session = Some(copy(session));
            Ok(())
        })
    }

    fn delete_session(&mut self) -> Result<(), StateError> {
        self.commit(|files| {
            self.entry
                .backend()
                .state(self.entry.name())?
                .delete_session()?;
            files.session = None;
            Ok(())
        })
    }
}

impl<B: Backend> SnapshotStore for View<B> {
    fn load(&self) -> Result<Option<Snapshot>, StoreError> {
        self.entry
            .files(|files| files.cache.clone())
            .map_err(store_error)?
    }

    fn save(&mut self, snapshot: &Snapshot) -> Result<(), StoreError> {
        self.commit(|files| {
            let mut disk = self.entry.backend().snapshots(self.entry.name())?;
            disk.save(snapshot).map_err(state_error)?;
            files.cache = Ok(Some(snapshot.clone()));
            Ok(())
        })
        .map_err(store_error)
    }

    fn delete(&mut self) -> Result<(), StoreError> {
        self.commit(|files| {
            // The copy goes first: a signed-out profile shows no cache whatever the delete does.
            files.cache = Ok(None);
            let mut disk = self.entry.backend().snapshots(self.entry.name())?;
            disk.delete().map_err(state_error)
        })
        .map_err(store_error)
    }
}

/// What a sign-out has Vault forget: the cache (`TM-MEM-4`).
pub struct Forget<B>(pub View<B>);

impl<B: Backend> SignOutCleanup for Forget<B> {
    fn forget(&mut self) -> Result<(), StateError> {
        SnapshotStore::delete(&mut self.0).map_err(state_error)
    }
}

/// The commit lock as Identity's state lock: held across the commit of a sign-in or a sign-out.
pub struct Commit<'a, B>(pub &'a Entry<B>);

impl<'a, B: Backend> StateLock for Commit<'a, B> {
    type Guard = MutexGuard<'a, ()>;

    fn acquire(&self) -> Result<Self::Guard, LockError> {
        Ok(self.0.commit_lock())
    }
}
