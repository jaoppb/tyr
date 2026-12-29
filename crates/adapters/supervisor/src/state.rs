//! What is above the profiles (`local-state.md` sections 8.1 and 8.2): the `lock` held, the
//! migration of `default`, the look for the profiles, and the defect of any of them with its retry.
//! No state file is read.

use std::io;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::Duration;

use tyr_ipc::is_profile_name;
use tyr_state_dir::{DEFAULT_PROFILE, Error, Migration, StateGuard, StateRoot};

use crate::sockets::PROFILES_MAX;
use crate::table::{Hold, Reservation, Slot, Table};
use crate::{Launcher, StartError, worker};

/// A defect the supervisor holds.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Defect {
    /// Of the state directory, of `lock` or of `profiles`: every profile is in the error mode.
    All(Error),
    /// Of the migration: `default` is.
    Default(Error),
}

/// The state directory and the lock on it.
pub struct Held {
    root: Option<StateRoot>,
    guard: Option<StateGuard>,
    defect: Option<Defect>,
}

impl Held {
    /// Take the state lock, trying once. Only another holder stops the start.
    pub fn take(state: Result<StateRoot, Error>) -> Result<Self, StartError> {
        let mut held = Self {
            root: None,
            guard: None,
            defect: None,
        };
        match state {
            Ok(root) => {
                match root.lock(Duration::ZERO) {
                    Ok(guard) => held.guard = Some(guard),
                    Err(Error::Busy) => return Err(StartError::StateHeld),
                    Err(error) => held.defect = Some(Defect::All(error)),
                }
                held.root = Some(root);
            }
            Err(error) => held.defect = Some(Defect::All(error)),
        }
        Ok(held)
    }

    /// Run the steps after the lock and give the profiles to serve.
    fn steps(&mut self) -> Vec<String> {
        let Some(root) = self.root.clone() else {
            return Vec::new();
        };
        if self.guard.is_none() {
            match root.lock(Duration::ZERO) {
                Ok(guard) => self.guard = Some(guard),
                Err(error) => {
                    if error == Error::Busy {
                        tracing::warn!("another process owns the state directory");
                    }
                    self.defect = Some(Defect::All(error));
                    return Vec::new();
                }
            }
        }
        let migrated = self.guard.as_ref().map(|guard| root.migrate_default(guard));
        self.defect = match migrated {
            Some(Err(error)) => {
                tracing::warn!(profile = DEFAULT_PROFILE, %error, "cannot move the state");
                Some(Defect::Default(error))
            }
            Some(Ok(Migration::LeftInBoth)) => {
                tracing::warn!(
                    profile = DEFAULT_PROFILE,
                    "the state is in the old place and in profiles/default; the old files are \
                     left, remove them"
                );
                None
            }
            _ => None,
        };
        match profiles(&root) {
            Ok(mut names) => {
                if matches!(self.defect, Some(Defect::Default(_))) {
                    names.retain(|name| name != DEFAULT_PROFILE);
                }
                names
            }
            Err(error) => {
                self.defect = Some(Defect::All(error));
                Vec::new()
            }
        }
    }
}

/// The profiles that exist: `default` first, then by name, at most 8. One whose `account.json`
/// cannot be looked for counts as existing.
fn profiles(root: &StateRoot) -> Result<Vec<String>, Error> {
    let mut names = root.profile_names()?;
    // One that cannot be looked for counts as existing (`local-state.md` section 8.2).
    // arch-lint: allow(no-silent-result-drop)
    names.retain(|name| is_profile_name(name) && root.account_exists(name).unwrap_or(true));
    // Sorted already, and the sort is stable.
    names.sort_by_key(|name| name != DEFAULT_PROFILE);
    let most = usize::from(PROFILES_MAX);
    if names.len() > most {
        tracing::warn!(left_out = names.len() - most, "too many profiles");
        names.truncate(most);
    }
    Ok(names)
}

/// The state above the profiles and what starts their workers.
pub struct State<L> {
    held: Arc<Mutex<Held>>,
    /// The defect as it was last found, read without waiting for a retry.
    defect: Mutex<Option<Defect>>,
    retry: tokio::sync::Mutex<()>,
    launcher: Arc<L>,
    pub table: Arc<Table>,
    /// A `stop` request was answered (`ipc-contract.md` section 6.26).
    pub stop: tokio::sync::Notify,
}

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    // Both values are replaced whole.
    // arch-lint: allow(no-silent-result-drop)
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

impl<L: Launcher> State<L> {
    pub fn new(held: Held, launcher: Arc<L>, table: Arc<Table>) -> Self {
        Self {
            defect: Mutex::new(held.defect),
            held: Arc::new(Mutex::new(held)),
            retry: tokio::sync::Mutex::new(()),
            launcher,
            table,
            stop: tokio::sync::Notify::new(),
        }
    }

    /// The migration, the profiles, their sockets and their workers. An error is a private
    /// socket that could not be bound; the other profiles are served.
    pub async fn load(&self) -> io::Result<()> {
        let held = Arc::clone(&self.held);
        let table = Arc::clone(&self.table);
        let loaded = crate::blocking(move || {
            let mut held = lock(&held);
            let names = held.steps();
            let mut slots = Vec::new();
            let mut unbound = Ok(());
            for name in names {
                match table.add(&name) {
                    Ok(slot) => slots.extend(slot),
                    // Logging is the handling: there is no caller to report to.
                    // arch-lint: allow(no-error-swallowing)
                    Err(error) => {
                        tracing::warn!(profile = %name, %error, "cannot bind the private socket");
                        unbound = Err(error);
                    }
                }
            }
            (held.defect, slots, unbound)
        })
        .await;
        let (defect, slots, unbound) = loaded?;
        *lock(&self.defect) = defect;
        for slot in slots {
            let launcher = Arc::clone(&self.launcher);
            tokio::spawn(worker::run(launcher, Arc::clone(&self.table), slot));
        }
        unbound
    }

    /// The place of a `sign-in` of `name`, with a worker kept for a new one. `None` when 8 are
    /// taken or reserved.
    pub async fn reserve(&self, name: &str) -> io::Result<Option<Reservation>> {
        let table = Arc::clone(&self.table);
        let name = name.to_owned();
        let reservation = crate::blocking(move || table.reserve(&name)).await??;
        if let Some(Reservation {
            slot, new: true, ..
        }) = &reservation
        {
            let launcher = Arc::clone(&self.launcher);
            tokio::spawn(worker::run(
                launcher,
                Arc::clone(&self.table),
                Arc::clone(slot),
            ));
        }
        Ok(reservation)
    }

    /// The place of `name` for one request, see [`Table::hold`].
    pub async fn hold(&self, name: &str) -> io::Result<Option<(Arc<Slot>, Option<Hold>)>> {
        match self.table.get(name) {
            Some(slot) if !slot.reserved() => Ok(Some((slot, None))),
            None => Ok(None),
            Some(_) => {
                let table = Arc::clone(&self.table);
                let name = name.to_owned();
                crate::blocking(move || table.hold(&name)).await
            }
        }
    }

    /// The defect above the profiles, or of `default`, as it was last found.
    pub fn defect(&self) -> Option<Defect> {
        *lock(&self.defect)
    }

    /// The defect that a request for `name` that needs the state answers, after the steps were run
    /// again.
    pub async fn defect_for(&self, name: &str) -> Option<Error> {
        let applies = |defect: Option<Defect>| match defect {
            Some(Defect::All(error)) => Some(error),
            Some(Defect::Default(error)) if name == DEFAULT_PROFILE => Some(error),
            _ => None,
        };
        applies(*lock(&self.defect))?;
        let _turn = self.retry.lock().await;
        // Another request may have repaired it while this one waited.
        if applies(*lock(&self.defect)).is_some() {
            // The request is answered from what was found; the next one tries again.
            // arch-lint: allow(no-error-swallowing)
            if let Err(error) = self.load().await {
                tracing::warn!(%error, "the profiles were not all read");
            }
        }
        applies(*lock(&self.defect))
    }
}
