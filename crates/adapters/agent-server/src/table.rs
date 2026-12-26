//! The profile table (`local-state.md` sections 2.1 and 6.3): which profiles exist, the limit of 8
//! and the tasks of each. Its lock is held for a lookup or for one change of an entry, in memory
//! only, never across a disk or a network call. The order, wherever more than one is held: the
//! queue of a profile, its token refresh, its commit lock, this table, the mutex of its slot.

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex, MutexGuard, OnceLock};

use tokio::runtime::Handle;
use tokio::task::JoinHandle;
use tyr_identity::{LockError, StateError};
use tyr_ipc::is_profile_name;

use crate::Settings;
use crate::backend::Backend;
use crate::background::spawn_scheduler;
use crate::link::spawn_channel;
use crate::state::{Agent, DEFAULT, Entry, spawn_watcher};

/// The most profiles one agent holds, `default` included when it exists (M7 of #66).
pub const MAX_PROFILES: usize = 8;

struct Member<B> {
    entry: Arc<Entry<B>>,
    /// The sign-ins under way, which keep a pending entry in the table.
    signing_in: usize,
    tasks: Vec<JoinHandle<()>>,
}

pub struct Table<B: Backend> {
    pub agent: Arc<Agent<B>>,
    settings: Settings,
    members: Mutex<BTreeMap<String, Member<B>>>,
    /// The defect above the profiles (8.2): the state directory, `lock` or `profiles`.
    above: Mutex<Option<StateError>>,
    /// One discovery at a time.
    discovering: Mutex<()>,
    /// Where the tasks of a profile run, once the server serves.
    runtime: OnceLock<Handle>,
}

fn guard<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    match mutex.lock() {
        Ok(guard) => guard,
        Err(poisoned) => poisoned.into_inner(),
    }
}

/// A pending sign-in: while it lives, its entry stays in the table. Dropped with no account
/// written, the profile is as it was before (6.5).
pub struct Ticket<B: Backend> {
    table: Arc<Table<B>>,
    pub entry: Arc<Entry<B>>,
}

impl<B: Backend> Drop for Ticket<B> {
    fn drop(&mut self) {
        self.table.sign_in_ended(&self.entry);
    }
}

impl<B: Backend> Table<B> {
    pub fn new(agent: Arc<Agent<B>>, settings: Settings) -> Arc<Self> {
        // The member that always stays: the profile of a worker, else `default`.
        // The one agent has no profile of its own.
        // arch-lint: allow(no-silent-result-drop)
        let name = agent.only.clone().unwrap_or_else(|| DEFAULT.into());
        let first = Entry::new(&agent, &name, &settings);
        let member = Member {
            entry: first,
            signing_in: 0,
            tasks: Vec::new(),
        };
        Arc::new(Self {
            agent,
            settings,
            members: Mutex::new(BTreeMap::from([(String::from(name), member)])),
            above: Mutex::new(None),
            discovering: Mutex::new(()),
            runtime: OnceLock::new(),
        })
    }

    /// Read the state of every profile there is, `default` first and then by name (8.1). A state
    /// error does not stop the start: the requests report it.
    pub fn start(&self) {
        // The one agent has no profile of its own.
        // arch-lint: allow(no-silent-result-drop)
        let name = self.agent.only.as_deref().unwrap_or(DEFAULT);
        let first = guard(&self.members)
            .get(name)
            .map(|member| Arc::clone(&member.entry));
        if let Some(entry) = first {
            // arch-lint: allow(no-error-swallowing)
            if let Err(error) = entry.load_logged() {
                entry
                    .span()
                    .in_scope(|| tracing::debug!(%error, "the state cannot be used"));
            }
        }
        // A worker looks for no other profile.
        if self.agent.only.is_none() {
            self.discover();
        }
    }

    /// Find the named profiles and read them.
    fn discover(&self) {
        let _one = guard(&self.discovering);
        let found = self
            .agent
            .hold_directory()
            .map_err(|error| match error {
                LockError::Busy => {
                    tracing::warn!("another process owns the state directory");
                    StateError::Unreadable
                }
                LockError::State(error) => error,
            })
            .and_then(|()| self.agent.backend.profile_names());
        let names = match found {
            Ok(names) => names,
            Err(error) => {
                *guard(&self.above) = Some(error);
                return;
            }
        };
        let mut left_out = 0_usize;
        for name in names {
            if name == DEFAULT
                || !is_profile_name(&name)
                || guard(&self.members).contains_key(&name)
            {
                continue;
            }
            if self.count() >= MAX_PROFILES {
                left_out += 1;
                continue;
            }
            let entry = Entry::new(&self.agent, &name, &self.settings);
            // arch-lint: allow(no-error-swallowing)
            if let Err(error) = entry.load_logged() {
                entry
                    .span()
                    .in_scope(|| tracing::debug!(%error, "the state cannot be used"));
            }
            // A directory with no account is not a profile.
            if entry.is_known() {
                self.insert(&mut guard(&self.members), &name, entry, 0);
            }
        }
        if left_out > 0 {
            tracing::warn!(
                count = left_out,
                "more than 8 profiles on disk; some are left out"
            );
        }
        // Only now: until the profiles are read, a request for one still answers the defect, and
        // no sign-in can put an entry in the table beside this discovery.
        *guard(&self.above) = None;
    }

    /// Find the profiles again when the defect was above them: at a request that needs the state.
    pub fn repair(&self) {
        if self.above().is_some() {
            self.discover();
        }
    }

    /// The defect above the profiles.
    pub fn above(&self) -> Option<StateError> {
        *guard(&self.above)
    }

    fn insert(
        &self,
        members: &mut BTreeMap<String, Member<B>>,
        name: &str,
        entry: Arc<Entry<B>>,
        signing_in: usize,
    ) {
        let tasks = self
            .runtime
            .get()
            .map_or_else(Vec::new, |runtime| spawn_tasks(runtime, &entry));
        members.insert(
            name.to_owned(),
            Member {
                entry,
                signing_in,
                tasks,
            },
        );
    }

    /// Run the tasks of every profile, now and of those that come.
    pub fn serve(&self, runtime: Handle) {
        let mut members = guard(&self.members);
        for member in members.values_mut() {
            member.tasks = spawn_tasks(&runtime, &member.entry);
        }
        // Set under the lock of the table, so that no profile is added between the two.
        // arch-lint: allow(no-silent-result-drop)
        self.runtime.set(runtime).ok();
        drop(members);
    }

    /// The entry of `name`: the profile when it exists, or `default`. Anything else has no state:
    /// its requests are answered as for a profile with no session (`ipc-contract.md` 6.1).
    pub fn lookup(&self, name: Option<&str>) -> Arc<Entry<B>> {
        // No name is the default profile; a name the agent does not hold has an entry with no
        // state.
        // arch-lint: allow(no-silent-result-drop)
        let name = name.unwrap_or(DEFAULT);
        // arch-lint: allow(no-silent-result-drop)
        self.held(name)
            // arch-lint: allow(no-silent-result-drop)
            .unwrap_or_else(|| Entry::absent(&self.agent, name, &self.settings, self.above()))
    }

    /// The profile the agent holds under `name`; `default` always.
    pub fn held(&self, name: &str) -> Option<Arc<Entry<B>>> {
        guard(&self.members)
            .get(name)
            .filter(|member| name == DEFAULT || member.entry.is_known())
            .map(|member| Arc::clone(&member.entry))
    }

    /// Every profile that exists, by name.
    pub fn existing(&self) -> Vec<Arc<Entry<B>>> {
        guard(&self.members)
            .values()
            .filter(|member| member.entry.is_known())
            .map(|member| Arc::clone(&member.entry))
            .collect()
    }

    /// The profiles that exist or were admitted.
    fn count(&self) -> usize {
        counted(&guard(&self.members))
    }

    /// Put the entry of a sign-in of `name` in the table, pending when the profile is new.
    ///
    /// # Errors
    ///
    /// The defect above the profiles, for a name the agent does not hold.
    pub fn begin_sign_in(self: &Arc<Self>, name: Option<&str>) -> Result<Ticket<B>, StateError> {
        // arch-lint: allow(no-silent-result-drop)
        let name = name.unwrap_or(DEFAULT);
        let above = self.above();
        let mut members = guard(&self.members);
        let entry = if let Some(member) = members.get_mut(name) {
            member.signing_in += 1;
            Arc::clone(&member.entry)
        } else {
            if let Some(error) = above {
                return Err(error);
            }
            let entry = Entry::pending(&self.agent, name, &self.settings);
            self.insert(&mut members, name, Arc::clone(&entry), 1);
            entry
        };
        drop(members);
        Ok(Ticket {
            table: Arc::clone(self),
            entry,
        })
    }

    /// Whether a sign-in of `entry` would create a ninth profile.
    pub fn is_full_for(&self, entry: &Entry<B>) -> bool {
        !entry.is_known() && self.count() >= MAX_PROFILES
    }

    /// Step 3 of a sign-in (6.5): admit a profile that does not exist yet and give it a slot.
    /// `false` when 8 exist already.
    pub fn admit(&self, entry: &Entry<B>) -> bool {
        let members = guard(&self.members);
        if entry.is_known() || entry.is_admitted() {
            return true;
        }
        if counted(&members) >= MAX_PROFILES || !entry.ensure_slot() {
            return false;
        }
        entry.set_admitted(true);
        true
    }

    fn sign_in_ended(&self, entry: &Entry<B>) {
        let mut members = guard(&self.members);
        let Some(member) = members.get_mut(entry.name()) else {
            return;
        };
        member.signing_in = member.signing_in.saturating_sub(1);
        if member.signing_in > 0 || entry.is_known() {
            return;
        }
        entry.set_admitted(false);
        entry.release_slot();
        if entry.name() != DEFAULT
            && self.agent.only.is_none()
            && let Some(member) = members.remove(entry.name())
        {
            stop(&member);
        }
    }

    /// Drop every key: the slots, one mutex at a time, not the table (K2).
    pub fn lock_all(&self) {
        for slot in self.agent.slots.all() {
            slot.lock();
        }
        for entry in self.existing() {
            entry.rearm();
        }
    }

    /// Lock for good and end every task: the agent is shutting down (`TM-MEM-5`).
    pub fn shutdown(&self) {
        // The keys go first; a KDF still running finishes on its thread and its result is dropped.
        for slot in self.agent.slots.all() {
            slot.stop();
        }
        for member in guard(&self.members).values() {
            stop(member);
        }
    }

    /// Forget every copy in memory, for tests whose fake files change.
    pub fn unload_all(&self) {
        let entries: Vec<_> = guard(&self.members)
            .values()
            .map(|member| Arc::clone(&member.entry))
            .collect();
        for entry in entries {
            entry.unload();
        }
    }
}

fn counted<B>(members: &BTreeMap<String, Member<B>>) -> usize {
    members
        .values()
        .filter(|member| member.entry.is_known() || member.entry.is_admitted())
        .count()
}

/// End the tasks of a profile, waiting for none of them: a sync in flight runs on its own thread
/// (`TM-MEM-14`).
fn stop<B>(member: &Member<B>) {
    for task in &member.tasks {
        task.abort();
    }
    member.entry.channel.stop();
}

fn spawn_tasks<B: Backend>(runtime: &Handle, entry: &Arc<Entry<B>>) -> Vec<JoinHandle<()>> {
    let _runtime = runtime.enter();
    vec![
        spawn_watcher(Arc::clone(entry)),
        spawn_scheduler(Arc::clone(entry)),
        spawn_channel(Arc::clone(entry)),
    ]
}
