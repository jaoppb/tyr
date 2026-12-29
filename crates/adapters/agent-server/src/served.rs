//! The one profile this process serves and the tasks that work for it.

use std::sync::{Arc, Mutex, MutexGuard};

use tokio::runtime::Handle;
use tokio::task::JoinHandle;

use crate::backend::Backend;
use crate::background::spawn_scheduler;
use crate::link::spawn_channel;
use crate::state::{Entry, spawn_watcher};

pub struct Served<B: Backend> {
    entry: Arc<Entry<B>>,
    tasks: Mutex<Vec<JoinHandle<()>>>,
}

fn guard<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    match mutex.lock() {
        Ok(guard) => guard,
        Err(poisoned) => poisoned.into_inner(),
    }
}

impl<B: Backend> Served<B> {
    pub fn new(entry: Arc<Entry<B>>) -> Arc<Self> {
        Arc::new(Self {
            entry,
            tasks: Mutex::default(),
        })
    }

    pub fn name(&self) -> &str {
        self.entry.name()
    }

    /// The profile, whether or not it exists yet: a sign-in creates it.
    pub fn entry(&self) -> Arc<Entry<B>> {
        Arc::clone(&self.entry)
    }

    /// The profile when it exists. `default` always does.
    pub fn held(&self) -> Option<Arc<Entry<B>>> {
        (self.name() == crate::state::DEFAULT || self.entry.is_known()).then(|| self.entry())
    }

    /// The profile when it has an account or a state that cannot be read.
    pub fn existing(&self) -> Option<Arc<Entry<B>>> {
        self.entry.is_known().then(|| self.entry())
    }

    /// Read the state of the profile (`local-state.md` section 8.1). A state error does not stop
    /// the start: the requests report it.
    pub fn start(&self) {
        // arch-lint: allow(no-error-swallowing)
        if let Err(error) = self.entry.load_logged() {
            self.entry
                .span()
                .in_scope(|| tracing::debug!(%error, "the state cannot be used"));
        }
    }

    /// Run the tasks of the profile.
    pub fn serve(&self, runtime: &Handle) {
        let _runtime = runtime.enter();
        *guard(&self.tasks) = vec![
            spawn_watcher(self.entry()),
            spawn_scheduler(self.entry()),
            spawn_channel(self.entry()),
        ];
    }

    /// Drop the key.
    pub fn drop_key(&self) {
        self.entry.slot().lock();
        self.entry.rearm();
    }

    /// Lock for good and end every task: the worker is shutting down (`TM-MEM-5`). A sync in
    /// flight runs on its own thread and is not waited for (`TM-MEM-14`).
    pub fn shutdown(&self) {
        // The key goes first; a KDF still running finishes on its thread and its result is
        // dropped.
        self.entry.slot().stop();
        for task in guard(&self.tasks).iter() {
            task.abort();
        }
        self.entry.channel.stop();
    }
}
