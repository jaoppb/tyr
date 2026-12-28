//! Serves one profile on a socket that another process bound, and drives the use cases of
//! Identity, Vault and Keyring through the ports it is given (`crate-layout.md` section 4). It
//! links no adapter that does I/O.
//!
//! Socket rules: `TM-SOCK-3` in `docs/architecture/threat-model.md`; the rest are the
//! supervisor's. Protocol: `docs/architecture/ipc-contract.md`.

mod backend;
mod background;
mod channel;
mod connection;
mod current;
mod link;
mod memory;
mod profile;
mod reads;
mod scheduler;
mod served;
mod state;
mod token;
mod usecases;
mod writes;

use std::fs::File;
use std::future::Future;
use std::io;
use std::sync::Arc;
use std::time::Duration;

use thiserror::Error;
use tokio::net::UnixListener;
use tokio::runtime::Handle;
use tokio::task::spawn_blocking;
use tyr_ipc::current_uid;
use tyr_key_bridge::KdfTurn;
use tyr_keyring::Keyring;
use tyr_vault::{NotificationTiming, SyncTiming};

use crate::served::Served;
use crate::state::{Agent, Entry};

pub use backend::{Backend, StampFailure};
pub use connection::peer_allowed;
pub use state::{SystemWallClock, TokioClock};
pub use tyr_key_bridge::KeySlot;

/// Why the profile could not be served.
#[derive(Debug, Error)]
pub enum StartError {
    /// The inherited listener cannot be served.
    #[error("cannot serve the inherited socket: {0}")]
    Listener(io::Error),
}

/// When the agent syncs by itself and holds the notification channel.
#[derive(Debug, Clone, Copy)]
pub struct Timings {
    /// The interval and the retry of the sync. The retry applies to a sync a notification asked
    /// for even with `periodic` off.
    pub sync: SyncTiming,
    /// `agent.sync.enabled`.
    pub periodic: bool,
    /// The notification channel, `None` when `agent.notifications.enabled` is `false`.
    pub notifications: Option<NotificationTiming>,
}

impl Timings {
    /// No periodic sync and no channel: the agent sends only what a request asks for.
    #[must_use]
    pub const fn off() -> Self {
        Self {
            sync: SyncTiming {
                interval: Duration::from_hours(1),
                retry_min: Duration::from_mins(1),
                retry_max: Duration::from_hours(1),
            },
            periodic: false,
            notifications: None,
        }
    }
}

/// A profile on its socket, ready to serve.
pub struct Server<B: Backend> {
    listener: UnixListener,
    served: Arc<Served<B>>,
}

/// A read-only view of the keyring state, for tests that watch the key without sending a request.
#[derive(Clone)]
pub struct StateProbe {
    holds_key: Arc<dyn Fn() -> bool + Send + Sync>,
    forget: Arc<dyn Fn() + Send + Sync>,
}

impl StateProbe {
    /// Whether the profile holds its user key, without reading the clock or applying the
    /// deadline.
    #[must_use]
    pub fn holds_key(&self) -> bool {
        (self.holds_key)()
    }

    /// Forget the copies of the state, so that the next request reads the files again. For tests
    /// whose fake files change under a running agent; the binary never calls it, since memory is
    /// the authority (`local-state.md` section 4).
    #[doc(hidden)]
    pub fn forget_state(&self) {
        (self.forget)();
    }
}

/// The blocking listener as one of the runtime.
fn tokio_listener(listener: std::os::unix::net::UnixListener) -> io::Result<UnixListener> {
    listener.set_nonblocking(true)?;
    UnixListener::from_std(listener)
}

/// Serve one profile on a listener that another process bound (`ipc-contract.md` section 11).
///
/// Nothing is bound, no directory or socket file is created or removed, and no `flock` on the
/// state directory is taken. `backend` must reach the directory of `profile` only. `keyring` gives
/// the idle timeout and the clocks of the one key slot, `timings` when the agent syncs by itself
/// and holds the notification channel. `kdf` is this process's own open description of the file
/// whose `flock` is the turn at the KDF, shared by every worker.
///
/// # Errors
///
/// Returns [`StartError::Listener`] when `listener` cannot be served or the state cannot be read.
pub async fn inherited<B: Backend>(
    listener: std::os::unix::net::UnixListener,
    profile: &str,
    keyring: Keyring,
    backend: B,
    timings: Timings,
    kdf: File,
) -> Result<Server<B>, StartError> {
    // Fails for a descriptor that is not a Unix socket, which would fail every accept.
    listener.local_addr().map_err(StartError::Listener)?;
    let listener = tokio_listener(listener).map_err(StartError::Listener)?;
    let agent = Arc::new(Agent {
        turn: KdfTurn::shared(kdf),
        backend,
    });
    let served = Served::new(Entry::new(agent, profile, keyring, timings));
    let loading = Arc::clone(&served);
    spawn_blocking(move || loading.start())
        .await
        .map_err(|error| StartError::Listener(io::Error::other(error)))?;
    Ok(Server { listener, served })
}

impl<B: Backend> Server<B> {
    /// A view of the keyring state that does not send a request.
    #[must_use]
    pub fn probe(&self) -> StateProbe {
        let holds = Arc::clone(&self.served);
        let forget = Arc::clone(&self.served);
        StateProbe {
            holds_key: Arc::new(move || holds.entry().slot().holds_key()),
            forget: Arc::new(move || forget.entry().unload()),
        }
    }

    /// Run `use_memory` on the key slot, the only memory a key is held in. Its address does not
    /// change while the server lives, so the caller can protect it, once, while it is empty
    /// (`TM-MEM-9`, `TM-MEM-10`). Call it before [`Server::serve`].
    pub fn with_key_memory<R>(&self, use_memory: impl FnOnce(&[KeySlot]) -> R) -> R {
        let slot = self.served.entry().slot();
        use_memory(std::slice::from_ref(&*slot))
    }

    /// Accept connections until `shutdown` completes, then drop the key (`TM-MEM-5`) and stop the
    /// tasks of the profile.
    pub async fn serve(self, shutdown: impl Future<Output = ()>) {
        let own_uid = current_uid();
        self.served.serve(&Handle::current());
        tokio::pin!(shutdown);
        loop {
            tokio::select! {
                () = &mut shutdown => break,
                accepted = self.listener.accept() => match accepted {
                    Ok((stream, _)) => {
                        tokio::spawn(connection::handle(stream, own_uid, Arc::clone(&self.served)));
                    }
                    Err(error) => {
                        tracing::warn!(%error, "accept failed");
                        tokio::time::sleep(Duration::from_millis(50)).await;
                    }
                },
            }
        }
        self.served.shutdown();
    }
}
