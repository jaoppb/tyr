//! Serves the agent socket and drives the use cases of Identity, Vault and Keyring through the
//! ports it is given (`crate-layout.md` section 4). It links no adapter that does I/O.
//!
//! Socket rules: `TM-SOCK-1` to `TM-SOCK-6` in `docs/architecture/threat-model.md`. Protocol:
//! `docs/architecture/ipc-contract.md`.

mod backend;
mod background;
mod channel;
mod connection;
mod current;
mod link;
mod listener;
mod memory;
mod profile;
mod reads;
mod scheduler;
mod state;
mod table;
mod token;
mod usecases;
mod writes;

use std::collections::BTreeMap;
use std::fs::{self, DirBuilder, File};
use std::future::Future;
use std::io;
use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use thiserror::Error;
use tokio::net::{UnixListener, UnixStream};
use tokio::runtime::Handle;
use tokio::task::spawn_blocking;
use tyr_identity::LockError;
use tyr_ipc::{SafetyError, check_socket_dir, check_socket_file, current_uid, socket_dir};
use tyr_key_bridge::KdfTurn;
use tyr_keyring::Keyring;
use tyr_keyring_domain::IdleTimeout;
use tyr_vault::{NotificationTiming, SyncTiming};

use crate::listener::PendingSocket;
use crate::state::Agent;
use crate::table::Table;

pub use backend::{Backend, StampFailure};
pub use connection::peer_allowed;
pub use state::{SystemWallClock, TokioClock};
pub use table::MAX_PROFILES;
pub use tyr_key_bridge::KeySlot;

/// Why the agent could not start listening.
#[derive(Debug, Error)]
pub enum StartError {
    /// The socket location failed the safety check.
    #[error("unsafe socket location: {0}")]
    Unsafe(#[from] SafetyError),
    /// A live agent already owns the socket.
    #[error("another agent is already listening on {}", .0.display())]
    AlreadyRunning(PathBuf),
    /// Another process holds the lock of the state directory: a second agent on the same
    /// directory, or an older `tyr` command.
    #[error(
        "another tyr-agent, or an older tyr command, is using the state directory. Stop it, then \
         start tyr-agent again."
    )]
    StateHeld,
    /// The socket or its directory could not be set up.
    #[error("cannot set up {}: {source}", path.display())]
    Io {
        /// The path being set up.
        path: PathBuf,
        /// The underlying error.
        source: io::Error,
    },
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

/// What `config.toml` says for one profile with a table of its own.
#[derive(Debug, Clone, Copy)]
pub struct ProfileSettings {
    /// The idle timeout.
    pub idle_timeout: IdleTimeout,
    /// The sync and the channel.
    pub timings: Timings,
}

/// The settings of every profile, resolved once at start: a profile that is created later uses
/// its table if there was one, else the base.
#[derive(Debug, Clone)]
pub struct Settings {
    /// The settings of a profile with no table. Its idle timeout is the keyring's.
    pub timings: Timings,
    /// The profiles with a table of their own.
    pub profiles: BTreeMap<String, ProfileSettings>,
}

impl Settings {
    fn of(&self, name: &str, base_timeout: IdleTimeout) -> (IdleTimeout, Timings) {
        self.profiles
            .get(name)
            .map_or((base_timeout, self.timings), |own| {
                (own.idle_timeout, own.timings)
            })
    }
}

impl From<Timings> for Settings {
    fn from(timings: Timings) -> Self {
        Self {
            timings,
            profiles: BTreeMap::new(),
        }
    }
}

/// A bound agent socket, ready to serve.
pub struct Server<B: Backend> {
    listener: UnixListener,
    /// The socket file to remove on exit; `None` for an inherited listener, whose file is its
    /// maker's.
    path: Option<PathBuf>,
    table: Arc<Table<B>>,
}

/// A read-only view of the keyring state, for tests that watch the key without sending a request.
#[derive(Clone)]
pub struct StateProbe {
    holds_key: Arc<dyn Fn(&str) -> bool + Send + Sync>,
    forget: Arc<dyn Fn() + Send + Sync>,
}

impl StateProbe {
    /// Whether the agent holds the user key of `default`, without reading the clock or applying
    /// the deadline.
    #[must_use]
    pub fn holds_key(&self) -> bool {
        self.holds_key_of("default")
    }

    /// [`StateProbe::holds_key`] for one profile.
    #[must_use]
    pub fn holds_key_of(&self, profile: &str) -> bool {
        (self.holds_key)(profile)
    }

    /// Forget the copies of the state, so that the next request reads the files again. For tests
    /// whose fake files change under a running agent; the binary never calls it, since memory is
    /// the authority (`local-state.md` section 4).
    #[doc(hidden)]
    pub fn forget_state(&self) {
        (self.forget)();
    }
}

/// Bind the agent socket at `path`.
///
/// Creates the socket's directory (mode `0700`, last level only) when it is missing, refuses an
/// unsafe directory, replaces a dead socket file and refuses a live one. The socket file is
/// created under a restrictive umask (`0177`, which yields mode `0600`) and appears at `path`
/// only once it accepts connections.
///
/// # Errors
///
/// Returns [`StartError`] when the location is unsafe, a live agent owns the socket or setting
/// up the directory or socket fails.
///
/// `settings` says, for each profile, when the agent syncs by itself and holds the notification
/// channel; `keyring` gives the idle timeout of the base and the clocks of every slot.
pub async fn bind<B: Backend>(
    path: &Path,
    keyring: Keyring,
    backend: B,
    settings: impl Into<Settings> + Send,
) -> Result<Server<B>, StartError> {
    let io_error = |source| StartError::Io {
        path: path.to_owned(),
        source,
    };
    let dir = socket_dir(path);
    match check_socket_dir(dir) {
        Err(SafetyError::Missing(_)) => {
            DirBuilder::new()
                .mode(0o700)
                .create(dir)
                .map_err(io_error)?;
            // The creation mode is reduced by the umask; make it exactly 0700 regardless.
            fs::set_permissions(dir, fs::Permissions::from_mode(0o700)).map_err(io_error)?;
            check_socket_dir(dir)?;
        }
        other => other?,
    }

    match check_socket_file(path) {
        Ok(()) => match UnixStream::connect(path).await {
            Ok(_) => return Err(StartError::AlreadyRunning(path.to_owned())),
            Err(e) if e.kind() == io::ErrorKind::ConnectionRefused => {
                fs::remove_file(path).map_err(io_error)?;
            }
            Err(e) => return Err(io_error(e)),
        },
        Err(SafetyError::Missing(_)) => {}
        Err(other) => return Err(other.into()),
    }

    // The state is taken and read before anything is served (`local-state.md` section 8.1). A
    // state error does not stop the start: the requests report it.
    let table = Table::new(Agent::new(backend, keyring), settings.into());
    let loading = Arc::clone(&table);
    let held = spawn_blocking(move || {
        if matches!(loading.agent.hold_directory(), Err(LockError::Busy)) {
            return false;
        }
        loading.start();
        true
    })
    .await;
    if !matches!(held, Ok(true)) {
        return Err(StartError::StateHeld);
    }

    // After the directory step, which needs the owner bits the socket's umask removes.
    let listener = PendingSocket::listen(path)
        .and_then(PendingSocket::publish)
        .map_err(io_error)?;
    Ok(Server {
        listener,
        path: Some(path.to_owned()),
        table,
    })
}

/// Serve one profile on a listener that another process bound (`ipc-contract.md` section 11).
///
/// Nothing is bound, no directory or socket file is created or removed, and no `flock` on the
/// state directory is taken. `backend` must reach the directory of `profile` only. `kdf` is this
/// process's own open description of the file whose `flock` is the turn at the KDF, shared by
/// every worker.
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
    listener
        .set_nonblocking(true)
        .map_err(StartError::Listener)?;
    // Fails for a descriptor that is not a Unix socket, which would fail every accept.
    listener.local_addr().map_err(StartError::Listener)?;
    let listener = UnixListener::from_std(listener).map_err(StartError::Listener)?;
    let agent = Agent::worker(backend, keyring, profile, KdfTurn::shared(kdf));
    let table = Table::new(agent, timings.into());
    let loading = Arc::clone(&table);
    spawn_blocking(move || loading.start())
        .await
        .map_err(|error| StartError::Listener(io::Error::other(error)))?;
    Ok(Server {
        listener,
        path: None,
        table,
    })
}

impl<B: Backend> Server<B> {
    /// A view of the keyring state that does not send a request.
    #[must_use]
    pub fn probe(&self) -> StateProbe {
        let holds = Arc::clone(&self.table);
        let forget = Arc::clone(&self.table);
        StateProbe {
            holds_key: Arc::new(move |name| {
                holds
                    .held(name)
                    .is_some_and(|entry| entry.slot().holds_key())
            }),
            forget: Arc::new(move || forget.unload_all()),
        }
    }

    /// Run `use_memory` on the block of key slots, the only memory a key is held in. Its address
    /// does not change while the server lives, so the caller can protect it, once, while it is
    /// empty (`TM-MEM-9`, `TM-MEM-10`). Call it before [`Server::serve`].
    pub fn with_key_memory<R>(&self, use_memory: impl FnOnce(&[KeySlot]) -> R) -> R {
        use_memory(self.table.agent.slots.all())
    }

    /// Accept connections until `shutdown` completes, then drop every key (`TM-MEM-5`), stop
    /// the tasks of the profiles and remove the socket file.
    pub async fn serve(self, shutdown: impl Future<Output = ()>) {
        let own_uid = current_uid();
        self.table.serve(Handle::current());
        tokio::pin!(shutdown);
        loop {
            tokio::select! {
                () = &mut shutdown => break,
                accepted = self.listener.accept() => match accepted {
                    Ok((stream, _)) => {
                        tokio::spawn(connection::handle(stream, own_uid, Arc::clone(&self.table)));
                    }
                    Err(error) => {
                        tracing::warn!(%error, "accept failed");
                        tokio::time::sleep(Duration::from_millis(50)).await;
                    }
                },
            }
        }
        self.table.shutdown();
        if let Some(path) = &self.path {
            // Best-effort cleanup at shutdown; there is no caller left to report to.
            // arch-lint: allow(no-error-swallowing)
            if let Err(error) = fs::remove_file(path) {
                tracing::warn!(%error, "cannot remove the socket file");
            }
        }
    }
}
