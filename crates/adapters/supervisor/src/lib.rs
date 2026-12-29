//! `tyr-agent-supervisor`: the process on the agent socket (`ipc-contract.md` section 11).
//!
//! It takes the state `lock`, starts and watches one worker per profile and relays each request to
//! the worker of its `profile`. It is generic over how a worker is started ([`Launcher`]), so that
//! the bounds are tested in process.
//!
//! Master passwords and item secrets pass through its memory (`TM-MEM-12`, `TM-SOCK-7`): a line is
//! read into a zeroizing buffer, its envelope only is parsed (`tyr_ipc::parse_route`), and the same
//! bytes are written to the worker.
//!
//! It answers by itself what reaches every profile: `lock` and `sign-out` with `all`, and
//! `profiles`. A `sign-in` under a new name reserves one of the 8 places (`ipc-contract.md` section
//! 11.6). No release ships this crate yet (#240).

mod answers;
mod fanout;
mod launcher;
mod link;
mod relay;
mod sockets;
mod state;
mod table;
mod worker;

use std::collections::BTreeMap;
use std::future::Future;
use std::io;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use thiserror::Error;
use tokio::net::UnixListener;
use tyr_ipc::{
    ClaimError, InheritedError, PendingSocket, check_inherited, claim_socket_path, current_uid,
};

pub use tyr_state_dir::{Error as StateDirError, StateRoot};

pub use launcher::{
    Exit, Launcher, NotificationSettings, Process, Settings, Started, SyncSettings, WorkerSpec,
};

use crate::sockets::PrivateDir;
use crate::state::State;
use crate::table::Table;

/// The build a worker must be of (`ipc-contract.md` section 11.3).
pub const BUILD: &str = env!("CARGO_PKG_VERSION");

/// The settings of every profile, resolved once (`TM-DISK-10`).
#[derive(Debug, Clone)]
pub struct Config {
    /// The settings of a profile with no table of its own.
    pub base: Settings,
    /// The settings of each profile that has one.
    pub profiles: BTreeMap<String, Settings>,
}

impl Config {
    /// The settings of `name`.
    #[must_use]
    pub fn of(&self, name: &str) -> Settings {
        // A profile with no table of its own has the base settings.
        // arch-lint: allow(no-silent-result-drop)
        self.profiles.get(name).copied().unwrap_or(self.base)
    }
}

/// Where the supervisor listens and what it serves.
#[derive(Debug)]
pub struct Options {
    /// The public socket.
    pub socket: PathBuf,
    /// The state directory, or why there is none: every request that needs it answers that.
    pub state: Result<StateRoot, StateDirError>,
    /// The settings of the profiles.
    pub config: Config,
    /// The public socket a service manager passed, already listening at `socket`. The supervisor
    /// checks it and then neither creates, replaces nor removes the file (8.1).
    pub inherited: Option<std::os::unix::net::UnixListener>,
}

/// Why the supervisor could not start.
#[derive(Debug, Error)]
pub enum StartError {
    /// Another process holds the lock of the state directory.
    #[error(
        "another tyr-agent, or an older tyr command, is using the state directory. Stop it, then \
         start tyr-agent again."
    )]
    StateHeld,
    /// The socket the service manager passed cannot be served.
    #[error(transparent)]
    Inherited(#[from] InheritedError),
    /// The public socket cannot be taken.
    #[error(transparent)]
    Socket(#[from] ClaimError),
    /// The private sockets would not fit a socket address.
    #[error("the socket path is too long for the private sockets beside it; use a shorter one")]
    PathTooLong,
    /// The sockets or their directory could not be set up.
    #[error("cannot set up the sockets: {0}")]
    Io(#[from] io::Error),
}

/// A supervisor whose workers were started and whose socket listens.
pub struct Supervisor<L> {
    table: Arc<Table>,
    state: Arc<State<L>>,
    listener: UnixListener,
    socket: PathBuf,
    inherited: bool,
}

impl<L: Launcher> Supervisor<L> {
    /// Start in the order of `ipc-contract.md` section 8.1: the state directory, the migration of
    /// `default`, the profiles, their private sockets and their workers. The public socket listens
    /// once this returns, and [`Supervisor::serve`] accepts on it.
    ///
    /// # Errors
    ///
    /// [`StartError`]; nothing is served then. A state directory that is unsafe or cannot be read
    /// is no such error.
    pub async fn start(options: Options, launcher: L) -> Result<Self, StartError> {
        let socket = options.socket;
        // Where `account.json` is looked for when a reservation ends. With no state directory no
        // sign-in gets that far.
        // arch-lint: allow(no-silent-result-drop)
        let root = options.state.as_ref().ok().cloned();
        // Before the lock and the move of `default`, so that a bad socket changes nothing.
        let passed = match options.inherited {
            Some(listener) => {
                let path = socket.clone();
                Some(
                    blocking(move || check_inherited(&listener, &path).map(|()| listener))
                        .await??,
                )
            }
            None => None,
        };
        let inherited = passed.is_some();
        let (held, private) = {
            let state_root = options.state;
            let path = socket.clone();
            blocking(move || {
                let held = state::Held::take(state_root)?;
                // Before the private files are touched: a live supervisor on this socket owns them.
                // A passed socket is this process's own: a probe would talk to itself.
                if !inherited {
                    claim_socket_path(&path)?;
                }
                let private = PrivateDir::beside(&path)?;
                Ok::<_, StartError>((held, private))
            })
            .await??
        };
        // Listening already, so that a second supervisor refuses before it removes anything.
        let listener = {
            let listener = if let Some(listener) = passed {
                listener
            } else {
                let path = socket.clone();
                blocking(move || PendingSocket::listen(&path).and_then(PendingSocket::publish))
                    .await??
            };
            listener.set_nonblocking(true)?;
            UnixListener::from_std(listener)?
        };
        let remove_public = |socket: &std::path::Path| {
            if !inherited {
                sockets::remove(socket);
            }
        };
        let prepared = blocking(move || private.prepare().map(|()| private)).await?;
        let private = match prepared {
            Ok(private) => private,
            Err(error) => {
                remove_public(&socket);
                return Err(error.into());
            }
        };
        let table = Arc::new(Table::new(private, options.config, root));
        let state = Arc::new(State::new(held, Arc::new(launcher), Arc::clone(&table)));
        // Nothing is served when a private socket cannot be bound.
        if let Err(error) = state.load().await {
            table.stop();
            remove_public(&socket);
            table.private.remove();
            return Err(error.into());
        }
        Ok(Self {
            table,
            state,
            listener,
            socket,
            inherited,
        })
    }

    /// Accept connections until `shutdown` completes, then send `SIGTERM` to every worker, without
    /// waiting for them, and remove the socket files (`TM-MEM-14`).
    pub async fn serve(self, shutdown: impl Future<Output = ()>) {
        let own_uid = current_uid();
        tokio::pin!(shutdown);
        loop {
            tokio::select! {
                () = &mut shutdown => break,
                () = self.state.stop.notified() => break,
                accepted = self.listener.accept() => match accepted {
                    Ok((stream, _)) => {
                        let state = Arc::clone(&self.state);
                        tokio::spawn(relay::handle(stream, own_uid, state));
                    }
                    Err(error) => {
                        tracing::warn!(%error, "accept failed");
                        tokio::time::sleep(Duration::from_millis(50)).await;
                    }
                },
            }
        }
        self.table.stop();
        // The service manager owns a socket it passed.
        if !self.inherited {
            sockets::remove(&self.socket);
        }
        self.table.private.remove();
    }
}

/// Run `work`, which makes blocking calls, off the runtime.
async fn blocking<T: Send + 'static>(work: impl FnOnce() -> T + Send + 'static) -> io::Result<T> {
    tokio::task::spawn_blocking(work)
        .await
        .map_err(io::Error::other)
}
