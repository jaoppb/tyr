//! How a worker is started, as the supervisor is given it: the binary starts processes, the tests
//! run scripts (`ipc-contract.md` section 11.4).

use std::fmt;
use std::fs::File;
use std::future::Future;
use std::io::{self, PipeReader};
use std::os::unix::net::UnixListener;
use std::sync::Arc;
use std::time::Duration;

use tokio::sync::oneshot;

/// The timing of the background sync.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SyncSettings {
    /// The interval.
    pub interval: Duration,
    /// The first retry of a failed sync.
    pub retry_min: Duration,
    /// The longest retry.
    pub retry_max: Duration,
}

/// The timing of the notification channel.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NotificationSettings {
    /// How long notifications are gathered.
    pub debounce: Duration,
    /// The least time between two syncs they ask for.
    pub min_gap: Duration,
    /// The first reconnection.
    pub retry_min: Duration,
    /// The longest reconnection.
    pub retry_max: Duration,
}

/// The resolved settings of one profile. All PUBLIC.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Settings {
    /// The idle timeout.
    pub idle_timeout: Duration,
    /// The timing of the sync.
    pub sync: SyncSettings,
    /// Whether it syncs by itself.
    pub periodic_sync: bool,
    /// The channel, `None` when it is off.
    pub notifications: Option<NotificationSettings>,
}

/// What a worker is given at one start.
#[derive(Debug)]
pub struct WorkerSpec {
    /// The profile it serves.
    pub profile: String,
    /// A duplicate of the listening private socket of the profile.
    pub listener: UnixListener,
    /// The read end of the pipe whose closing ends the worker.
    pub lifeline: PipeReader,
    /// An open description of the `kdf` file of its own.
    pub kdf: File,
    /// Its settings.
    pub settings: Settings,
}

/// How a worker ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Exit {
    /// It exited with this status.
    Code(i32),
    /// This signal ended it.
    Signal(i32),
    /// The launcher cannot say.
    Unknown,
}

impl fmt::Display for Exit {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Code(code) => write!(f, "status {code}"),
            Self::Signal(signal) => write!(f, "signal {signal}"),
            Self::Unknown => f.write_str("unknown"),
        }
    }
}

/// A started worker. Neither call waits, and neither signals a process that was reaped.
pub trait Process: Send + Sync {
    /// Its process id, for the log.
    fn id(&self) -> u32;
    /// `SIGKILL`.
    fn kill(&self);
    /// `SIGTERM`.
    fn terminate(&self);
}

/// A worker that was started.
pub struct Started {
    /// To signal it.
    pub process: Arc<dyn Process>,
    /// Completes when it has ended. A dropped sender counts as an end.
    pub exit: oneshot::Receiver<Exit>,
}

/// How workers are started.
pub trait Launcher: Send + Sync + 'static {
    /// Start one worker. An error says why it cannot start, in words that hold no path.
    fn start(&self, spec: WorkerSpec) -> impl Future<Output = io::Result<Started>> + Send;
}
