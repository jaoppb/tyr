//! The workers as processes (`ipc-contract.md` section 11.4).
//!
//! Every fork happens on one thread, `starter`, which lives as long as the process: the
//! parent-death signal of Linux follows the thread that forked. That thread owns every `Child` and
//! reaps them when it is told of a `SIGCHLD`. A kill does not go through it.

use std::io;
use std::os::unix::process::ExitStatusExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, ExitStatus, Stdio};
use std::sync::mpsc::{self, Receiver, Sender};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::thread::{self, ThreadId};

use rustix::process::{Pid, Signal, kill_process};
use tokio::sync::oneshot;
use tyr_hardening::ProgramError;
use tyr_supervisor::{Exit, Launcher, Process, Started, WorkerSpec};

use crate::settings::flags;

/// The file of the worker, beside the supervisor's own (D5).
const PROGRAM: &str = "tyr-agent-worker";

/// The program of the worker beside the supervisor's, when it may be started (D5).
pub fn check_worker(directory: &Path) -> Result<PathBuf, ProgramError> {
    tyr_hardening::check_program(&directory.join(PROGRAM))
}

enum Message {
    Start(Box<WorkerSpec>, oneshot::Sender<io::Result<Started>>),
    Reap,
}

/// The reaping and the signalling of one pid, which never overlap.
struct Worker {
    pid: Pid,
    reaped: Mutex<bool>,
}

impl Worker {
    fn reaped(&self) -> MutexGuard<'_, bool> {
        // The flag is set in one step.
        // arch-lint: allow(no-silent-result-drop)
        self.reaped.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// A pid that was reaped may be another process by now, and is never signalled.
    fn signal(&self, signal: Signal) {
        let reaped = self.reaped();
        if !*reaped {
            // A child that ended and is not reaped yet takes the signal without effect.
            // arch-lint: allow(no-error-swallowing)
            if let Err(error) = kill_process(self.pid, signal) {
                tracing::warn!(%error, "cannot signal a worker");
            }
        }
    }
}

impl Process for Worker {
    fn id(&self) -> u32 {
        self.pid.as_raw_nonzero().get().cast_unsigned()
    }

    fn kill(&self) {
        self.signal(Signal::KILL);
    }

    fn terminate(&self) {
        self.signal(Signal::TERM);
    }
}

struct Running {
    child: Child,
    worker: Arc<Worker>,
    exit: Option<oneshot::Sender<Exit>>,
}

/// What runs on the starter thread.
struct Starter {
    directory: PathBuf,
    thread: ThreadId,
    children: Vec<Running>,
}

impl Starter {
    fn run(mut self, messages: &Receiver<Message>) {
        while let Ok(message) = messages.recv() {
            match message {
                Message::Start(spec, reply) => {
                    let started = self.start(*spec);
                    // Nobody waits when the supervisor is stopping.
                    // arch-lint: allow(no-silent-result-drop)
                    reply.send(started).ok();
                }
                Message::Reap => self.reap(),
            }
        }
    }

    /// Check the program and fork it, on the starter thread only.
    fn start(&mut self, spec: WorkerSpec) -> io::Result<Started> {
        if thread::current().id() != self.thread {
            return Err(io::Error::other(
                "a worker is started by the starter thread only",
            ));
        }
        let program = check_worker(&self.directory).map_err(io::Error::other)?;
        let mut command = Command::new(program);
        // The environment is inherited as it is, and stderr with it.
        command.stdin(Stdio::null()).stdout(Stdio::null());
        for variable in crate::activation::VARIABLES {
            command.env_remove(variable);
        }
        let descriptors = vec![spec.listener.into(), spec.lifeline.into(), spec.kdf.into()];
        let numbers = tyr_hardening::pass_descriptors(&mut command, descriptors)?;
        command
            .arg(format!("--profile={}", spec.profile))
            .arg(format!("--listen-fd={}", numbers[0]))
            .arg(format!("--lifeline-fd={}", numbers[1]))
            .arg(format!("--kdf-fd={}", numbers[2]))
            .arg(format!("--supervisor-pid={}", std::process::id()))
            .args(flags(&spec.settings));
        let child = command.spawn()?;
        let pid = i32::try_from(child.id())
            // A pid that does not fit is reported below.
            // arch-lint: allow(no-silent-result-drop)
            .ok()
            .and_then(Pid::from_raw)
            .ok_or_else(|| io::Error::from(io::ErrorKind::InvalidData))?;
        let worker = Arc::new(Worker {
            pid,
            reaped: Mutex::new(false),
        });
        let (ended, exit) = oneshot::channel();
        self.children.push(Running {
            child,
            worker: Arc::clone(&worker),
            exit: Some(ended),
        });
        Ok(Started {
            process: worker,
            exit,
        })
    }

    fn reap(&mut self) {
        self.children.retain_mut(|running| {
            // Held across the wait, so that no signal reaches a pid that was just freed.
            let mut reaped = running.worker.reaped();
            let status = match running.child.try_wait() {
                Ok(Some(status)) => status,
                Ok(None) => return true,
                // Kept, and tried again at the next signal.
                // arch-lint: allow(no-error-swallowing)
                Err(error) => {
                    tracing::warn!(%error, "cannot reap a worker");
                    return true;
                }
            };
            *reaped = true;
            drop(reaped);
            if let Some(exit) = running.exit.take() {
                // Nobody waits when the supervisor is stopping.
                // arch-lint: allow(no-silent-result-drop)
                exit.send(describe(status)).ok();
            }
            false
        });
    }
}

fn describe(status: ExitStatus) -> Exit {
    status
        .code()
        .map(Exit::Code)
        .or_else(|| status.signal().map(Exit::Signal))
        // Neither: the status says nothing more.
        // arch-lint: allow(no-silent-result-drop)
        .unwrap_or(Exit::Unknown)
}

/// The handle of the starter thread.
#[derive(Clone)]
pub struct Processes {
    messages: Sender<Message>,
}

impl Processes {
    /// Create the thread, for workers in `directory`. Called before the runtime is built.
    pub fn new(directory: PathBuf) -> io::Result<Self> {
        let (messages, received) = mpsc::channel();
        thread::Builder::new()
            .name("starter".to_owned())
            .spawn(move || {
                let starter = Starter {
                    directory,
                    thread: thread::current().id(),
                    children: Vec::new(),
                };
                starter.run(&received);
            })?;
        Ok(Self { messages })
    }

    /// A `SIGCHLD` arrived.
    pub fn reap(&self) {
        // The thread ends only with the process.
        // arch-lint: allow(no-silent-result-drop)
        self.messages.send(Message::Reap).ok();
    }
}

fn gone() -> io::Error {
    io::Error::other("the starter thread is gone")
}

impl Launcher for Processes {
    async fn start(&self, spec: WorkerSpec) -> io::Result<Started> {
        let (reply, started) = oneshot::channel();
        self.messages
            .send(Message::Start(Box::new(spec), reply))
            .map_err(|_| gone())?;
        started.await.map_err(|_| gone())?
    }
}

#[cfg(test)]
mod tests {
    use std::fs::File;
    use std::os::unix::net::UnixListener;
    use std::time::Duration;

    use tyr_supervisor::{Settings, SyncSettings};

    use super::*;

    #[test]
    fn a_worker_is_never_forked_off_the_starter_thread() {
        let directory = std::env::temp_dir().join(format!("tyr-fork-{}", std::process::id()));
        // arch-lint: allow(no-sync-io) reason="a test with no runtime"
        std::fs::create_dir(&directory).unwrap();
        let other = thread::spawn(|| thread::current().id()).join().unwrap();
        let mut starter = Starter {
            directory: directory.clone(),
            thread: other,
            children: Vec::new(),
        };
        let second = Duration::from_secs(1);
        let spec = WorkerSpec {
            profile: "work".to_owned(),
            listener: UnixListener::bind(directory.join("s")).unwrap(),
            lifeline: io::pipe().unwrap().0,
            kdf: File::open("/dev/null").unwrap(),
            settings: Settings {
                idle_timeout: second,
                sync: SyncSettings {
                    interval: second,
                    retry_min: second,
                    retry_max: second,
                },
                periodic_sync: false,
                notifications: None,
            },
        };
        let error = starter.start(spec).map(|_| ()).unwrap_err();
        assert!(error.to_string().contains("starter thread"), "{error}");
        assert!(starter.children.is_empty());
        // arch-lint: allow(no-sync-io) reason="a test with no runtime"
        std::fs::remove_dir_all(directory).unwrap();
    }
}
