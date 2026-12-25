//! The driver of the scheduler of one profile: it gives the events of the agent to
//! [`Scheduler`], with the time and the jitter draw, and carries out what comes out
//! (`cli-surface.md` sections 9.3 and 9.5, `ipc-contract.md` section 8.3). Every run, whoever
//! asked for it, goes through `usecases::start_run` or the sign-in, and reports its end here. So
//! one place decides when the next sync runs, and never two run at once.

use std::sync::{Arc, Mutex, MutexGuard};
use std::time::Duration;

use tokio::sync::{Notify, watch};
use tokio::task::{JoinHandle, spawn_blocking};
use tracing::{Instrument, Span};
use tyr_ipc::{BackgroundSync, ErrorCode, SyncFailure};
use tyr_vault::Clock as _;

use crate::Timings;

use crate::backend::Backend;
use crate::memory::Files;
use crate::profile::{SyncAnswer, SyncReceiver, SyncSender};
use crate::scheduler::{Effect, Event, Moment, RunId, Scheduler, Trigger};
use crate::state::Entry;
use crate::usecases::start_run;

/// Now, with the wall time of the backend.
pub fn now<B: Backend>(backend: &B) -> Moment {
    Moment {
        monotonic: tokio::time::Instant::now().into_std(),
        wall: backend.clock().now().unix_secs(),
    }
}

struct Driver {
    scheduler: Scheduler,
    /// Where the answer of the run in flight arrives, for those who join it.
    receiver: Option<SyncReceiver>,
}

/// The background state of one profile.
pub struct Background {
    driver: Mutex<Driver>,
    changed: Notify,
}

/// The end of a run that has to be reported.
pub struct Ended<'a> {
    pub run: Option<RunId>,
    pub trigger: Trigger,
    /// `None` when the account it ran for is gone.
    pub answer: Option<&'a SyncAnswer>,
}

/// What a request for a sync got.
pub enum Requested {
    /// A new run, which the caller has to run and answer.
    Started {
        run: RunId,
        sender: SyncSender,
        receiver: SyncReceiver,
    },
    /// The run in flight.
    Joined(SyncReceiver),
}

/// The kind of a failed run, as the log names it.
const fn kind_name(code: ErrorCode) -> &'static str {
    match code {
        ErrorCode::ServerUnreachable => "server_unreachable",
        ErrorCode::RateLimited => "rate_limited",
        ErrorCode::SyncFailed => "sync_failed",
        ErrorCode::SessionExpired => "session_expired",
        ErrorCode::StateUnsafe => "state_unsafe",
        ErrorCode::StateUnreadable => "state_unreadable",
        _ => "internal",
    }
}

impl Background {
    pub fn new(timings: Timings) -> Self {
        Self {
            driver: Mutex::new(Driver {
                scheduler: Scheduler::new(timings),
                receiver: None,
            }),
            changed: Notify::new(),
        }
    }

    fn driver(&self) -> MutexGuard<'_, Driver> {
        match self.driver.lock() {
            Ok(guard) => guard,
            Err(poisoned) => poisoned.into_inner(),
        }
    }

    /// Give the scheduler one event, then wake the task that waits for the next run.
    fn send(&self, event: Event, now: Moment) -> Option<Effect> {
        let effect = self.driver().scheduler.handle(event, now);
        self.changed.notify_one();
        effect
    }

    /// Run a sync as soon as possible: the start of the agent, and a sign-out that failed.
    pub fn start(&self, now: Moment) {
        self.send(Event::SessionLoaded, now);
    }

    /// Forget the session (sign-out).
    pub fn signed_out(&self, now: Moment) {
        self.send(Event::SignedOut, now);
    }

    /// The server says the vault changed.
    pub fn notified(&self, now: Moment) {
        self.send(Event::Notified, now);
    }

    /// The sync inside a write begins.
    pub fn inline_started(&self, now: Moment) {
        self.send(Event::InlineStarted, now);
    }

    /// The server refused the refresh token.
    pub fn session_rejected(&self, now: Moment) {
        self.send(Event::SessionRejected, now);
    }

    /// Whether the session was rejected.
    pub fn stopped(&self) -> bool {
        self.driver().scheduler.stopped()
    }

    /// Ask for a run with `event`, and keep the channel of a new one in the same step, so that two
    /// callers never both start one.
    fn request(&self, event: Event, now: Moment) -> Requested {
        let mut driver = self.driver();
        let effect = driver.scheduler.handle(event, now);
        if let Some(Effect::Join { .. }) = effect
            && let Some(receiver) = &driver.receiver
        {
            return Requested::Joined(receiver.clone());
        }
        let Some(Effect::Start { run, .. }) = effect else {
            // The scheduler answers a request with a start or a join, and it joins only a run that
            // was started here, with its receiver.
            unreachable!("a request starts a run or joins one")
        };
        let (sender, receiver) = watch::channel(None);
        driver.receiver = Some(receiver.clone());
        drop(driver);
        self.changed.notify_one();
        Requested::Started {
            run,
            sender,
            receiver,
        }
    }

    /// A `sync` request, or a tick that found a session.
    pub fn sync_requested(&self, now: Moment) -> Requested {
        self.request(Event::SyncRequested, now)
    }

    /// The first sync of a sign-in: it takes the place of any run in flight.
    pub fn login_started(&self, now: Moment) -> Requested {
        self.request(Event::LoginStarted, now)
    }

    /// A tick that found a session: the run it started, or `None` when a run in flight stands for
    /// it.
    fn tick_with_session(&self, now: Moment, draw: u32) -> Option<(RunId, SyncSender)> {
        let mut driver = self.driver();
        let effect = driver.scheduler.handle(Event::SessionFound { draw }, now);
        let started = if let Some(Effect::Start { run, .. }) = effect {
            let (sender, receiver) = watch::channel(None);
            driver.receiver = Some(receiver);
            Some((run, sender))
        } else {
            None
        };
        drop(driver);
        self.changed.notify_one();
        started
    }

    /// A sync ended. `answer` runs in the same step, so that no request joins a run that was
    /// reported and has not answered yet.
    pub fn ended(&self, ended: &Ended<'_>, now: Moment, draw: u32, answer: impl FnOnce()) {
        let outcome = ended.answer.map(|answer| match answer {
            Ok(_) => Ok(()),
            Err(error) => Err(error.code),
        });
        let mut driver = self.driver();
        let effect = driver.scheduler.handle(
            Event::Finished {
                run: ended.run,
                trigger: ended.trigger,
                outcome,
                draw,
            },
            now,
        );
        if let Some(Effect::ReportFailure(code)) = effect {
            tracing::warn!(kind = kind_name(code), "background sync failed");
        }
        answer();
        drop(driver);
        self.changed.notify_one();
    }

    /// A run is gone without an answer: it is not joined any more.
    pub fn abandoned(&self, run: RunId, now: Moment) {
        self.send(Event::Abandoned { run }, now);
    }

    fn wait(&self, now: Moment) -> Option<Duration> {
        self.driver().scheduler.wait(now)
    }

    /// What `profiles` reports, see [`Scheduler::health`].
    pub fn health(&self) -> (Option<SyncFailure>, bool) {
        self.driver().scheduler.health()
    }

    /// What `status` reports.
    pub fn report(&self, logged_in: bool) -> BackgroundSync {
        self.driver().scheduler.report(logged_in)
    }
}

/// The random draw of a jitter; no jitter when the source fails.
pub fn draw<B: Backend>(backend: &B) -> u32 {
    // arch-lint: allow(no-silent-result-drop)
    backend.random_bytes().map_or(0, |bytes| {
        u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]])
    })
}

/// The task that waits for the next run and starts it.
pub fn spawn_scheduler<B: Backend>(entry: Arc<Entry<B>>) -> JoinHandle<()> {
    let span = entry.span();
    let scheduler = async move {
        let background = &entry.background;
        loop {
            match background.wait(now(entry.backend())) {
                None => background.changed.notified().await,
                Some(wait) => {
                    tokio::select! {
                        () = tokio::time::sleep(wait) => {}
                        () = background.changed.notified() => {}
                    }
                }
            }
            // Not `send`: a wake changes nothing to wake for.
            let effect = background
                .driver()
                .scheduler
                .handle(Event::Woke, now(entry.backend()));
            if effect == Some(Effect::CheckSession) {
                tick(&entry).await;
            }
        }
    };
    tokio::spawn(scheduler.instrument(span))
}

/// A due tick: nothing with no session, dropped with a run in flight, else a run.
async fn tick<B: Backend>(entry: &Arc<Entry<B>>) {
    let reader = Arc::clone(entry);
    // Read without the lock: a state that cannot be read makes the run, which records why.
    let span = Span::current();
    let session = spawn_blocking(move || span.in_scope(|| reader.files(Files::has_session))).await;
    // A panicked read is an unreadable state: the run says so.
    if matches!(session, Ok(Ok(false))) {
        return;
    }
    let draw = draw(entry.backend());
    let started = entry
        .background
        .tick_with_session(now(entry.backend()), draw);
    if let Some((run, sender)) = started {
        start_run(entry, Trigger::Timer, run, sender);
    }
}

#[cfg(test)]
mod tests;
