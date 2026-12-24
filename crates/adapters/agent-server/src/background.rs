//! The periodic sync of the profile: what it keeps between runs and the task that starts them
//! (`cli-surface.md` sections 9.3 and 9.5, `ipc-contract.md` section 8.3). The timing is
//! `tyr-vault`'s; every run, whoever asked for it, goes through `usecases::start_run`, which
//! reports its end here. So one place decides when the next sync runs, and never two run at once.

use std::sync::{Arc, Mutex, MutexGuard};
use std::time::{Duration, Instant};

use tokio::sync::Notify;
use tokio::task::{JoinHandle, spawn_blocking};
use tyr_ipc::{BackgroundState, BackgroundSync, ErrorBody, ErrorCode, SyncFailure};
use tyr_vault::{Clock as _, SyncSchedule, SyncTiming, WALL_CHECK, is_due, jittered};

use crate::backend::Backend;
use crate::memory::Files;
use crate::profile::SyncAnswer;
use crate::state::Shared;
use crate::usecases::start_run;

/// What started a run.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Trigger {
    /// The timer (and, from #198, a notification): nobody waits for it, and `status` reports it.
    Timer,
    /// A `sync` request, and the sync inside a write, which moves the schedule in the same way.
    Command,
    /// The first sync of a sign-in: the schedule starts from its outcome.
    Login,
}

/// The time, on the monotonic clock and on the wall clock (in seconds).
#[derive(Debug, Clone, Copy)]
pub struct Moment {
    monotonic: Instant,
    wall: u64,
}

impl Moment {
    /// Now, with the wall time of the backend.
    pub fn now<B: Backend>(backend: &B) -> Self {
        Self {
            monotonic: tokio::time::Instant::now().into_std(),
            wall: backend.clock().now().unix_secs(),
        }
    }
}

#[derive(Debug, Clone, Copy)]
struct Due {
    wait: Duration,
    set: Moment,
}

impl Due {
    fn elapsed(self, now: Moment) -> (Duration, Duration) {
        (
            now.monotonic.saturating_duration_since(self.set.monotonic),
            Duration::from_secs(now.wall.saturating_sub(self.set.wall)),
        )
    }

    fn is_due(self, now: Moment) -> bool {
        let (monotonic, wall) = self.elapsed(now);
        is_due(self.wait, monotonic, wall)
    }
}

struct State {
    schedule: SyncSchedule,
    /// When the next run is due; `None` while one runs, after a stop and with no session.
    due: Option<Due>,
    /// The session was rejected: nothing runs until the next sign-in.
    stopped: bool,
    /// A tick was dropped for a run in flight, which therefore stands for it.
    covering: bool,
    last_success: Option<String>,
    last_failure: Option<SyncFailure>,
}

/// The background state of one profile.
pub struct Background {
    /// `None` when `agent.sync.enabled` is `false`: nothing is ever due.
    state: Option<Mutex<State>>,
    changed: Notify,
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

/// The codes `status` may report (`cli-output.schema.json`, `sync_failure_kind`).
const fn failure_kind(code: ErrorCode) -> ErrorCode {
    match code {
        ErrorCode::ServerUnreachable
        | ErrorCode::RateLimited
        | ErrorCode::SyncFailed
        | ErrorCode::SessionExpired
        | ErrorCode::StateUnsafe
        | ErrorCode::StateUnreadable => code,
        _ => ErrorCode::Internal,
    }
}

impl Background {
    pub fn new(timing: Option<SyncTiming>) -> Self {
        Self {
            state: timing.map(|timing| {
                Mutex::new(State {
                    schedule: SyncSchedule::new(timing),
                    due: None,
                    stopped: false,
                    covering: false,
                    last_success: None,
                    last_failure: None,
                })
            }),
            changed: Notify::new(),
        }
    }

    fn state(&self) -> Option<MutexGuard<'_, State>> {
        self.state.as_ref().map(|state| match state.lock() {
            Ok(guard) => guard,
            Err(poisoned) => poisoned.into_inner(),
        })
    }

    /// Run a sync as soon as possible: the start of the agent, and a sign-out that failed.
    pub fn start(&self, now: Moment) {
        let Some(mut state) = self.state() else {
            return;
        };
        state.due = Some(Due {
            wait: Duration::ZERO,
            set: now,
        });
        drop(state);
        self.changed.notify_one();
    }

    /// Forget the session: nothing is due and nothing is remembered (sign-out).
    pub fn signed_out(&self) {
        let Some(mut state) = self.state() else {
            return;
        };
        state.due = None;
        state.stopped = false;
        state.covering = false;
        state.schedule.succeeded();
        state.last_success = None;
        state.last_failure = None;
        drop(state);
        self.changed.notify_one();
    }

    /// A sign-in ended with its first sync: forget what was, then schedule from its outcome.
    pub fn signed_in(&self, first: &SyncAnswer, now: Moment, draw: u32) {
        self.signed_out();
        let Some(mut state) = self.state() else {
            return;
        };
        let wait = match first {
            Ok(_) => state.schedule.succeeded(),
            Err(error) if error.code == ErrorCode::SessionExpired => {
                state.stopped = true;
                return;
            }
            Err(_) => state.schedule.failed(),
        };
        arm(&mut state, wait, now, draw);
        drop(state);
        self.changed.notify_one();
    }

    /// A run ended. A command's success moves the timer as any other does; its failure changes
    /// nothing, unless it stood for a tick, and a rejected session stops everything.
    pub fn finished(&self, trigger: Trigger, answer: &SyncAnswer, now: Moment, draw: u32) {
        let Some(mut state) = self.state() else {
            return;
        };
        let timer = trigger == Trigger::Timer;
        let covering = std::mem::take(&mut state.covering) || timer;
        let wait = match answer {
            Ok(_) => {
                if timer {
                    state.last_success = Some(rfc3339(now));
                }
                Some(state.schedule.succeeded())
            }
            Err(ErrorBody {
                code: ErrorCode::NotLoggedIn,
                ..
            }) => {
                state.due = None;
                None
            }
            // The lock was not had in time: the run did not happen.
            Err(ErrorBody {
                code: ErrorCode::StateBusy,
                ..
            }) => (covering || state.due.is_none()).then(|| state.schedule.current()),
            Err(error) => {
                if timer {
                    tracing::warn!(kind = kind_name(error.code), "background sync failed");
                    state.last_failure = Some(SyncFailure {
                        at: rfc3339(now),
                        kind: failure_kind(error.code),
                    });
                }
                if error.code == ErrorCode::SessionExpired {
                    state.stopped = true;
                    state.due = None;
                    None
                } else {
                    (covering || state.due.is_none()).then(|| state.schedule.failed())
                }
            }
        };
        if let Some(wait) = wait
            && !state.stopped
        {
            arm(&mut state, wait, now, draw);
        }
        drop(state);
        self.changed.notify_one();
    }

    /// A tick found a run in flight: that run is the sync. The wait stays armed, so that the
    /// timer goes on whatever happens to the run.
    pub fn dropped(&self, now: Moment, draw: u32) {
        let Some(mut state) = self.state() else {
            return;
        };
        state.covering = true;
        let wait = state.schedule.current();
        arm(&mut state, wait, now, draw);
    }

    /// Whether a run is due; taking it leaves nothing due until something arms it again.
    pub fn take_due(&self, now: Moment) -> bool {
        let Some(mut state) = self.state() else {
            return false;
        };
        let due = !state.stopped && state.due.is_some_and(|due| due.is_due(now));
        if due {
            state.due = None;
        }
        due
    }

    /// How long the task sleeps, `None` when nothing is due: never past the next look at the
    /// wall clock.
    fn sleep(&self, now: Moment) -> Option<Duration> {
        let due = self.state()?.due?;
        if due.is_due(now) {
            return Some(Duration::ZERO);
        }
        let (monotonic, _) = due.elapsed(now);
        Some(due.wait.saturating_sub(monotonic).min(WALL_CHECK))
    }

    /// What `status` reports.
    pub fn report(&self, logged_in: bool) -> BackgroundSync {
        let off = BackgroundSync {
            state: BackgroundState::Off,
            last_success: None,
            last_failure: None,
        };
        let Some(state) = self.state().filter(|_| logged_in) else {
            return off;
        };
        BackgroundSync {
            state: if state.stopped {
                BackgroundState::Stopped
            } else {
                BackgroundState::On
            },
            last_success: state.last_success.clone(),
            last_failure: state.last_failure.clone(),
        }
    }
}

/// Nothing is ever armed after a stop: a due wait that may not be taken would have the task spin.
fn arm(state: &mut State, wait: Duration, now: Moment, draw: u32) {
    if state.stopped {
        return;
    }
    state.due = Some(Due {
        wait: jittered(wait, draw),
        set: now,
    });
}

fn rfc3339(now: Moment) -> String {
    // The wall time came from a `SyncTime`, so it converts back.
    let time = tyr_vault_domain::SyncTime::from_unix_secs(now.wall);
    // arch-lint: allow(no-silent-result-drop)
    time.unwrap_or(tyr_vault_domain::SyncTime::EPOCH)
        .to_rfc3339()
}

/// The random draw of a jitter; no jitter when the source fails.
pub fn draw<B: Backend>(backend: &B) -> u32 {
    // arch-lint: allow(no-silent-result-drop)
    backend.random_bytes().map_or(0, |bytes| {
        u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]])
    })
}

/// The task that waits for the next run and starts it.
pub fn spawn_scheduler<B: Backend>(shared: Arc<Shared<B>>) -> JoinHandle<()> {
    tokio::spawn(async move {
        let background = &shared.background;
        loop {
            match background.sleep(Moment::now(&shared.backend)) {
                None => background.changed.notified().await,
                Some(wait) => {
                    tokio::select! {
                        () = tokio::time::sleep(wait) => {}
                        () = background.changed.notified() => {}
                    }
                }
            }
            if background.take_due(Moment::now(&shared.backend)) {
                tick(&shared).await;
            }
        }
    })
}

/// A due tick: nothing with no session, dropped with a run in flight, else a run.
async fn tick<B: Backend>(shared: &Arc<Shared<B>>) {
    let reader = Arc::clone(shared);
    // Read without the lock: a state that cannot be read makes the run, which records why.
    let session = spawn_blocking(move || reader.files(Files::has_session)).await;
    // A panicked read is an unreadable state: the run says so.
    if matches!(session, Ok(Ok(false))) {
        return;
    }
    if !start_run(shared, Trigger::Timer).started {
        let draw = draw(&shared.backend);
        shared
            .background
            .dropped(Moment::now(&shared.backend), draw);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The run that rejected the session can end between a tick being taken and being dropped.
    #[test]
    fn a_tick_dropped_after_a_stop_arms_nothing() {
        let hour = Duration::from_hours(1);
        let background = Background::new(Some(SyncTiming {
            interval: hour,
            retry_min: hour,
            retry_max: hour,
        }));
        let now = Moment {
            monotonic: Instant::now(),
            wall: 0,
        };
        let expired = Err(ErrorBody {
            code: ErrorCode::SessionExpired,
            message: String::new(),
            detail: None,
            stamp: None,
            candidates: Box::default(),
            skipped: None,
            synced: None,
        });
        background.finished(Trigger::Command, &expired, now, 0);
        background.dropped(now, 0);
        assert_eq!(background.sleep(now), None);
    }
}
