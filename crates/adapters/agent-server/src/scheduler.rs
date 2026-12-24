//! When the sync of a profile runs, as a state machine: an [`Event`] with the time goes in, at
//! most one [`Effect`] comes out (`cli-surface.md` sections 9.3 and 9.5, `local-state.md` section
//! 6.4). Nothing here reads a clock, draws a random number, waits or spawns: the driver
//! (`background`) does that. The waits themselves are `tyr-vault`'s.
//!
//! The machine owns which run is the one in flight and when the next one is due.
//!
//! | Event | Effect | Meaning |
//! | :-- | :-- | :-- |
//! | [`SessionLoaded`](Event::SessionLoaded) | none | a session was read from disk: a run is due at once |
//! | [`SignedOut`](Event::SignedOut) | none | nothing is due and nothing is remembered |
//! | [`Woke`](Event::Woke) | [`CheckSession`](Effect::CheckSession) when a run is due | the driver slept, or something changed |
//! | [`SessionFound`](Event::SessionFound) | [`Start`](Effect::Start), or none when a run is in flight | the tick has a session; a tick with a run in flight is dropped |
//! | [`SyncRequested`](Event::SyncRequested) | [`Start`](Effect::Start) or [`Join`](Effect::Join) | a `sync` request |
//! | [`LoginStarted`](Event::LoginStarted) | [`Start`](Effect::Start) | the first sync of a sign-in takes the place of any run in flight |
//! | [`Finished`](Event::Finished) | [`ReportFailure`](Effect::ReportFailure) for a failed timer run | a sync ended: a run, or the sync inside a write |
//! | [`Abandoned`](Event::Abandoned) | none | a run is gone without an answer |
//!
//! After any event [`Scheduler::wait`] says how long the driver may sleep before it sends
//! [`Event::Woke`]. A new source of syncs (the notifications of #198) is a new event here.

use std::time::{Duration, Instant};

use tyr_ipc::{BackgroundState, BackgroundSync, ErrorCode, SyncFailure};
use tyr_vault::{SyncSchedule, SyncTiming, WALL_CHECK, is_due, jittered};
use tyr_vault_domain::SyncTime;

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
    pub monotonic: Instant,
    pub wall: u64,
}

/// One run of a sync, as the machine numbers them.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RunId(u64);

/// What happened.
#[derive(Debug, Clone, Copy)]
pub enum Event {
    SessionLoaded,
    SignedOut,
    Woke,
    SessionFound {
        /// The random draw of the jitter, for a tick that is dropped.
        draw: u32,
    },
    SyncRequested,
    LoginStarted,
    Finished {
        /// `None` for the sync inside a write, which is no run of its own.
        run: Option<RunId>,
        trigger: Trigger,
        /// `None` when the account it ran for is gone: it says nothing about this one.
        outcome: Option<Result<(), ErrorCode>>,
        draw: u32,
    },
    Abandoned {
        run: RunId,
    },
}

/// What the driver has to do.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Effect {
    /// Look whether there is a session; send [`Event::SessionFound`] unless there is none.
    CheckSession,
    /// Start this run, and answer those who wait for it.
    Start { run: RunId, trigger: Trigger },
    /// Wait for the run in flight.
    Join { run: RunId },
    /// A background run failed with this code: log it.
    ReportFailure(ErrorCode),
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

/// The schedule of a profile with the periodic sync switched on.
struct Timer {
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

fn rfc3339(now: Moment) -> String {
    // The wall time came from a `SyncTime`, so it converts back.
    let time = SyncTime::from_unix_secs(now.wall);
    // arch-lint: allow(no-silent-result-drop)
    time.unwrap_or(SyncTime::EPOCH).to_rfc3339()
}

impl Timer {
    const fn new(timing: SyncTiming) -> Self {
        Self {
            schedule: SyncSchedule::new(timing),
            due: None,
            stopped: false,
            covering: false,
            last_success: None,
            last_failure: None,
        }
    }

    /// Nothing is ever armed after a stop: a due wait that may not be taken would have the driver
    /// spin.
    fn arm(&mut self, wait: Duration, now: Moment, draw: u32) {
        if self.stopped {
            return;
        }
        self.due = Some(Due {
            wait: jittered(wait, draw),
            set: now,
        });
    }

    fn forget(&mut self) {
        self.due = None;
        self.stopped = false;
        self.covering = false;
        self.schedule.succeeded();
        self.last_success = None;
        self.last_failure = None;
    }

    /// Whether a run is due; taking it leaves nothing due until something arms it again.
    fn take_due(&mut self, now: Moment) -> bool {
        let due = !self.stopped && self.due.is_some_and(|due| due.is_due(now));
        if due {
            self.due = None;
        }
        due
    }

    /// The first sync of a sign-in: forget what was, then schedule from its outcome.
    fn signed_in(&mut self, first: Result<(), ErrorCode>, now: Moment, draw: u32) {
        self.forget();
        let wait = match first {
            Ok(()) => self.schedule.succeeded(),
            Err(ErrorCode::SessionExpired) => {
                self.stopped = true;
                return;
            }
            Err(_) => self.schedule.failed(),
        };
        self.arm(wait, now, draw);
    }

    /// A run ended. A command's success moves the timer as any other does; its failure changes
    /// nothing, unless it stood for a tick, and a rejected session stops everything.
    fn finished(
        &mut self,
        trigger: Trigger,
        outcome: Result<(), ErrorCode>,
        now: Moment,
        draw: u32,
    ) -> Option<Effect> {
        let timer = trigger == Trigger::Timer;
        let covering = std::mem::take(&mut self.covering) || timer;
        let mut effect = None;
        let wait = match outcome {
            Ok(()) => {
                if timer {
                    self.last_success = Some(rfc3339(now));
                }
                Some(self.schedule.succeeded())
            }
            Err(ErrorCode::NotLoggedIn) => {
                self.due = None;
                None
            }
            // The lock was not had in time: the run did not happen.
            Err(ErrorCode::StateBusy) => {
                (covering || self.due.is_none()).then(|| self.schedule.current())
            }
            Err(code) => {
                if timer {
                    effect = Some(Effect::ReportFailure(code));
                    self.last_failure = Some(SyncFailure {
                        at: rfc3339(now),
                        kind: failure_kind(code),
                    });
                }
                if code == ErrorCode::SessionExpired {
                    self.stopped = true;
                    self.due = None;
                    None
                } else {
                    (covering || self.due.is_none()).then(|| self.schedule.failed())
                }
            }
        };
        if let Some(wait) = wait {
            self.arm(wait, now, draw);
        }
        effect
    }
}

/// The scheduler of one profile.
pub struct Scheduler {
    /// `None` when `agent.sync.enabled` is `false`: nothing is ever due.
    timer: Option<Timer>,
    in_flight: Option<RunId>,
    runs: u64,
}

impl Scheduler {
    pub fn new(timing: Option<SyncTiming>) -> Self {
        Self {
            timer: timing.map(Timer::new),
            in_flight: None,
            runs: 0,
        }
    }

    const fn start(&mut self, trigger: Trigger) -> Effect {
        self.runs = self.runs.wrapping_add(1);
        let run = RunId(self.runs);
        self.in_flight = Some(run);
        Effect::Start { run, trigger }
    }

    /// The run is over; a run whose place was taken changes nothing.
    fn end(&mut self, run: RunId) {
        if self.in_flight == Some(run) {
            self.in_flight = None;
        }
    }

    /// Take one event.
    pub fn handle(&mut self, event: Event, now: Moment) -> Option<Effect> {
        match event {
            Event::SessionLoaded => {
                if let Some(timer) = &mut self.timer {
                    timer.due = Some(Due {
                        wait: Duration::ZERO,
                        set: now,
                    });
                }
                None
            }
            Event::SignedOut => {
                if let Some(timer) = &mut self.timer {
                    timer.forget();
                }
                None
            }
            Event::Woke => self
                .timer
                .as_mut()
                .is_some_and(|timer| timer.take_due(now))
                .then_some(Effect::CheckSession),
            Event::SessionFound { draw } => {
                if self.in_flight.is_none() {
                    return Some(self.start(Trigger::Timer));
                }
                // The run in flight is the sync. The wait stays armed, so that the timer goes on
                // whatever happens to the run.
                if let Some(timer) = &mut self.timer {
                    timer.covering = true;
                    let wait = timer.schedule.current();
                    timer.arm(wait, now, draw);
                }
                None
            }
            Event::SyncRequested => Some(
                self.in_flight
                    .map_or_else(|| self.start(Trigger::Command), |run| Effect::Join { run }),
            ),
            Event::LoginStarted => Some(self.start(Trigger::Login)),
            Event::Finished {
                run,
                trigger,
                outcome,
                draw,
            } => {
                if let Some(run) = run {
                    self.end(run);
                }
                let (Some(timer), Some(outcome)) = (&mut self.timer, outcome) else {
                    return None;
                };
                if trigger == Trigger::Login {
                    timer.signed_in(outcome, now, draw);
                    None
                } else {
                    timer.finished(trigger, outcome, now, draw)
                }
            }
            Event::Abandoned { run } => {
                self.end(run);
                None
            }
        }
    }

    /// How long the driver sleeps before it sends [`Event::Woke`], `None` when nothing is due:
    /// never past the next look at the wall clock.
    pub fn wait(&self, now: Moment) -> Option<Duration> {
        let due = self.timer.as_ref()?.due?;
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
        let Some(timer) = self.timer.as_ref().filter(|_| logged_in) else {
            return off;
        };
        BackgroundSync {
            state: if timer.stopped {
                BackgroundState::Stopped
            } else {
                BackgroundState::On
            },
            last_success: timer.last_success.clone(),
            last_failure: timer.last_failure.clone(),
        }
    }
}

#[cfg(test)]
mod tests;
