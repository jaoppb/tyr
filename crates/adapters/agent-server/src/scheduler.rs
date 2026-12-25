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
//! | [`Notified`](Event::Notified) | none | the server says the vault changed: one sync, after the debounce and the gap (9.4) |
//! | [`InlineStarted`](Event::InlineStarted) | none | the sync inside a write begins: it stands for a waiting notification |
//! | [`SessionRejected`](Event::SessionRejected) | none | the server refused the refresh token: everything stops |
//! | [`Finished`](Event::Finished) | [`ReportFailure`](Effect::ReportFailure) for a failed timer run | a sync ended: a run, or the sync inside a write |
//! | [`Abandoned`](Event::Abandoned) | none | a run is gone without an answer |
//!
//! After any event [`Scheduler::wait`] says how long the driver may sleep before it sends
//! [`Event::Woke`].
//!
//! The switch of the periodic sync removes the interval and the sync at start only: a failed sync
//! that a notification asked for is retried with the backoff either way (S5 of #198).

use std::time::{Duration, Instant};

use tyr_ipc::{BackgroundState, BackgroundSync, ErrorCode, SyncFailure};
use tyr_vault::{NotificationTiming, SyncSchedule, WALL_CHECK, is_due, jittered};
use tyr_vault_domain::SyncTime;

use crate::Timings;

/// What started a run.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Trigger {
    /// The timer and a notification: nobody waits for it, and `status` reports it.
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
    Notified,
    InlineStarted,
    SessionRejected,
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
pub struct Due {
    pub wait: Duration,
    pub set: Moment,
}

impl Due {
    fn elapsed(self, now: Moment) -> (Duration, Duration) {
        (
            now.monotonic.saturating_duration_since(self.set.monotonic),
            Duration::from_secs(now.wall.saturating_sub(self.set.wall)),
        )
    }

    pub fn is_due(self, now: Moment) -> bool {
        let (monotonic, wall) = self.elapsed(now);
        is_due(self.wait, monotonic, wall)
    }

    /// How long a driver may sleep before it looks again.
    pub fn left(self, now: Moment) -> Duration {
        if self.is_due(now) {
            return Duration::ZERO;
        }
        let (monotonic, _) = self.elapsed(now);
        self.wait.saturating_sub(monotonic).min(WALL_CHECK)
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

fn rfc3339(now: Moment) -> String {
    // The wall time came from a `SyncTime`, so it converts back.
    let time = SyncTime::from_unix_secs(now.wall);
    // arch-lint: allow(no-silent-result-drop)
    time.unwrap_or(SyncTime::EPOCH).to_rfc3339()
}

/// The scheduler of one profile.
#[allow(
    clippy::struct_excessive_bools,
    reason = "each is an independent fact of the schedule, not a state of one thing"
)]
pub struct Scheduler {
    schedule: SyncSchedule,
    /// `false` when `agent.sync.enabled` is `false`: no interval and no sync at start.
    periodic: bool,
    /// `None` when the notification channel is switched off: nothing schedules a sync on a hint.
    hints: Option<NotificationTiming>,
    /// When the timer's run, or the retry of a failed one, is due.
    due: Option<Due>,
    /// The session was rejected: nothing runs until the next sign-in.
    stopped: bool,
    /// A background run was dropped for, or absorbed by, the run in flight, which therefore
    /// stands for it.
    covering: bool,
    last_success: Option<String>,
    last_failure: Option<SyncFailure>,
    /// The failure the sync is in now (`auth list`): a failed background run or first sync of a
    /// sign-in, until a later sync of any trigger succeeds. A rejected session is one too.
    failing: Option<SyncFailure>,
    /// The notification that waits for its sync.
    pending: Option<Due>,
    /// A wake took the waiting notification: the run that starts next is its run.
    taken: bool,
    /// The run in flight stands for a notification.
    hinted: bool,
    /// The start of the last run a notification started, for the minimum gap.
    notified_run: Option<Moment>,
    in_flight: Option<RunId>,
    runs: u64,
}

impl Scheduler {
    pub const fn new(timings: Timings) -> Self {
        Self {
            schedule: SyncSchedule::new(timings.sync),
            periodic: timings.periodic,
            hints: timings.notifications,
            due: None,
            stopped: false,
            covering: false,
            last_success: None,
            last_failure: None,
            failing: None,
            pending: None,
            taken: false,
            hinted: false,
            notified_run: None,
            in_flight: None,
            runs: 0,
        }
    }

    /// Whether the session was rejected.
    pub const fn stopped(&self) -> bool {
        self.stopped
    }

    /// Every run that starts after a notification stands for it (S3 of #198).
    const fn absorb(&mut self) {
        if self.taken || self.pending.is_some() {
            self.taken = false;
            self.pending = None;
            self.covering = true;
            self.hinted = true;
        }
    }

    const fn start(&mut self, trigger: Trigger, now: Moment) -> Effect {
        if self.taken {
            self.notified_run = Some(now);
        }
        self.absorb();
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

    fn stop(&mut self, now: Moment) {
        self.stopped = true;
        self.fail(ErrorCode::SessionExpired, now);
        self.due = None;
        self.pending = None;
        self.taken = false;
    }

    fn fail(&mut self, code: ErrorCode, now: Moment) {
        self.failing = Some(SyncFailure {
            at: rfc3339(now),
            kind: failure_kind(code),
        });
    }

    fn forget(&mut self) {
        self.due = None;
        self.stopped = false;
        self.covering = false;
        self.schedule.succeeded();
        self.last_success = None;
        self.last_failure = None;
        self.failing = None;
        self.pending = None;
        self.taken = false;
        self.hinted = false;
        self.notified_run = None;
    }

    /// Whether the timer's run is due; taking it leaves nothing due until something arms it again.
    fn take_due(&mut self, now: Moment) -> bool {
        let due = !self.stopped && self.due.is_some_and(|due| due.is_due(now));
        if due {
            self.due = None;
        }
        due
    }

    /// Whether the waiting notification is due. It waits for the run in flight to end.
    fn take_pending(&mut self, now: Moment) -> bool {
        let due = self.in_flight.is_none() && self.pending.is_some_and(|due| due.is_due(now));
        if due {
            self.pending = None;
            self.taken = true;
        }
        due
    }

    /// The first notification sets the due time: the later of the debounce and what is left of
    /// the minimum gap. Later ones change nothing while it waits.
    fn notified(&mut self, now: Moment) {
        let Some(timing) = self.hints else {
            return;
        };
        if self.stopped || self.pending.is_some() {
            return;
        }
        let gap = self.notified_run.map_or(Duration::ZERO, |set| {
            let (monotonic, wall) = Due {
                wait: Duration::ZERO,
                set,
            }
            .elapsed(now);
            timing.min_gap.saturating_sub(monotonic.max(wall))
        });
        self.pending = Some(Due {
            wait: timing.debounce.max(gap),
            set: now,
        });
    }

    /// The first sync of a sign-in: forget what was, then schedule from its outcome. A
    /// notification that arrived since it started keeps waiting.
    fn signed_in(&mut self, first: Result<(), ErrorCode>, now: Moment, draw: u32) {
        let hinted = self.hinted;
        let pending = self.pending;
        self.forget();
        self.pending = pending;
        let wait = match first {
            Ok(()) => {
                let wait = self.schedule.succeeded();
                self.periodic.then_some(wait)
            }
            Err(ErrorCode::SessionExpired) => {
                self.stop(now);
                None
            }
            Err(code) => {
                self.fail(code, now);
                (self.periodic || hinted).then(|| self.schedule.failed())
            }
        };
        if let Some(wait) = wait {
            self.arm(wait, now, draw);
        }
    }

    /// A run ended. A command's success moves the timer as any other does; its failure changes
    /// nothing, unless it stood for a background run, and a rejected session stops everything.
    /// `owned` is false for a sync inside a write that ends while a run is waiting its turn: what
    /// that run stands for stays with it.
    fn finished(
        &mut self,
        trigger: Trigger,
        outcome: Result<(), ErrorCode>,
        owned: bool,
        now: Moment,
        draw: u32,
    ) -> Option<Effect> {
        let timer = trigger == Trigger::Timer;
        let covering = (owned && std::mem::take(&mut self.covering)) || timer;
        let hinted = owned && std::mem::take(&mut self.hinted);
        let periodic = self.periodic;
        let mut effect = None;
        let wait = match outcome {
            Ok(()) => {
                if timer {
                    self.last_success = Some(rfc3339(now));
                }
                // Nothing clears a rejected session but the next sign-in.
                if !self.stopped {
                    self.failing = None;
                }
                let wait = self.schedule.succeeded();
                if !periodic {
                    self.due = None;
                }
                periodic.then_some(wait)
            }
            Err(ErrorCode::NotLoggedIn) => {
                self.due = None;
                self.pending = None;
                None
            }
            // The lock was not had in time: the run did not happen. A notification it stood for
            // waits for the end of the next gap.
            Err(ErrorCode::StateBusy) => {
                if hinted && let Some(timing) = self.hints {
                    self.pending = Some(Due {
                        wait: timing.min_gap,
                        set: now,
                    });
                }
                let rearm = if periodic {
                    covering || self.due.is_none()
                } else {
                    covering && !hinted
                };
                rearm.then(|| self.schedule.current())
            }
            Err(code) => {
                if timer {
                    effect = Some(Effect::ReportFailure(code));
                    self.last_failure = Some(SyncFailure {
                        at: rfc3339(now),
                        kind: failure_kind(code),
                    });
                    self.fail(code, now);
                }
                if code == ErrorCode::SessionExpired {
                    self.stop(now);
                    None
                } else {
                    (covering || (periodic && self.due.is_none())).then(|| self.schedule.failed())
                }
            }
        };
        if let Some(wait) = wait {
            self.arm(wait, now, draw);
        }
        effect
    }

    /// Take one event.
    pub fn handle(&mut self, event: Event, now: Moment) -> Option<Effect> {
        match event {
            Event::SessionLoaded => {
                if self.periodic {
                    self.due = Some(Due {
                        wait: Duration::ZERO,
                        set: now,
                    });
                }
                None
            }
            Event::SignedOut => {
                self.forget();
                None
            }
            Event::Woke => {
                let timer = self.take_due(now);
                let hint = self.take_pending(now);
                (timer || hint).then_some(Effect::CheckSession)
            }
            Event::SessionFound { draw } => {
                if self.in_flight.is_none() {
                    return Some(self.start(Trigger::Timer, now));
                }
                // The run in flight is the sync. The wait stays armed, so that the timer goes on
                // whatever happens to the run.
                self.covering = true;
                if self.taken {
                    self.taken = false;
                    self.hinted = true;
                }
                if self.periodic && self.due.is_none() {
                    let wait = self.schedule.current();
                    self.arm(wait, now, draw);
                }
                None
            }
            Event::SyncRequested => Some(self.in_flight.map_or_else(
                || self.start(Trigger::Command, now),
                |run| Effect::Join { run },
            )),
            Event::LoginStarted => Some(self.start(Trigger::Login, now)),
            Event::Notified => {
                self.notified(now);
                None
            }
            Event::InlineStarted => {
                self.absorb();
                None
            }
            Event::SessionRejected => {
                if !self.stopped {
                    self.stop(now);
                    self.last_failure = Some(SyncFailure {
                        at: rfc3339(now),
                        kind: ErrorCode::SessionExpired,
                    });
                }
                None
            }
            Event::Finished {
                run,
                trigger,
                outcome,
                draw,
            } => {
                if let Some(run) = run {
                    self.end(run);
                }
                let outcome = outcome?;
                if trigger == Trigger::Login {
                    self.signed_in(outcome, now, draw);
                    None
                } else {
                    let owned = run.is_some() || self.in_flight.is_none();
                    self.finished(trigger, outcome, owned, now, draw)
                }
            }
            Event::Abandoned { run } => {
                self.end(run);
                None
            }
        }
    }

    /// How long the driver sleeps before it sends [`Event::Woke`], `None` when nothing is due:
    /// never past the next look at the wall clock. A notification is not looked at while a run is
    /// in flight: its end wakes the driver.
    pub fn wait(&self, now: Moment) -> Option<Duration> {
        let pending = self.pending.filter(|_| self.in_flight.is_none());
        [self.due, pending]
            .into_iter()
            .flatten()
            .map(|due| due.left(now))
            .min()
    }

    /// What `profiles` reports: the failure the sync is in now, and whether the session was
    /// rejected.
    pub fn health(&self) -> (Option<SyncFailure>, bool) {
        (self.failing.clone(), self.stopped)
    }

    /// What `status` reports.
    pub fn report(&self, logged_in: bool) -> BackgroundSync {
        if !logged_in {
            return BackgroundSync {
                state: BackgroundState::Off,
                last_success: None,
                last_failure: None,
            };
        }
        BackgroundSync {
            state: match (self.periodic, self.stopped) {
                (false, _) => BackgroundState::Off,
                (true, true) => BackgroundState::Stopped,
                (true, false) => BackgroundState::On,
            },
            last_success: self.last_success.clone(),
            last_failure: self.last_failure.clone(),
        }
    }
}

#[cfg(test)]
mod tests;
