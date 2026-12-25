//! When the notification channel of a profile connects, as a state machine: an [`Event`] with the
//! time goes in, at most one [`Effect`] comes out (`cli-surface.md` section 9.4,
//! `bitwarden-contracts.md` section 23.8). Nothing here reads a clock, draws a random number,
//! waits or spawns: the driver (`link`) does that.
//!
//! | Event | Effect | Meaning |
//! | :-- | :-- | :-- |
//! | [`SessionReady`](Event::SessionReady) | [`Connect`](Effect::Connect) | there is a session: connect at once |
//! | [`SessionEnded`](Event::SessionEnded) | [`Close`](Effect::Close) | a sign-out, or a state that cannot be used |
//! | [`SessionRejected`](Event::SessionRejected) | [`Close`](Effect::Close) | the server ended the session |
//! | [`Woke`](Event::Woke) | [`Connect`](Effect::Connect) when a retry is due | the driver slept |
//! | [`Opened`](Event::Opened) | none | the attempt connected |
//! | [`Failed`](Event::Failed) | none | the attempt did not connect: retry after the backoff |
//! | [`Dropped`](Event::Dropped) | none | the connection ended: retry after the backoff |
//!
//! Every attempt has a number; an event of an older one is ignored.

use std::time::Duration;

use tyr_ipc::NotificationState;
use tyr_vault::{Backoff, NotificationTiming, is_due, jittered};

use crate::scheduler::{Due, Moment};

/// A connection held when it stayed open this long: only that resets the backoff (M3 of #198).
const HELD: Duration = Duration::from_secs(45);

/// What happened.
#[derive(Debug, Clone, Copy)]
pub enum Event {
    SessionReady,
    SessionEnded,
    SessionRejected,
    Woke,
    Opened { attempt: u64 },
    Failed { attempt: u64, draw: u32 },
    Dropped { attempt: u64, draw: u32 },
}

/// What the driver has to do.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Effect {
    /// Open the channel, as attempt `attempt`.
    Connect { attempt: u64 },
    /// Close the channel.
    Close,
}

#[derive(Debug, Clone, Copy)]
enum Phase {
    /// No session.
    Idle,
    Connecting,
    Open {
        since: Moment,
    },
    Waiting {
        due: Due,
    },
    Rejected,
}

/// The channel of one profile.
pub struct Machine {
    /// `None` when `agent.notifications.enabled` is `false`.
    backoff: Option<Backoff>,
    phase: Phase,
    attempt: u64,
    /// An attempt of this session ended.
    tried: bool,
}

impl Machine {
    pub fn new(timing: Option<NotificationTiming>) -> Self {
        Self {
            backoff: timing.map(|timing| Backoff::new(timing.retry_min, timing.retry_max)),
            phase: Phase::Idle,
            attempt: 0,
            tried: false,
        }
    }

    const fn reset(&mut self) {
        if let Some(backoff) = &mut self.backoff {
            backoff.reset();
        }
    }

    const fn connect(&mut self) -> Effect {
        self.attempt = self.attempt.wrapping_add(1);
        self.phase = Phase::Connecting;
        Effect::Connect {
            attempt: self.attempt,
        }
    }

    /// Whether `attempt` is the one under way or open.
    pub const fn wants(&self, attempt: u64) -> bool {
        attempt == self.attempt && matches!(self.phase, Phase::Connecting | Phase::Open { .. })
    }

    fn retry(&mut self, now: Moment, draw: u32) {
        let Some(backoff) = &mut self.backoff else {
            return;
        };
        self.tried = true;
        self.phase = Phase::Waiting {
            due: Due {
                wait: jittered(backoff.failed(), draw),
                set: now,
            },
        };
    }

    /// Take one event.
    pub fn handle(&mut self, event: Event, now: Moment) -> Option<Effect> {
        // Switched off: nothing ever happens.
        self.backoff.as_ref()?;
        match event {
            Event::SessionReady => {
                self.reset();
                self.tried = false;
                Some(self.connect())
            }
            Event::SessionEnded => {
                self.phase = Phase::Idle;
                Some(Effect::Close)
            }
            Event::SessionRejected => {
                if matches!(self.phase, Phase::Idle | Phase::Rejected) {
                    return None;
                }
                self.phase = Phase::Rejected;
                Some(Effect::Close)
            }
            Event::Woke => match self.phase {
                Phase::Waiting { due } if due.is_due(now) => Some(self.connect()),
                _ => None,
            },
            Event::Opened { attempt } => {
                if self.wants(attempt) {
                    self.phase = Phase::Open { since: now };
                    self.tried = true;
                }
                None
            }
            Event::Failed { attempt, draw } => {
                if self.wants(attempt) {
                    self.retry(now, draw);
                }
                None
            }
            Event::Dropped { attempt, draw } => {
                if self.wants(attempt) {
                    if let Phase::Open { since } = self.phase
                        && is_due(
                            HELD,
                            now.monotonic.saturating_duration_since(since.monotonic),
                            Duration::from_secs(now.wall.saturating_sub(since.wall)),
                        )
                    {
                        self.reset();
                    }
                    self.retry(now, draw);
                }
                None
            }
        }
    }

    /// How long the driver sleeps before it sends [`Event::Woke`], `None` when nothing is due.
    pub fn wait(&self, now: Moment) -> Option<Duration> {
        match self.phase {
            Phase::Waiting { due } => Some(due.left(now)),
            _ => None,
        }
    }

    /// What `status` reports.
    pub const fn state(&self, logged_in: bool) -> NotificationState {
        if self.backoff.is_none() || !logged_in {
            return NotificationState::Off;
        }
        match self.phase {
            Phase::Idle | Phase::Rejected => NotificationState::Off,
            Phase::Open { .. } => NotificationState::Connected,
            Phase::Connecting if !self.tried => NotificationState::Connecting,
            Phase::Connecting | Phase::Waiting { .. } => NotificationState::Unavailable,
        }
    }
}

#[cfg(test)]
mod tests;
