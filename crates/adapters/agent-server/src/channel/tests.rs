//! The channel's machine as events: no runtime, no thread and no wait.

use std::time::Instant;

use super::*;

const SECOND: Duration = Duration::from_secs(1);
const MINUTE: Duration = Duration::from_mins(1);

const TIMING: NotificationTiming = NotificationTiming {
    debounce: Duration::from_secs(2),
    min_gap: Duration::from_secs(30),
    retry_min: Duration::from_secs(5),
    retry_max: Duration::from_mins(5),
};

struct Sim {
    machine: Machine,
    now: Moment,
}

impl Sim {
    fn new(timing: Option<NotificationTiming>) -> Self {
        Self {
            machine: Machine::new(timing),
            now: Moment {
                monotonic: Instant::now(),
                wall: 1_768_473_000,
            },
        }
    }

    fn send(&mut self, event: Event) -> Option<Effect> {
        self.machine.handle(event, self.now)
    }

    fn pass(&mut self, by: Duration) {
        self.now.monotonic += by;
        self.now.wall += by.as_secs();
    }

    fn ready() -> (Self, u64) {
        let mut sim = Self::new(Some(TIMING));
        let Some(Effect::Connect { attempt }) = sim.send(Event::SessionReady) else {
            panic!("no attempt");
        };
        (sim, attempt)
    }

    fn state(&self) -> NotificationState {
        self.machine.state(true)
    }

    /// The next attempt starts after `wait` and not a second before.
    fn retries_after(&mut self, wait: Duration) -> u64 {
        self.pass(wait.checked_sub(SECOND).unwrap());
        assert_eq!(self.send(Event::Woke), None, "not before {wait:?}");
        self.pass(SECOND);
        match self.send(Event::Woke) {
            Some(Effect::Connect { attempt }) => attempt,
            other => panic!("due after {wait:?}: {other:?}"),
        }
    }

    fn fail(&mut self, attempt: u64) {
        self.send(Event::Failed { attempt, draw: 0 });
    }

    fn drop_after(&mut self, attempt: u64, open: Duration) {
        self.send(Event::Opened { attempt });
        self.pass(open);
        self.send(Event::Dropped { attempt, draw: 0 });
    }
}

#[test]
fn the_status_is_connecting_until_the_first_attempt_ends_then_connected_or_unavailable() {
    let (mut sim, attempt) = Sim::ready();
    assert_eq!(sim.state(), NotificationState::Connecting);
    assert_eq!(sim.machine.state(false), NotificationState::Off);
    sim.fail(attempt);
    assert_eq!(sim.state(), NotificationState::Unavailable);
    let attempt = sim.retries_after(SECOND * 5);
    assert_eq!(sim.state(), NotificationState::Unavailable, "attempts too");
    sim.send(Event::Opened { attempt });
    assert_eq!(sim.state(), NotificationState::Connected);
}

#[test]
fn failures_back_off_from_the_minimum_to_the_maximum() {
    let (mut sim, mut attempt) = Sim::ready();
    for wait in [5, 10, 20, 40, 80, 160, 300, 300] {
        sim.fail(attempt);
        attempt = sim.retries_after(Duration::from_secs(wait));
    }
}

#[test]
fn only_a_connection_held_for_45_seconds_resets_the_backoff() {
    let (mut sim, attempt) = Sim::ready();
    sim.fail(attempt);
    let attempt = sim.retries_after(SECOND * 5);
    sim.drop_after(attempt, SECOND * 44);
    let attempt = sim.retries_after(SECOND * 10);
    sim.drop_after(attempt, SECOND * 45);
    sim.retries_after(SECOND * 5);
}

#[test]
fn an_event_of_an_older_attempt_is_ignored() {
    let (mut sim, old) = Sim::ready();
    let Some(Effect::Connect { attempt }) = sim.send(Event::SessionReady) else {
        panic!("no attempt");
    };
    sim.send(Event::Opened { attempt: old });
    assert_eq!(sim.state(), NotificationState::Connecting);
    sim.fail(old);
    assert!(sim.machine.wants(attempt));
    assert!(!sim.machine.wants(old));
}

#[test]
fn a_session_that_ended_or_was_rejected_closes_and_stays_off() {
    for end in [Event::SessionEnded, Event::SessionRejected] {
        let (mut sim, attempt) = Sim::ready();
        sim.send(Event::Opened { attempt });
        assert_eq!(sim.send(end), Some(Effect::Close));
        assert_eq!(sim.state(), NotificationState::Off);
        sim.send(Event::Dropped { attempt, draw: 0 });
        sim.pass(MINUTE * 60);
        assert_eq!(sim.send(Event::Woke), None);
        assert_eq!(sim.machine.wait(sim.now), None);
    }
}

#[test]
fn a_retry_that_became_due_across_a_suspend_runs() {
    let (mut sim, attempt) = Sim::ready();
    sim.fail(attempt);
    sim.now.wall += 7200;
    assert!(matches!(
        sim.send(Event::Woke),
        Some(Effect::Connect { .. })
    ));
}

#[test]
fn switched_off_nothing_happens_and_the_status_is_off() {
    let mut sim = Sim::new(None);
    assert_eq!(sim.send(Event::SessionReady), None);
    assert_eq!(sim.state(), NotificationState::Off);
}
