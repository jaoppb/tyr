//! The timing rules as events: no runtime, no thread and no wait. Time is what each event says it
//! is, and the jitter is zero unless a test draws one.

use super::*;

const HOUR: Duration = Duration::from_hours(1);
const MINUTE: Duration = Duration::from_mins(1);
const SECOND: Duration = Duration::from_secs(1);
/// A minute short of the interval.
const SHORT: Duration = Duration::from_mins(59);
const START: u64 = 1_768_473_000;

const TIMING: SyncTiming = SyncTiming {
    interval: HOUR,
    retry_min: MINUTE,
    retry_max: HOUR,
};

const UNREACHABLE: Result<(), ErrorCode> = Err(ErrorCode::ServerUnreachable);
const EXPIRED: Result<(), ErrorCode> = Err(ErrorCode::SessionExpired);

/// A scheduler and the two clocks it is told.
struct Sim {
    scheduler: Scheduler,
    now: Moment,
}

impl Sim {
    fn new(timing: Option<SyncTiming>) -> Self {
        Self {
            scheduler: Scheduler::new(timing),
            now: Moment {
                monotonic: Instant::now(),
                wall: START,
            },
        }
    }

    /// An agent that started with a session: its first run is in flight.
    fn started() -> (Self, RunId) {
        let mut sim = Self::new(Some(TIMING));
        sim.send(Event::SessionLoaded);
        let run = sim.tick().expect("the run of the start");
        (sim, run)
    }

    /// An agent whose first run succeeded.
    fn synced() -> Self {
        let (mut sim, run) = Self::started();
        sim.end(run, Trigger::Timer, Ok(()));
        sim
    }

    fn send(&mut self, event: Event) -> Option<Effect> {
        self.scheduler.handle(event, self.now)
    }

    /// Both clocks move on by `by`.
    fn pass(&mut self, by: Duration) {
        self.now.monotonic += by;
        self.now.wall += by.as_secs();
    }

    /// Wake, and look for a session when asked to: the run that the tick started.
    fn tick(&mut self) -> Option<RunId> {
        let asked = self.send(Event::Woke)?;
        assert_eq!(asked, Effect::CheckSession);
        match self.send(Event::SessionFound { draw: 0 })? {
            Effect::Start {
                run,
                trigger: Trigger::Timer,
            } => Some(run),
            other => panic!("not a run of the timer: {other:?}"),
        }
    }

    fn end(
        &mut self,
        run: RunId,
        trigger: Trigger,
        outcome: Result<(), ErrorCode>,
    ) -> Option<Effect> {
        self.send(Event::Finished {
            run: Some(run),
            trigger,
            outcome: Some(outcome),
            draw: 0,
        })
    }

    fn command(&mut self) -> RunId {
        match self.send(Event::SyncRequested) {
            Some(Effect::Start {
                run,
                trigger: Trigger::Command,
            }) => run,
            other => panic!("not a new run: {other:?}"),
        }
    }

    /// The next run of the timer is due after `wait` and not a second before.
    fn due_after(&mut self, wait: Duration) -> RunId {
        self.pass(wait.checked_sub(SECOND).unwrap());
        assert_eq!(self.tick(), None, "not before {wait:?}");
        self.pass(SECOND);
        self.tick().unwrap_or_else(|| panic!("due after {wait:?}"))
    }

    fn report(&self) -> BackgroundSync {
        self.scheduler.report(true)
    }
}

fn stamp(offset: u64) -> String {
    SyncTime::from_unix_secs(START + offset)
        .unwrap()
        .to_rfc3339()
}

#[test]
fn a_session_syncs_at_start_and_then_each_interval() {
    let (mut sim, run) = Sim::started();
    assert_eq!(sim.scheduler.wait(sim.now), None, "nothing while it runs");
    assert_eq!(sim.end(run, Trigger::Timer, Ok(())), None);
    assert_eq!(sim.report().last_success, Some(stamp(0)));
    let run = sim.due_after(HOUR);
    sim.end(run, Trigger::Timer, Ok(()));
    sim.due_after(HOUR);
}

#[test]
fn with_no_session_nothing_is_due_and_a_sign_out_forgets_everything() {
    let mut sim = Sim::new(Some(TIMING));
    sim.pass(HOUR * 3);
    assert_eq!(sim.tick(), None);
    assert_eq!(sim.scheduler.wait(sim.now), None);

    let mut sim = Sim::synced();
    sim.send(Event::SignedOut);
    sim.pass(HOUR * 3);
    assert_eq!(sim.tick(), None);
    assert_eq!(sim.report().last_success, None);
    assert_eq!(sim.scheduler.report(false).state, BackgroundState::Off);
}

#[test]
fn the_first_sync_of_a_sign_in_starts_the_schedule_from_its_outcome() {
    for (first, wait) in [(Ok(()), HOUR), (UNREACHABLE, MINUTE)] {
        let mut sim = Sim::new(Some(TIMING));
        let Some(Effect::Start { run, .. }) = sim.send(Event::LoginStarted) else {
            panic!("no run");
        };
        sim.end(run, Trigger::Login, first);
        assert_eq!(sim.report().last_success, None);
        assert_eq!(sim.report().last_failure, None);
        sim.due_after(wait);
    }
    let mut sim = Sim::new(Some(TIMING));
    let Some(Effect::Start { run, .. }) = sim.send(Event::LoginStarted) else {
        panic!("no run");
    };
    sim.end(run, Trigger::Login, EXPIRED);
    assert_eq!(sim.report().state, BackgroundState::Stopped);
    assert_eq!(sim.scheduler.wait(sim.now), None);
}

#[test]
fn a_switched_off_timer_never_runs_and_a_command_still_syncs_and_is_joined() {
    let mut sim = Sim::new(None);
    sim.send(Event::SessionLoaded);
    sim.pass(HOUR * 30);
    assert_eq!(sim.tick(), None);
    let run = sim.command();
    assert_eq!(
        sim.send(Event::SyncRequested),
        Some(Effect::Join { run }),
        "one run at a time"
    );
    sim.end(run, Trigger::Command, Ok(()));
    sim.command();
    assert_eq!(sim.report().state, BackgroundState::Off);
}

#[test]
fn a_command_joins_the_background_run_in_flight() {
    let (mut sim, run) = Sim::started();
    assert_eq!(sim.send(Event::SyncRequested), Some(Effect::Join { run }));
    sim.end(run, Trigger::Timer, Ok(()));
    assert_ne!(sim.command(), run, "a run that ended is not joined");
}

#[test]
fn a_run_that_is_gone_without_an_answer_is_not_joined() {
    let (mut sim, run) = Sim::started();
    sim.send(Event::Abandoned { run });
    sim.command();
}

#[test]
fn the_first_sync_of_a_sign_in_takes_the_place_of_the_run_in_flight() {
    let (mut sim, old) = Sim::started();
    let Some(Effect::Start { run, .. }) = sim.send(Event::LoginStarted) else {
        panic!("no run");
    };
    // The old account's run ends: it says nothing, and the new one is still the run in flight.
    sim.send(Event::Finished {
        run: Some(old),
        trigger: Trigger::Timer,
        outcome: None,
        draw: 0,
    });
    assert_eq!(sim.send(Event::SyncRequested), Some(Effect::Join { run }));
    assert_eq!(sim.report().last_success, None);
}

#[test]
fn failures_back_off_and_are_reported_until_a_success() {
    let (mut sim, run) = Sim::started();
    assert_eq!(
        sim.end(run, Trigger::Timer, UNREACHABLE),
        Some(Effect::ReportFailure(ErrorCode::ServerUnreachable))
    );
    assert_eq!(
        sim.report().last_failure,
        Some(SyncFailure {
            at: stamp(0),
            kind: ErrorCode::ServerUnreachable
        })
    );
    let run = sim.due_after(MINUTE);
    sim.end(run, Trigger::Timer, UNREACHABLE);
    let run = sim.due_after(MINUTE * 2);
    sim.end(run, Trigger::Timer, UNREACHABLE);
    let run = sim.due_after(MINUTE * 4);
    sim.end(run, Trigger::Timer, Ok(()));
    assert_eq!(sim.report().last_success, Some(stamp(420)));
    assert_eq!(
        sim.report().last_failure.map(|failure| failure.at),
        Some(stamp(180)),
        "it stays reported after a success"
    );
    sim.due_after(HOUR);
}

#[test]
fn a_code_status_does_not_know_is_reported_as_internal() {
    let (mut sim, run) = Sim::started();
    sim.end(run, Trigger::Timer, Err(ErrorCode::Usage));
    assert_eq!(
        sim.report().last_failure.map(|failure| failure.kind),
        Some(ErrorCode::Internal)
    );
}

#[test]
fn hours_offline_do_not_spin() {
    let (mut sim, mut run) = Sim::started();
    let mut runs = 1;
    sim.end(run, Trigger::Timer, Err(ErrorCode::RateLimited));
    for _ in 0..360 {
        sim.pass(MINUTE);
        if let Some(next) = sim.tick() {
            run = next;
            runs += 1;
            sim.end(run, Trigger::Timer, Err(ErrorCode::RateLimited));
        }
    }
    // 1, 2, 4, 8, 16, 32 and then one an hour.
    assert!((10..=12).contains(&runs), "{runs}");
}

#[test]
fn a_rejected_session_stops_until_the_next_sign_in() {
    let (mut sim, run) = Sim::started();
    sim.end(run, Trigger::Timer, EXPIRED);
    assert_eq!(sim.report().state, BackgroundState::Stopped);
    sim.pass(HOUR * 48);
    assert_eq!(sim.tick(), None);
    assert_eq!(sim.scheduler.wait(sim.now), None);
    sim.send(Event::SignedOut);
    assert_eq!(sim.report().state, BackgroundState::On);
}

/// The run that rejected the session can end between a tick being taken and being dropped.
#[test]
fn a_tick_dropped_after_a_stop_arms_nothing() {
    let mut sim = Sim::synced();
    sim.pass(HOUR);
    let run = sim.command();
    assert_eq!(sim.send(Event::Woke), Some(Effect::CheckSession));
    sim.end(run, Trigger::Command, EXPIRED);
    sim.command();
    assert_eq!(sim.send(Event::SessionFound { draw: 0 }), None);
    assert_eq!(sim.scheduler.wait(sim.now), None);
}

#[test]
fn a_tick_during_a_manual_sync_is_dropped_and_its_success_moves_the_timer() {
    let mut sim = Sim::synced();
    sim.pass(SHORT);
    let run = sim.command();
    sim.pass(MINUTE * 2);
    assert_eq!(sim.tick(), None, "the tick is dropped");
    sim.end(run, Trigger::Command, Ok(()));
    sim.due_after(HOUR);
}

#[test]
fn a_failed_manual_sync_changes_nothing_unless_it_stood_for_a_tick() {
    let mut sim = Sim::synced();
    sim.pass(SHORT);
    let run = sim.command();
    sim.end(run, Trigger::Command, UNREACHABLE);
    assert_eq!(sim.report().last_failure, None);
    let run = sim.due_after(MINUTE);
    sim.end(run, Trigger::Timer, Ok(()));

    sim.pass(SHORT);
    let run = sim.command();
    sim.pass(MINUTE * 2);
    assert_eq!(sim.tick(), None);
    assert_eq!(sim.end(run, Trigger::Command, UNREACHABLE), None);
    assert_eq!(sim.report().last_failure, None);
    sim.due_after(MINUTE);
}

#[test]
fn a_run_that_could_not_take_its_turn_is_not_a_failure() {
    let (mut sim, run) = Sim::started();
    assert_eq!(
        sim.end(run, Trigger::Timer, Err(ErrorCode::StateBusy)),
        None
    );
    assert_eq!(sim.report().last_failure, None);
    sim.due_after(HOUR);
}

#[test]
fn a_run_that_finds_no_session_leaves_nothing_due() {
    let (mut sim, run) = Sim::started();
    sim.end(run, Trigger::Timer, Err(ErrorCode::NotLoggedIn));
    assert_eq!(sim.scheduler.wait(sim.now), None);
}

#[test]
fn a_sync_that_became_due_across_a_suspend_runs_within_a_minute() {
    let mut sim = Sim::synced();
    assert_eq!(sim.scheduler.wait(sim.now), Some(MINUTE), "the wall check");
    // Two hours asleep: the wall clock moves, the monotonic one does not.
    sim.now.wall += 7200;
    sim.now.monotonic += MINUTE;
    assert!(sim.tick().is_some());
}

#[test]
fn a_dropped_tick_and_a_sync_of_a_write_move_the_timer() {
    let mut sim = Sim::synced();
    sim.pass(SHORT);
    sim.send(Event::Finished {
        run: None,
        trigger: Trigger::Command,
        outcome: Some(Ok(())),
        draw: 0,
    });
    sim.due_after(HOUR);
}

#[test]
fn the_draw_lengthens_the_wait() {
    let (mut sim, run) = Sim::started();
    sim.send(Event::Finished {
        run: Some(run),
        trigger: Trigger::Timer,
        outcome: Some(Ok(())),
        draw: 100,
    });
    sim.due_after(HOUR + HOUR / 10);
}
