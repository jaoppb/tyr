//! The wiring of the runs: who gets which channel. No runtime and no wait.

use tyr_ipc::{ErrorBody, ErrorCode};

use super::*;
use crate::Timings;

fn moment() -> Moment {
    Moment {
        monotonic: std::time::Instant::now(),
        wall: 0,
    }
}

fn failed() -> SyncAnswer {
    Err(ErrorBody {
        code: ErrorCode::Internal,
        message: String::new(),
        detail: None,
        stamp: None,
        candidates: Box::default(),
        skipped: None,
        synced: None,
    })
}

#[test]
fn a_request_joins_the_run_in_flight_and_gets_its_answer() {
    let background = Background::new(Timings::off());
    let Requested::Started { run, sender, .. } = background.sync_requested(moment()) else {
        panic!("no run");
    };
    let Requested::Joined(joined) = background.sync_requested(moment()) else {
        panic!("not joined");
    };
    let answer = failed();
    let ended = Ended {
        run: Some(run),
        trigger: Trigger::Command,
        answer: Some(&answer),
    };
    background.ended(&ended, moment(), 0, || {
        sender.send(Some(answer.clone())).unwrap();
    });
    assert!(joined.borrow().is_some());
    assert!(matches!(
        background.sync_requested(moment()),
        Requested::Started { .. }
    ));
}

#[test]
fn an_abandoned_run_is_not_joined() {
    let background = Background::new(Timings::off());
    let Requested::Started { run, .. } = background.sync_requested(moment()) else {
        panic!("no run");
    };
    background.abandoned(run, moment());
    assert!(matches!(
        background.sync_requested(moment()),
        Requested::Started { .. }
    ));
}
