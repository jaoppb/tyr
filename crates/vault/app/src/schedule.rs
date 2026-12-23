//! When the background sync runs next (`cli-surface.md` section 9.3): the interval after a
//! success, the doubling backoff after a failure, the jitter and the due test. Pure: the caller
//! supplies the elapsed times and the random draw.

use std::time::Duration;

/// The longest the caller may sleep before it looks at the wall clock again, so that a sync that
/// became due across a suspend (where the monotonic clock stands still) runs soon after it.
pub const WALL_CHECK: Duration = Duration::from_mins(1);

/// The settings of the periodic sync (`agent.sync.*`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SyncTiming {
    /// The wait after a successful sync.
    pub interval: Duration,
    /// The first wait after a failure.
    pub retry_min: Duration,
    /// The longest wait after failures.
    pub retry_max: Duration,
}

/// The waits of one profile: how many runs have failed since the last success.
#[derive(Debug, Clone, Copy)]
pub struct SyncSchedule {
    timing: SyncTiming,
    failures: u32,
}

impl SyncSchedule {
    /// A schedule with no failure.
    #[must_use]
    pub const fn new(timing: SyncTiming) -> Self {
        Self {
            timing,
            failures: 0,
        }
    }

    /// A sync succeeded: the backoff ends, and the next one is an interval away.
    pub const fn succeeded(&mut self) -> Duration {
        self.failures = 0;
        self.timing.interval
    }

    /// A sync failed: the next wait is the next step of the backoff.
    pub fn failed(&mut self) -> Duration {
        self.failures = self.failures.saturating_add(1);
        self.current()
    }

    /// The wait in force, for a run that did not happen: the backoff when one is running, else
    /// the interval.
    #[must_use]
    pub fn current(&self) -> Duration {
        if self.failures == 0 {
            return self.timing.interval;
        }
        let factor = 2_u32.saturating_pow(self.failures - 1);
        self.timing
            .retry_min
            .saturating_mul(factor)
            .min(self.timing.retry_max)
    }
}

/// `wait` lengthened by 0 to 10 per cent, chosen by `draw`, so that agents do not sync in step.
#[must_use]
pub fn jittered(wait: Duration, draw: u32) -> Duration {
    wait.saturating_add(wait.saturating_mul(draw % 101) / 1000)
}

/// Whether a wait has passed. It has when either clock says so: the monotonic one stands still
/// across a suspend, and the wall one may be set backwards.
#[must_use]
pub fn is_due(wait: Duration, monotonic: Duration, wall: Duration) -> bool {
    monotonic.max(wall) >= wait
}

#[cfg(test)]
mod tests {
    use super::*;

    const TIMING: SyncTiming = SyncTiming {
        interval: Duration::from_hours(1),
        retry_min: Duration::from_mins(1),
        retry_max: Duration::from_mins(5),
    };

    #[test]
    fn a_failure_doubles_the_wait_up_to_the_maximum_and_a_success_ends_it() {
        let mut schedule = SyncSchedule::new(TIMING);
        assert_eq!(schedule.current(), TIMING.interval);
        let waits: Vec<u64> = (0..5).map(|_| schedule.failed().as_secs()).collect();
        assert_eq!(waits, [60, 120, 240, 300, 300]);
        assert_eq!(schedule.current().as_secs(), 300);
        assert_eq!(schedule.succeeded(), TIMING.interval);
        assert_eq!(schedule.failed().as_secs(), 60);
    }

    #[test]
    fn a_very_long_run_of_failures_never_overflows() {
        let mut schedule = SyncSchedule::new(TIMING);
        for _ in 0..100 {
            assert!(schedule.failed() <= TIMING.retry_max);
        }
    }

    #[test]
    fn the_jitter_only_lengthens_and_by_a_tenth_at_most() {
        let wait = Duration::from_secs(1000);
        for draw in [0, 1, 50, 100, 101, u32::MAX] {
            let jittered = jittered(wait, draw);
            assert!(jittered >= wait && jittered <= Duration::from_secs(1100));
        }
        assert_eq!(jittered(wait, 0), wait);
        assert_eq!(jittered(wait, 100), Duration::from_secs(1100));
    }

    #[test]
    fn either_clock_makes_a_wait_due() {
        let hour = Duration::from_hours(1);
        let short = Duration::from_mins(10);
        assert!(!is_due(hour, short, short));
        assert!(is_due(hour, short, hour), "after a suspend");
        assert!(is_due(hour, hour, Duration::ZERO), "wall set backwards");
    }
}
