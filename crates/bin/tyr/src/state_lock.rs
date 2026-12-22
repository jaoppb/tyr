//! The state lock of the commands that take it (`local-state.md` section 6, `TM-DISK-11`).
//!
//! The bound is 45 seconds. `TYR_STATE_LOCK_WAIT_MS` shortens it for tests only: it is not in
//! `--help`, a value over the bound or not a number is ignored.

use std::time::Duration;

use tyr_store::{LOCK_WAIT, StateDir, StateLocker};

/// The variable that shortens the wait, in milliseconds. For tests.
pub const WAIT_VARIABLE: &str = "TYR_STATE_LOCK_WAIT_MS";

/// The wait the variable asks for, or the bound when it is absent, not a number or over it.
fn wait_from(value: Option<&std::ffi::OsStr>) -> Duration {
    let Some(text) = value.and_then(std::ffi::OsStr::to_str) else {
        return LOCK_WAIT;
    };
    match text.parse::<u64>() {
        Ok(millis) if Duration::from_millis(millis) <= LOCK_WAIT => Duration::from_millis(millis),
        Ok(_) | Err(_) => LOCK_WAIT,
    }
}

/// The lock over `state`, with the wait of the environment.
#[must_use]
pub fn locker(state: &StateDir) -> StateLocker {
    StateLocker::new(
        state.clone(),
        wait_from(std::env::var_os(WAIT_VARIABLE).as_deref()),
    )
}

#[cfg(test)]
mod tests {
    use std::ffi::OsStr;

    use super::*;

    #[test]
    fn the_bound_is_45_seconds_unless_the_variable_shortens_it() {
        assert_eq!(wait_from(None), LOCK_WAIT);
        assert_eq!(
            wait_from(Some(OsStr::new("300"))),
            Duration::from_millis(300)
        );
        assert_eq!(wait_from(Some(OsStr::new("45001"))), LOCK_WAIT);
        assert_eq!(wait_from(Some(OsStr::new("soon"))), LOCK_WAIT);
    }
}
