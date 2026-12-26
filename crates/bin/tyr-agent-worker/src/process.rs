//! What the two agent binaries take from the process they run in, shared as `wiring.rs` is until
//! #240 removes the one agent.

use std::ffi::OsStr;
use std::time::Duration;

use tyr_keyring::{RandomFailure, RandomSource};
use tyr_store::LOCK_WAIT;

/// The OS random source behind the port of `tyr-keyring`: IVs and new item keys of `encrypt`.
pub struct OsRandom;

impl RandomSource for OsRandom {
    fn fill(&self, buffer: &mut [u8]) -> Result<(), RandomFailure> {
        tyr_random::fill(buffer).map_err(|_| RandomFailure)
    }
}

/// The variable that shortens the wait for a turn, in milliseconds, as for `tyr`. For tests.
pub const WAIT_VARIABLE: &str = "TYR_STATE_LOCK_WAIT_MS";

/// The wait the variable asks for, or the bound when it is absent, not a number or over it.
#[must_use]
pub fn wait_from(value: Option<&OsStr>) -> Duration {
    let Some(text) = value.and_then(OsStr::to_str) else {
        return LOCK_WAIT;
    };
    match text.parse::<u64>() {
        Ok(millis) if Duration::from_millis(millis) <= LOCK_WAIT => Duration::from_millis(millis),
        Ok(_) | Err(_) => LOCK_WAIT,
    }
}
