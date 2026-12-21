//! The OS random source and nothing else (`crate-layout.md` section 3).
//!
//! Context-free and with no `tyr-*` dependency: it cannot name a port, so the binary that wires
//! it (`tyr-agent`) wraps [`fill`] in the port of `tyr-keyring`.

use thiserror::Error;

/// The operating system could not supply random bytes.
///
/// A unit error: it carries no operating-system text (`TM-LEAK-1`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
#[error("the operating system random source failed")]
pub struct RandomError;

/// Fill `buffer` with bytes from the operating system random source.
///
/// # Errors
/// [`RandomError`] when the source fails; the buffer then holds no usable bytes.
pub fn fill(buffer: &mut [u8]) -> Result<(), RandomError> {
    getrandom::fill(buffer).map_err(|_| RandomError)
}
