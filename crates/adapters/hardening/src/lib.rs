//! Process hardening: the only crate of the workspace that contains `unsafe`.
//!
//! Protections (`docs/architecture/threat-model.md`, sections 4 and 10):
//!
//! - [`disable_core_dumps`]: `RLIMIT_CORE` to 0 (`TM-MEM-6`, `TM-MEM-11`).
//! - [`deny_inspection`]: `PR_SET_DUMPABLE` 0 on Linux, `PT_DENY_ATTACH` on macOS (`TM-MEM-7`).
//! - [`protect_pages`]: `mlock` and `MADV_DONTDUMP` on the pages of a value (`TM-MEM-9`,
//!   `TM-MEM-10`).
//!
//! Exactly three call sites use `unsafe`: `rustix::mm::mlock`, `rustix::mm::madvise` and, on
//! macOS, `libc::ptrace(PT_DENY_ATTACH)`. Each carries a `// SAFETY:` comment. The OS calls sit
//! behind the private [`Os`] trait so that the sequence and the error mapping are unit-tested with
//! a fake that fails.

#[cfg(not(any(target_os = "linux", target_os = "macos")))]
compile_error!("tyr-hardening supports Linux and macOS only");

mod pages;
mod system;

use std::io;

use thiserror::Error;

pub use pages::page_range;

/// A protection step that failed. It names the step and carries no data beyond the OS error kind.
#[derive(Debug, Error, Clone, Copy, PartialEq, Eq)]
pub enum HardeningError {
    /// `RLIMIT_CORE` could not be set to 0.
    #[error("cannot disable core dumps ({0:?})")]
    CoreDumps(io::ErrorKind),
    /// The process could not be made non-dumpable or its debugger attach could not be denied.
    #[error("cannot deny debugger attach ({0:?})")]
    Inspection(io::ErrorKind),
}

/// The result of one best-effort protection of [`protect_pages`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Outcome {
    /// The system call succeeded.
    Applied,
    /// The system call failed; it is not retried.
    Failed,
    /// The platform has no such protection.
    Unsupported,
}

impl Outcome {
    /// The word used in log lines: `applied`, `failed` or `unsupported`.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Applied => "applied",
            Self::Failed => "failed",
            Self::Unsupported => "unsupported",
        }
    }
}

/// What [`protect_pages`] achieved.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PageProtection {
    /// `mlock`: the pages stay out of swap (`TM-MEM-9`).
    pub mlock: Outcome,
    /// `MADV_DONTDUMP`: the pages stay out of core dumps (`TM-MEM-10`). Always
    /// [`Outcome::Unsupported`] on macOS.
    pub dont_dump: Outcome,
}

/// The operating-system calls, so that the sequence is testable without making them fail.
pub(crate) trait Os {
    fn disable_core_dumps(&self) -> io::Result<()>;
    fn deny_inspection(&self) -> io::Result<()>;
    fn page_size(&self) -> usize;
    /// Lock the page-aligned range `[start, start + len)`.
    fn mlock(&self, start: usize, len: usize) -> io::Result<()>;
    /// Exclude the page-aligned range from core dumps; `None` when the platform cannot.
    fn dont_dump(&self, start: usize, len: usize) -> Option<io::Result<()>>;
}

/// Set `RLIMIT_CORE` (soft and hard) to 0, so that a crash leaves no dump (`TM-MEM-6`,
/// `TM-MEM-11`).
///
/// # Errors
///
/// Returns [`HardeningError::CoreDumps`] when the limit cannot be set. The caller refuses to
/// start.
pub fn disable_core_dumps() -> Result<(), HardeningError> {
    disable_core_dumps_with(&system::System)
}

/// Make the process non-dumpable (Linux `PR_SET_DUMPABLE` 0) or deny debugger attach (macOS
/// `PT_DENY_ATTACH`) (`TM-MEM-7`).
///
/// # Errors
///
/// Returns [`HardeningError::Inspection`] when the call fails.
pub fn deny_inspection() -> Result<(), HardeningError> {
    deny_inspection_with(&system::System)
}

/// `mlock` the pages that hold `value`, then mark them `MADV_DONTDUMP`.
///
/// The range is the bytes of the value rounded out to whole pages, so other data sharing those
/// pages is protected too. Neither call is retried; each failure is reported in the result (`TM-MEM-9`, `TM-MEM-10`).
#[must_use]
pub fn protect_pages<T: ?Sized>(value: &T) -> PageProtection {
    let address = std::ptr::from_ref(value).cast::<()>() as usize;
    protect_range_with(&system::System, address, size_of_val(value))
}

pub(crate) fn disable_core_dumps_with(os: &impl Os) -> Result<(), HardeningError> {
    os.disable_core_dumps()
        .map_err(|error| HardeningError::CoreDumps(error.kind()))
}

pub(crate) fn deny_inspection_with(os: &impl Os) -> Result<(), HardeningError> {
    os.deny_inspection()
        .map_err(|error| HardeningError::Inspection(error.kind()))
}

pub(crate) fn protect_range_with(os: &impl Os, address: usize, len: usize) -> PageProtection {
    let (start, length) = page_range(address, len, os.page_size());
    let mlock = match os.mlock(start, length) {
        Ok(()) => Outcome::Applied,
        Err(_) => Outcome::Failed,
    };
    let dont_dump = match os.dont_dump(start, length) {
        Some(Ok(())) => Outcome::Applied,
        Some(Err(_)) => Outcome::Failed,
        None => Outcome::Unsupported,
    };
    PageProtection { mlock, dont_dump }
}

#[cfg(test)]
mod tests;
