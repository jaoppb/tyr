//! The listening sockets launchd passes to a job it started, by the name they have in the `Sockets`
//! entry of its property list (`ipc-contract.md` section 8.1). `launch_activate_socket(3)`.

use std::ffi::CStr;
use std::os::fd::OwnedFd;

use thiserror::Error;

/// launchd passed something that could not be taken.
#[derive(Debug, Error, Clone, Copy, PartialEq, Eq)]
#[error("cannot take the sockets launchd passed (error {0})")]
pub struct LaunchdError(pub i32);

/// The sockets launchd holds for this process under `name`, each close-on-exec. Empty when this
/// process was not started by launchd or its job has no such entry, and on every other platform.
///
/// # Errors
///
/// [`LaunchdError`] with the error number of any other failure.
#[cfg(not(target_os = "macos"))]
pub const fn launchd_sockets(_name: &CStr) -> Result<Vec<OwnedFd>, LaunchdError> {
    Ok(Vec::new())
}

/// The sockets launchd holds for this process under `name`, each close-on-exec. Empty when this
/// process was not started by launchd or its job has no such entry, and on every other platform.
///
/// # Errors
///
/// [`LaunchdError`] with the error number of any other failure.
#[cfg(target_os = "macos")]
#[allow(unsafe_code)]
pub fn launchd_sockets(name: &CStr) -> Result<Vec<OwnedFd>, LaunchdError> {
    use std::os::fd::{FromRawFd, RawFd};

    use rustix::io::{FdFlags, fcntl_setfd};

    unsafe extern "C" {
        fn launch_activate_socket(
            name: *const libc::c_char,
            descriptors: *mut *mut libc::c_int,
            count: *mut libc::size_t,
        ) -> libc::c_int;
    }

    let mut descriptors: *mut libc::c_int = std::ptr::null_mut();
    let mut count: libc::size_t = 0;
    // SAFETY: `name` is a C string, and the two pointers are to live locals that the call fills.
    let status =
        unsafe { launch_activate_socket(name.as_ptr(), &raw mut descriptors, &raw mut count) };
    match status {
        0 => {}
        // Not a launchd job, or a job with no such socket.
        libc::ESRCH | libc::ENOENT => return Ok(Vec::new()),
        other => return Err(LaunchdError(other)),
    }
    // SAFETY: on success `descriptors` points to `count` numbers that the call allocated.
    let numbers: Vec<RawFd> = unsafe { std::slice::from_raw_parts(descriptors, count) }.to_vec();
    // SAFETY: the array was allocated by `launch_activate_socket` with `malloc`, and is not used
    // again.
    unsafe { libc::free(descriptors.cast()) };
    let owned: Vec<OwnedFd> = numbers
        .into_iter()
        // SAFETY: each number is an open descriptor that launchd passed to this process and that
        // nothing else in it owns; the call hands over ownership.
        .map(|number| unsafe { OwnedFd::from_raw_fd(number) })
        .collect();
    for descriptor in &owned {
        fcntl_setfd(descriptor, FdFlags::CLOEXEC)
            .map_err(|error| LaunchdError(error.raw_os_error()))?;
    }
    Ok(owned)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A test process is no launchd job: nothing is taken and nothing fails.
    #[test]
    fn a_process_launchd_did_not_start_has_no_socket() {
        assert_eq!(launchd_sockets(c"Listeners").map(|s| s.len()), Ok(0));
    }
}
