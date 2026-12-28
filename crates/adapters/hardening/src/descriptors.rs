//! The descriptors a parent hands to the program it starts (`ipc-contract.md` section 11.4): the
//! parent keeps their numbers and passes them as arguments, the child takes them by number.

use std::io;
use std::os::fd::{AsRawFd, BorrowedFd, FromRawFd, OwnedFd, RawFd};
use std::os::unix::process::CommandExt;
use std::process::Command;
use std::sync::atomic::{AtomicBool, Ordering};

use rustix::io::{FdFlags, fcntl_getfd, fcntl_setfd};
use thiserror::Error;

/// The first number that is not stdin, stdout or stderr.
const FIRST: RawFd = 3;

/// Why the inherited descriptors could not be taken.
#[derive(Debug, Error, Clone, Copy, PartialEq, Eq)]
pub enum DescriptorError {
    /// A number is stdin, stdout or stderr, or below them, or is given twice.
    #[error("not the number of an inherited descriptor")]
    Number,
    /// No descriptor is open under the number.
    #[error("the descriptor is not open")]
    NotOpen,
    /// The descriptor closes on exec, so this process opened it: it was not inherited.
    #[error("the descriptor was not inherited")]
    NotInherited,
    /// The descriptors were taken already.
    #[error("the descriptors were already taken")]
    Taken,
}

/// Let the program that `command` starts lead a session of its own, away from the terminal of the
/// person who started it.
#[allow(unsafe_code)]
pub fn new_session(command: &mut Command) {
    let leave = || {
        rustix::process::setsid()?;
        Ok(())
    };
    // SAFETY: the closure runs in the child between fork and exec, where it only calls `setsid`,
    // which is async-signal-safe; it allocates nothing and takes no lock.
    unsafe { command.pre_exec(leave) };
}

/// Own the descriptors this process was started with, and mark each close-on-exec.
///
/// Call it once, first thing: it succeeds one time in a process. A number is taken only when it is
/// above stderr and its descriptor does not close on exec, which holds for no descriptor that the
/// standard library or an async runtime opened.
///
/// # Errors
///
/// [`DescriptorError`]; nothing is owned or closed then.
#[allow(unsafe_code)]
pub fn adopt_descriptors<const N: usize>(
    numbers: [RawFd; N],
) -> Result<[OwnedFd; N], DescriptorError> {
    static TAKEN: AtomicBool = AtomicBool::new(false);
    // Every number first, so that nothing is looked at when one is wrong.
    if numbers
        .iter()
        .enumerate()
        .any(|(index, &number)| number < FIRST || numbers[..index].contains(&number))
    {
        return Err(DescriptorError::Number);
    }
    for &number in &numbers {
        // SAFETY: the number is not -1, and the borrow ends with the one `fcntl` call, which
        // answers an error for a number that is not open.
        let borrowed = unsafe { BorrowedFd::borrow_raw(number) };
        let flags = fcntl_getfd(borrowed).map_err(|_| DescriptorError::NotOpen)?;
        if flags.contains(FdFlags::CLOEXEC) {
            return Err(DescriptorError::NotInherited);
        }
    }
    if TAKEN.swap(true, Ordering::SeqCst) {
        return Err(DescriptorError::Taken);
    }
    let owned = numbers.map(|number| {
        // SAFETY: the descriptor is open, was inherited through exec (it does not close on exec),
        // so no value of this process owns it, and this runs once, for distinct numbers.
        unsafe { OwnedFd::from_raw_fd(number) }
    });
    for descriptor in &owned {
        fcntl_setfd(descriptor, FdFlags::CLOEXEC).map_err(|_| DescriptorError::NotOpen)?;
    }
    Ok(owned)
}

/// Let the program that `command` starts inherit `descriptors`.
///
/// Each comes to it under the number it has here,
/// which is returned for the arguments. Only that program: they stay close-on-exec in this
/// process. `command` holds them open.
///
/// # Errors
///
/// When a descriptor is stdin, stdout or stderr or below, which `command` sets up itself.
#[allow(unsafe_code)]
pub fn pass_descriptors(
    command: &mut Command,
    descriptors: Vec<OwnedFd>,
) -> io::Result<Vec<RawFd>> {
    let numbers: Vec<RawFd> = descriptors.iter().map(AsRawFd::as_raw_fd).collect();
    if numbers.iter().any(|&number| number < FIRST) {
        return Err(io::Error::from(io::ErrorKind::InvalidInput));
    }
    let inherit = move || {
        for descriptor in &descriptors {
            fcntl_setfd(descriptor, FdFlags::empty())?;
        }
        Ok(())
    };
    // SAFETY: the closure runs in the child between fork and exec, where it only calls `fcntl`,
    // which is async-signal-safe; it allocates nothing and takes no lock.
    unsafe { command.pre_exec(inherit) };
    Ok(numbers)
}

#[cfg(test)]
mod tests {
    use std::os::fd::IntoRawFd;

    use super::*;

    /// One test, since a process takes its descriptors once.
    #[test]
    fn only_an_inherited_descriptor_is_taken_and_only_once() {
        // A test with no runtime.
        // arch-lint: allow(no-sync-io) reason="a test with no runtime"
        let file = std::fs::File::open("/dev/null").unwrap();
        let ours = file.as_raw_fd();
        for numbers in [[0, ours], [ours, ours], [-1, ours]] {
            assert_eq!(
                adopt_descriptors(numbers).unwrap_err(),
                DescriptorError::Number
            );
        }
        assert_eq!(
            adopt_descriptors([ours]).unwrap_err(),
            DescriptorError::NotInherited
        );
        assert_eq!(
            adopt_descriptors([1_000_000]).unwrap_err(),
            DescriptorError::NotOpen
        );
        // `dup` leaves close-on-exec off, as a descriptor that came through exec has it.
        let inherited = rustix::io::dup(&file).unwrap().into_raw_fd();
        let [taken] = adopt_descriptors([inherited]).unwrap();
        assert_eq!(taken.as_raw_fd(), inherited);
        assert!(fcntl_getfd(&taken).unwrap().contains(FdFlags::CLOEXEC));
        let second = rustix::io::dup(&file).unwrap();
        assert_eq!(
            adopt_descriptors([second.as_raw_fd()]).unwrap_err(),
            DescriptorError::Taken
        );
    }
}
