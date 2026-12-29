//! The public socket a service manager passed (`ipc-contract.md` section 8.1): systemd by the
//! `LISTEN_FDS` rule, launchd by the name of the `Sockets` entry. The supervisor checks it.

use std::ffi::{CStr, OsStr};
use std::os::unix::net::UnixListener;

use tyr_ipc::InheritedError;

/// The `Sockets` entry of the launchd property list.
const LAUNCHD_SOCKET: &CStr = c"Listeners";

/// The first descriptor of `sd_listen_fds(3)`.
const FIRST: i32 = 3;

/// The variables of socket activation, which no worker is given.
pub const VARIABLES: [&str; 4] = [
    "LISTEN_PID",
    "LISTEN_PIDFDID",
    "LISTEN_FDS",
    "LISTEN_FDNAMES",
];

/// How many sockets systemd passed to this process: none when `LISTEN_PID` is not `pid`.
fn passed(listen_pid: Option<&OsStr>, listen_fds: Option<&OsStr>, pid: u32) -> Result<usize, ()> {
    // A value that is no number counts as none.
    // arch-lint: allow(no-silent-result-drop)
    let number = |value: &OsStr| value.to_str().and_then(|v| v.parse::<u32>().ok());
    if listen_pid.and_then(number) != Some(pid) {
        return Ok(0);
    }
    listen_fds
        .and_then(number)
        .map_or(Err(()), |count| usize::try_from(count).map_err(|_| ()))
}

/// The socket this process was started with, or none.
///
/// Call it before anything opens a descriptor.
pub fn inherited() -> Result<Option<UnixListener>, InheritedError> {
    let count = passed(
        std::env::var_os("LISTEN_PID").as_deref(),
        std::env::var_os("LISTEN_FDS").as_deref(),
        std::process::id(),
    )
    .map_err(|()| InheritedError)?;
    match count {
        0 => {}
        1 => {
            let [socket] = tyr_hardening::adopt_descriptors([FIRST]).map_err(|_| InheritedError)?;
            return Ok(Some(socket.into()));
        }
        _ => return Err(InheritedError),
    }
    let mut sockets = tyr_hardening::launchd_sockets(LAUNCHD_SOCKET).map_err(|_| InheritedError)?;
    match sockets.len() {
        0 => Ok(None),
        1 => Ok(sockets.pop().map(UnixListener::from)),
        _ => Err(InheritedError),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_a_count_meant_for_this_process_is_read() {
        let os = |v: &'static str| Some(OsStr::new(v));
        assert_eq!(passed(None, os("1"), 7), Ok(0));
        assert_eq!(passed(os("8"), os("1"), 7), Ok(0), "another process");
        assert_eq!(passed(os("7"), os("1"), 7), Ok(1));
        assert_eq!(passed(os("7"), os("2"), 7), Ok(2));
        assert_eq!(passed(os("7"), None, 7), Err(()));
        assert_eq!(passed(os("7"), os("x"), 7), Err(()));
    }
}
