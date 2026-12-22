//! Running `tyr` with a pseudo-terminal as its controlling terminal, for the picker. Linux only
//! (`setsid -c`).

use std::fs;
use std::io::{Read, Write};
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::thread;
use std::time::Duration;

use rustix::fs::{OFlags, fcntl_getfl, fcntl_setfl};
use rustix::pty::{OpenptFlags, grantpt, openpt, ptsname, unlockpt};

use crate::harness::{make_dir, scratch};

/// An `XDG_CONFIG_HOME` whose `config.toml` holds `text`.
pub fn config_home(text: &str) -> PathBuf {
    let base = scratch();
    let dir = base.join("tyr");
    make_dir(&dir);
    let file = dir.join("config.toml");
    fs::write(&file, text).unwrap();
    fs::set_permissions(&file, fs::Permissions::from_mode(0o600)).unwrap();
    base
}

/// Both `cli.picker` and `cli.fuzzy_match` on.
pub const PICKER_AND_FUZZY: &str = "[cli]\npicker = true\nfuzzy_match = true\n";

/// The header of the picker: what shows that it opened.
pub const MENU: &str = "Select an item";

/// Run `tyr` with a pseudo-terminal as its controlling terminal (and stdin), through
/// `setsid -c`; stdout and stderr are pipes. `keys` are typed when the picker has opened. The
/// second value is everything written to the terminal.
pub fn tyr_on_terminal(
    sock: &Path,
    state_home: &Path,
    config_home: &Path,
    args: &[&str],
    keys: &[u8],
) -> (Output, String) {
    let master = openpt(OpenptFlags::RDWR | OpenptFlags::NOCTTY).unwrap();
    grantpt(&master).unwrap();
    unlockpt(&master).unwrap();
    let name = ptsname(&master, Vec::new()).unwrap();
    let flags = fcntl_getfl(&master).unwrap();
    fcntl_setfl(&master, flags | OFlags::NONBLOCK).unwrap();
    let mut master = fs::File::from(master);
    let slave = fs::OpenOptions::new()
        .read(true)
        .write(true)
        .custom_flags(i32::try_from(OFlags::NOCTTY.bits()).unwrap())
        .open(name.to_str().unwrap())
        .unwrap();
    let mut child = Command::new("setsid")
        .args(["-c", "-w", env!("CARGO_BIN_EXE_tyr")])
        .args(args)
        .env_remove("TYR_LOG")
        .env_remove("NO_COLOR")
        .env_remove("XDG_RUNTIME_DIR")
        .env_remove("HOME")
        .env("XDG_STATE_HOME", state_home)
        .env("XDG_CONFIG_HOME", config_home)
        .env("TYR_AGENT_SOCK", sock)
        .stdin(Stdio::from(slave.try_clone().unwrap()))
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let mut screen = Vec::new();
    let mut typed = false;
    let mut chunk = [0_u8; 1024];
    let mut waited = 0;
    loop {
        let exited = child.try_wait().unwrap().is_some();
        // `WouldBlock` when there is nothing more for now.
        while let Ok(n @ 1..) = master.read(&mut chunk) {
            screen.extend_from_slice(&chunk[..n]);
        }
        if !typed && String::from_utf8_lossy(&screen).contains(MENU) {
            master.write_all(keys).unwrap();
            typed = true;
        }
        if exited {
            break;
        }
        waited += 1;
        assert!(waited < 3000, "tyr did not end");
        thread::sleep(Duration::from_millis(10));
    }
    let output = child.wait_with_output().unwrap();
    (output, String::from_utf8_lossy(&screen).into_owned())
}
