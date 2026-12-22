//! The terminal prompt against a pseudo-terminal pair, in process. No test opens `/dev/tty`.
//! Synthetic values only (`TM-LEAK-7`).

use std::fs::{File, OpenOptions};
use std::io::{ErrorKind, Read, Write};
use std::path::PathBuf;
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use rustix::fs::{OFlags, fcntl_getfl, fcntl_setfl};
use rustix::pty::{OpenptFlags, grantpt, openpt, ptsname, unlockpt};
use rustix::termios::{LocalModes, SpecialCodeIndex, Termios, tcgetattr};
use tyr_identity::{CredentialPrompt, PromptError};
use tyr_prompt::{MAX_LINE, Terminal};
use tyr_vault::{ItemSecretError, ItemSecretInput};

struct Pty {
    master: File,
    path: PathBuf,
    // Keeps the slave open, so its settings survive between prompts.
    _keeper: File,
}

impl Pty {
    fn new() -> Self {
        let master = openpt(OpenptFlags::RDWR | OpenptFlags::NOCTTY).unwrap();
        grantpt(&master).unwrap();
        unlockpt(&master).unwrap();
        let name = ptsname(&master, Vec::new()).unwrap();
        let path = PathBuf::from(name.to_str().unwrap());
        let keeper = OpenOptions::new()
            .read(true)
            .write(true)
            .open(&path)
            .unwrap();
        Self {
            master: File::from(master),
            path,
            _keeper: keeper,
        }
    }

    fn terminal(&self) -> Terminal {
        Terminal::at(&self.path)
    }

    fn settings(&self) -> Termios {
        tcgetattr(&self.master).unwrap()
    }

    /// Wait until the prompt text is on the master and the settings satisfy `ready`.
    fn wait_for(&self, ready: impl Fn(&Termios) -> bool) {
        let start = Instant::now();
        while !ready(&self.settings()) {
            assert!(
                start.elapsed() < Duration::from_secs(5),
                "the prompt never started"
            );
            thread::sleep(Duration::from_millis(5));
        }
    }

    fn send(&mut self, bytes: &[u8]) {
        self.master.write_all(bytes).unwrap();
    }

    /// Everything the terminal has shown so far.
    fn output(&mut self) -> Vec<u8> {
        let flags = fcntl_getfl(&self.master).unwrap();
        fcntl_setfl(&self.master, flags | OFlags::NONBLOCK).unwrap();
        let mut out = Vec::new();
        let mut chunk = [0_u8; 256];
        loop {
            match self.master.read(&mut chunk) {
                Ok(0) => break,
                Ok(n) => out.extend_from_slice(&chunk[..n]),
                Err(error) if error.kind() == ErrorKind::WouldBlock => break,
                Err(_) => break,
            }
        }
        fcntl_setfl(&self.master, flags).unwrap();
        out
    }
}

const fn silent(settings: &Termios) -> bool {
    !settings.local_modes.contains(LocalModes::ECHO)
        && !settings.local_modes.contains(LocalModes::ISIG)
}

fn assert_restored(before: &Termios, after: &Termios) {
    assert_eq!(before.local_modes, after.local_modes);
    assert_eq!(
        before.special_codes[SpecialCodeIndex::VEOL],
        after.special_codes[SpecialCodeIndex::VEOL]
    );
    assert!(after.local_modes.contains(LocalModes::ECHO));
    assert!(after.local_modes.contains(LocalModes::ISIG));
    assert!(after.local_modes.contains(LocalModes::ICANON));
}

fn ask<T: Send + 'static>(
    pty: &Pty,
    prompt: impl FnOnce(Terminal) -> T + Send + 'static,
) -> JoinHandle<T> {
    let terminal = pty.terminal();
    thread::spawn(move || prompt(terminal))
}

#[test]
fn the_password_is_read_with_echo_and_signals_off_and_the_settings_come_back() {
    let mut pty = Pty::new();
    let before = pty.settings();
    let handle = ask(&pty, |mut terminal| terminal.master_password());
    pty.wait_for(silent);
    assert!(
        pty.settings().local_modes.contains(LocalModes::ICANON),
        "line editing stays"
    );
    pty.send(b"sentinel pass\n");
    let password = handle.join().unwrap().unwrap();
    assert_eq!(password.expose_bytes(), b"sentinel pass");
    assert_restored(&before, &pty.settings());
    let shown = String::from_utf8(pty.output()).unwrap();
    assert!(shown.starts_with("Master password: "), "{shown:?}");
    assert!(
        !shown.contains("sentinel"),
        "the password was echoed: {shown:?}"
    );
    assert!(shown.ends_with('\n'), "a newline follows the hidden input");
}

#[test]
fn the_code_is_trimmed_and_prompted_by_name() {
    let mut pty = Pty::new();
    let handle = ask(&pty, |mut terminal| terminal.totp_code());
    pty.wait_for(silent);
    pty.send(b"  123456 \n");
    assert_eq!(handle.join().unwrap().unwrap().expose_str(), "123456");
    let shown = String::from_utf8(pty.output()).unwrap();
    assert!(shown.starts_with("Two-factor code: "), "{shown:?}");
    assert!(!shown.contains("123456"));
}

#[test]
fn the_email_is_echoed_but_signals_are_off() {
    let mut pty = Pty::new();
    let before = pty.settings();
    let handle = ask(&pty, |mut terminal| terminal.email());
    pty.wait_for(|settings| !settings.local_modes.contains(LocalModes::ISIG));
    assert!(pty.settings().local_modes.contains(LocalModes::ECHO));
    pty.send(b"user@example.test\n");
    assert_eq!(handle.join().unwrap().unwrap(), "user@example.test");
    assert_restored(&before, &pty.settings());
    let shown = String::from_utf8(pty.output()).unwrap();
    assert!(shown.starts_with("Email: "), "{shown:?}");
    assert!(shown.contains("user@example.test"), "the email is echoed");
}

#[test]
fn ctrl_c_and_ctrl_backslash_cancel_and_restore() {
    for key in [0x03_u8, 0x1c] {
        let mut pty = Pty::new();
        let before = pty.settings();
        let handle = ask(&pty, |mut terminal| terminal.master_password());
        pty.wait_for(silent);
        pty.send(&[b'a', b'b', key]);
        assert_eq!(handle.join().unwrap().unwrap_err(), PromptError::Cancelled);
        assert_restored(&before, &pty.settings());
    }
}

#[test]
fn ctrl_z_is_ignored() {
    let mut pty = Pty::new();
    let handle = ask(&pty, |mut terminal| terminal.master_password());
    pty.wait_for(silent);
    pty.send(b"ab\x1acd\n");
    assert_eq!(handle.join().unwrap().unwrap().expose_bytes(), b"abcd");
}

#[test]
fn a_line_over_the_limit_is_too_long_and_the_settings_come_back() {
    let mut pty = Pty::new();
    let before = pty.settings();
    let handle = ask(&pty, |mut terminal| terminal.master_password());
    pty.wait_for(silent);
    let mut line = vec![b'x'; MAX_LINE + 1];
    line.push(b'\n');
    pty.send(&line);
    assert_eq!(handle.join().unwrap().unwrap_err(), PromptError::TooLong);
    assert_restored(&before, &pty.settings());

    let handle = ask(&pty, |mut terminal| terminal.master_password());
    pty.wait_for(silent);
    let mut exact = vec![b'y'; MAX_LINE];
    exact.push(b'\n');
    pty.send(&exact);
    assert_eq!(
        handle.join().unwrap().unwrap().expose_bytes().len(),
        MAX_LINE
    );
}

#[test]
fn end_of_input_with_nothing_read_is_unavailable_and_restores() {
    let mut pty = Pty::new();
    let before = pty.settings();
    let handle = ask(&pty, |mut terminal| terminal.master_password());
    pty.wait_for(silent);
    pty.send(&[0x04]);
    assert_eq!(
        handle.join().unwrap().unwrap_err(),
        PromptError::Unavailable
    );
    assert_restored(&before, &pty.settings());
}

#[test]
fn a_terminal_that_cannot_be_opened_is_unavailable() {
    for path in ["/nonexistent/tyr-tty", "/dev/null"] {
        let mut terminal = Terminal::at(path);
        assert_eq!(
            terminal.master_password().unwrap_err(),
            PromptError::Unavailable,
            "{path}"
        );
        assert_eq!(terminal.email().unwrap_err(), PromptError::Unavailable);
    }
    assert!(!Terminal::at("/nonexistent/tyr-tty").can_open());
    assert!(Terminal::at("/dev/null").can_open());
}

type Secret = fn(&mut Terminal) -> Result<tyr_vault_domain::Plaintext, ItemSecretError>;

#[test]
fn each_item_secret_is_prompted_by_name_with_echo_off_and_comes_back_as_given() {
    let secrets: [(&str, Secret); 3] = [
        ("Password: ", |t| t.password()),
        ("TOTP secret: ", |t| t.totp_secret()),
        ("Notes: ", |t| t.notes()),
    ];
    for (text, ask_secret) in secrets {
        let mut pty = Pty::new();
        let before = pty.settings();
        let handle = ask(&pty, move |mut terminal| ask_secret(&mut terminal));
        pty.wait_for(silent);
        pty.send(b" sentinel value \n");
        let value = handle.join().unwrap().unwrap();
        // As given: neither trimmed nor checked here.
        assert_eq!(value.expose_bytes(), b" sentinel value ");
        assert_restored(&before, &pty.settings());
        let shown = String::from_utf8(pty.output()).unwrap();
        assert!(shown.starts_with(text), "{shown:?}");
        assert!(
            !shown.contains("sentinel"),
            "the value was echoed: {shown:?}"
        );
    }
}

#[test]
fn ctrl_c_at_an_item_secret_cancels_and_an_over_long_value_is_too_long() {
    let mut pty = Pty::new();
    let before = pty.settings();
    let handle = ask(&pty, |mut terminal| terminal.password());
    pty.wait_for(silent);
    pty.send(&[b'a', 0x03]);
    assert_eq!(
        handle.join().unwrap().err().unwrap(),
        ItemSecretError::Cancelled
    );
    assert_restored(&before, &pty.settings());

    let mut pty = Pty::new();
    let handle = ask(&pty, |mut terminal| terminal.notes());
    pty.wait_for(silent);
    let mut line = vec![b'x'; MAX_LINE + 1];
    line.push(b'\n');
    pty.send(&line);
    assert_eq!(
        handle.join().unwrap().err().unwrap(),
        ItemSecretError::TooLong
    );
}

#[test]
fn a_terminal_that_cannot_be_opened_has_no_item_secret() {
    let mut terminal = Terminal::at("/nonexistent/tty");
    assert_eq!(
        terminal.password().err().unwrap(),
        ItemSecretError::Unavailable
    );
}
