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
use tyr_prompt::{CredentialPrompt, PromptError};
use tyr_prompt::{ItemSecretError, ItemSecretInput};
use tyr_prompt::{MAX_LINE, Terminal};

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

    /// Read the master until `needle` has been shown, and return everything read. Unlike the
    /// settings, what was shown cannot be missed when the other side has already moved on.
    fn wait_for_output(&mut self, needle: &str) -> Vec<u8> {
        let start = Instant::now();
        let mut shown = Vec::new();
        while !String::from_utf8_lossy(&shown).contains(needle) {
            assert!(
                start.elapsed() < Duration::from_secs(5),
                "{needle:?} was never shown"
            );
            shown.extend(self.output());
            thread::sleep(Duration::from_millis(5));
        }
        shown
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
    assert!(
        shown.starts_with("Master password (default): "),
        "{shown:?}"
    );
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
    assert!(
        shown.starts_with("Two-factor code (default): "),
        "{shown:?}"
    );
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

type Secret = fn(&mut Terminal) -> Result<tyr_prompt::Typed, ItemSecretError>;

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

/// Open the picker on `rows`, type `keys` once it is up, and return the answer with everything
/// drawn.
fn picked(rows: &[&str], keys: &[u8]) -> (Result<usize, PromptError>, String) {
    let mut pty = Pty::new();
    let terminal = pty.terminal();
    let rows: Vec<String> = rows.iter().map(|&row| row.to_owned()).collect();
    let handle = thread::spawn(move || terminal.pick(&rows));
    pty.wait_for(|settings| !settings.local_modes.contains(LocalModes::ICANON));
    pty.send(keys);
    let mut screen = Vec::new();
    let start = Instant::now();
    while !handle.is_finished() {
        assert!(start.elapsed() < Duration::from_secs(5), "no answer");
        screen.extend(pty.output());
        thread::sleep(Duration::from_millis(5));
    }
    let answer = handle.join().unwrap();
    screen.extend(pty.output());
    let restored = pty.settings().local_modes;
    assert!(restored.contains(LocalModes::ICANON | LocalModes::ECHO | LocalModes::ISIG));
    (answer, String::from_utf8_lossy(&screen).into_owned())
}

#[test]
fn the_picker_moves_with_the_arrows_and_j_k_and_stops_at_the_ends() {
    let rows = ["one", "two", "three"];
    assert_eq!(picked(&rows, b"\r").0, Ok(0));
    assert_eq!(picked(&rows, b"\x1b[B\r").0, Ok(1));
    assert_eq!(picked(&rows, b"jj\n").0, Ok(2));
    assert_eq!(picked(&rows, b"jjjjk\r").0, Ok(1));
    assert_eq!(picked(&rows, b"\x1b[B\x1b[B\x1b[A\r").0, Ok(1));
    assert_eq!(picked(&rows, b"\x1bOBk\x1b[A\r").0, Ok(0));
    // Other keys and longer sequences are ignored.
    assert_eq!(picked(&rows, b"x\x1b[5~\x1a\x1b[1;5B\r").0, Ok(1));
}

#[test]
fn esc_q_and_ctrl_c_cancel_the_picker() {
    for keys in [b"\x1b".as_slice(), b"q", b"\x03", b"\x1c", b"j\x1b"] {
        assert_eq!(
            picked(&["one", "two"], keys).0,
            Err(PromptError::Cancelled),
            "{keys:?}"
        );
    }
}

#[test]
fn the_picker_cleans_rows_scrolls_and_erases_itself() {
    let (_, screen) = picked(&["a\x1b[31mred\nline"], b"\r");
    assert!(screen.contains("a?[31mred?line"), "{screen:?}");
    // Cursor hidden and no wrapping, both restored, and the menu erased before the end.
    assert!(screen.starts_with("\x1b[?25l\x1b[?7l"));
    assert!(
        screen.ends_with("\x1b[2A\r\x1b[J\x1b[?7h\x1b[?25h"),
        "{screen:?}"
    );

    let rows: Vec<String> = (1..=14).map(|n| format!("row-{n:02}")).collect();
    let rows: Vec<&str> = rows.iter().map(String::as_str).collect();
    let (answer, screen) = picked(&rows, b"\r");
    assert_eq!(answer, Ok(0));
    assert!(
        screen.contains("row-10") && !screen.contains("row-11"),
        "a window of ten rows"
    );
    let (answer, screen) = picked(&rows, &[b"j".repeat(13), b"\r".to_vec()].concat());
    assert_eq!(answer, Ok(13));
    assert!(screen.contains("> row-14") && screen.contains("[14/14]"));
}

#[test]
fn a_long_row_is_cut_to_the_width() {
    let long = "x".repeat(200);
    let (_, screen) = picked(&[&long], b"\r");
    let shown = screen.matches('x').count();
    // A pseudo-terminal that says no size is 80 columns: the marker and one spare.
    assert_eq!(shown, 77, "{screen:?}");
}

#[test]
fn the_picker_ignores_what_was_typed_before_it_opened_and_needs_rows() {
    let mut pty = Pty::new();
    pty.send(b"\r");
    // The kernel delivers input asynchronously: only its echo says that the Enter has arrived,
    // and so that opening the picker finds it typed already (#203).
    pty.wait_for_output("\n");
    let terminal = pty.terminal();
    let handle = thread::spawn(move || terminal.pick(&["one".to_owned(), "two".to_owned()]));
    // The list, not the settings: a picker that took the Enter has restored them already.
    pty.wait_for_output("Select an item");
    pty.send(b"q");
    assert_eq!(handle.join().unwrap(), Err(PromptError::Cancelled));
    assert_eq!(pty.terminal().pick(&[]), Err(PromptError::Failed));
    assert_eq!(
        Terminal::at("/nonexistent/tty").pick(&["one".to_owned()]),
        Err(PromptError::Unavailable)
    );
}
