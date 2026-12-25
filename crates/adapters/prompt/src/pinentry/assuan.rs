//! The Assuan dialogue with a pinentry (`pinentry-protocol.md` section 5), over any reader and
//! writer so it is tested without a process.
//!
//! The secret is read byte by byte into buffers of fixed capacity that are wiped on drop
//! (`TM-MEM-12`); nothing here logs or returns a line of what the child sent.

use std::io::{self, Read, Write};

use crate::PromptError;
use zeroize::Zeroizing;

use crate::line::Line;

/// The longest line accepted from the child, the line feed included (the Assuan limit).
pub const MAX_REPLY: usize = 1002;

/// `GPG_ERR_CANCELED` and `GPG_ERR_FULLY_CANCELED`.
const CANCELED: [u32; 2] = [99, 198];

/// What is asked.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Question {
    /// The master password.
    MasterPassword,
    /// The TOTP code.
    TotpCode,
    /// The password of an item being written.
    ItemPassword,
    /// The TOTP secret of an item being written.
    ItemTotp,
    /// The notes of an item being written, one line.
    ItemNotes,
}

impl Question {
    /// The dialog's description; the credentials of the account name the `profile`.
    fn description(self, profile: &str) -> String {
        match self {
            Self::MasterPassword => {
                format!("Enter the master password of the Bitwarden profile {profile}.")
            }
            Self::TotpCode => {
                format!("Enter the code from your authenticator app for the profile {profile}.")
            }
            Self::ItemPassword => "Enter the new password of the item.".to_owned(),
            Self::ItemTotp => "Enter the TOTP secret of the item.".to_owned(),
            Self::ItemNotes => "Enter the notes of the item (one line).".to_owned(),
        }
    }

    fn prompt(self, profile: &str) -> String {
        match self {
            Self::MasterPassword => format!("Master password ({profile}):"),
            Self::TotpCode => format!("Two-factor code ({profile}):"),
            Self::ItemPassword => "Password:".to_owned(),
            Self::ItemTotp => "TOTP secret:".to_owned(),
            Self::ItemNotes => "Notes:".to_owned(),
        }
    }
}

/// The values of the `OPTION` lines, each sent only when it is present and clean.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Options {
    /// `ttyname`: the terminal, for the curses and tty flavours.
    pub ttyname: Option<String>,
    /// `ttytype`: `TERM`.
    pub ttytype: Option<String>,
    /// `lc-ctype`.
    pub lc_ctype: Option<String>,
    /// `lc-messages`.
    pub lc_messages: Option<String>,
}

/// One line the child sent.
enum Reply {
    Ok,
    Err(u32),
    Data,
    Skip,
    Other,
}

/// `%`, CR and LF are escaped in the argument of a command.
fn escape(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for character in text.chars() {
        match character {
            '%' => out.push_str("%25"),
            '\r' => out.push_str("%0D"),
            '\n' => out.push_str("%0A"),
            other => out.push(other),
        }
    }
    out
}

const fn hex(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        b'A'..=b'F' => Some(byte - b'A' + 10),
        _ => None,
    }
}

/// The dialogue over `reader` (the child's stdout) and `writer` (its stdin).
pub struct Dialogue<R, W> {
    reader: R,
    writer: W,
    profile: String,
}

impl<R: Read, W: Write> Dialogue<R, W> {
    pub fn new(reader: R, writer: W) -> Self {
        Self {
            reader,
            writer,
            profile: crate::DEFAULT_PROFILE.to_owned(),
        }
    }

    /// Name `profile` in the questions for the credentials of the account.
    pub fn of_profile(mut self, profile: &str) -> Self {
        profile.clone_into(&mut self.profile);
        self
    }

    /// Run the whole dialogue for one question and return what was typed.
    ///
    /// `error` is the `SETERROR` text of a retry.
    ///
    /// # Errors
    ///
    /// [`PromptError::Cancelled`] when the user cancelled, [`PromptError::TooLong`] for a value
    /// over [`crate::MAX_LINE`], [`PromptError::PinentryFailed`] for anything else.
    pub fn ask(
        &mut self,
        question: Question,
        options: &Options,
        error: Option<&str>,
    ) -> Result<Line, PromptError> {
        self.expect_ok()?;
        for (name, value) in [
            ("ttyname", &options.ttyname),
            ("ttytype", &options.ttytype),
            ("lc-ctype", &options.lc_ctype),
            ("lc-messages", &options.lc_messages),
        ] {
            let Some(value) = value.as_deref().filter(|v| clean(v)) else {
                continue;
            };
            self.send(&format!("OPTION {name}={}", escape(value)))?;
            // An option the pinentry does not know is not an error.
            match self.reply()? {
                Reply::Ok | Reply::Err(_) => {}
                _ => return Err(PromptError::PinentryFailed),
            }
        }
        self.command("SETTITLE tyr")?;
        let description = question.description(&self.profile);
        let prompt = question.prompt(&self.profile);
        self.command(&format!("SETDESC {}", escape(&description)))?;
        self.command(&format!("SETPROMPT {}", escape(&prompt)))?;
        if let Some(text) = error {
            self.command(&format!("SETERROR {}", escape(text)))?;
        }
        self.send("GETPIN")?;
        let line = self.data_then_ok()?;
        // Best effort: the answer is in hand, and the child is waited for and killed by the owner.
        // arch-lint: allow(no-silent-result-drop)
        self.send("BYE").ok();
        Ok(line)
    }

    fn send(&mut self, text: &str) -> Result<(), PromptError> {
        self.writer
            .write_all(text.as_bytes())
            .and_then(|()| self.writer.write_all(b"\n"))
            .and_then(|()| self.writer.flush())
            .map_err(|_| PromptError::PinentryFailed)
    }

    fn command(&mut self, text: &str) -> Result<(), PromptError> {
        self.send(text)?;
        self.expect_ok()
    }

    fn expect_ok(&mut self) -> Result<(), PromptError> {
        match self.reply()? {
            Reply::Ok => Ok(()),
            _ => Err(PromptError::PinentryFailed),
        }
    }

    /// Read one line into a wiped buffer of fixed capacity. `None` is the end of the input.
    fn read_line(&mut self, line: &mut Zeroizing<Vec<u8>>) -> Result<(), PromptError> {
        line.clear();
        let mut byte = [0_u8; 1];
        loop {
            match self.reader.read(&mut byte) {
                Ok(0) => return Err(PromptError::PinentryFailed),
                Ok(_) if byte[0] == b'\n' => return Ok(()),
                Ok(_) => {
                    if line.len() + 1 >= MAX_REPLY {
                        return Err(PromptError::PinentryFailed);
                    }
                    line.push(byte[0]);
                }
                Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
                Err(_) => return Err(PromptError::PinentryFailed),
            }
        }
    }

    /// The next line that is not a comment or a status line, classified. A `D` line is left in
    /// the buffer for [`Self::data_then_ok`].
    fn reply(&mut self) -> Result<Reply, PromptError> {
        let mut line = Zeroizing::new(Vec::with_capacity(MAX_REPLY));
        loop {
            self.read_line(&mut line)?;
            match classify(&line) {
                Reply::Skip => {}
                other => return Ok(other),
            }
        }
    }

    /// `D` lines, then `OK`; or a cancel, or a failure.
    fn data_then_ok(&mut self) -> Result<Line, PromptError> {
        let mut value = Line::new();
        let mut line = Zeroizing::new(Vec::with_capacity(MAX_REPLY));
        loop {
            self.read_line(&mut line)?;
            match classify(&line) {
                Reply::Skip => {}
                Reply::Ok => return Ok(value),
                Reply::Err(code) if CANCELED.contains(&(code & 0xFFFF)) => {
                    return Err(PromptError::Cancelled);
                }
                Reply::Data => decode(&line[2..], &mut value)?,
                Reply::Err(_) | Reply::Other => return Err(PromptError::PinentryFailed),
            }
        }
    }
}

/// A value of an option that can be sent on one line.
fn clean(value: &str) -> bool {
    !value.is_empty() && !value.bytes().any(|b| b == 0 || b == b'\r' || b == b'\n')
}

fn classify(line: &[u8]) -> Reply {
    if line.first() == Some(&b'#') || line.starts_with(b"S ") || line == b"S" {
        return Reply::Skip;
    }
    if line == b"OK" || line.starts_with(b"OK ") {
        return Reply::Ok;
    }
    if line.starts_with(b"D ") {
        return Reply::Data;
    }
    if line == b"ERR" || line.starts_with(b"ERR ") {
        // The number is read digit by digit; an `ERR` without a readable number is still an
        // error, and not a cancel (code 0).
        let mut code: u32 = 0;
        for digit in line.iter().skip(4).copied().take_while(u8::is_ascii_digit) {
            code = code
                .saturating_mul(10)
                .saturating_add(u32::from(digit - b'0'));
        }
        return Reply::Err(code);
    }
    Reply::Other
}

/// Percent-decode `data` into `value`.
fn decode(data: &[u8], value: &mut Line) -> Result<(), PromptError> {
    let mut index = 0;
    while index < data.len() {
        if data[index] == b'%' {
            let high = data.get(index + 1).copied().and_then(hex);
            let low = data.get(index + 2).copied().and_then(hex);
            let (Some(high), Some(low)) = (high, low) else {
                return Err(PromptError::PinentryFailed);
            };
            value.push(high << 4 | low)?;
            index += 3;
        } else {
            value.push(data[index])?;
            index += 1;
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn run(
        input: &[u8],
        question: Question,
        options: &Options,
        error: Option<&str>,
    ) -> (Result<Line, PromptError>, String) {
        let mut sent = Vec::new();
        let result = Dialogue::new(input, &mut sent).ask(question, options, error);
        (result, String::from_utf8(sent).unwrap())
    }

    fn password(input: &str) -> Result<Vec<u8>, PromptError> {
        run(
            input.as_bytes(),
            Question::MasterPassword,
            &Options::default(),
            None,
        )
        .0
        .map(|line| line.into_password().expose_bytes().to_vec())
    }

    const HAPPY: &str = "OK hello\nOK\nOK\nOK\n";

    #[test]
    fn the_lines_sent_are_exactly_the_documented_ones() {
        let options = Options {
            ttyname: Some("/dev/tty".to_owned()),
            ttytype: Some("xterm".to_owned()),
            lc_ctype: Some("en_US.UTF-8".to_owned()),
            lc_messages: None,
        };
        let input = "OK hello\nOK\nOK\nOK\nOK\nOK\nOK\nD example\nOK\n";
        let (result, sent) = run(input.as_bytes(), Question::MasterPassword, &options, None);
        assert_eq!(result.unwrap().into_password().expose_bytes(), b"example");
        assert_eq!(
            sent,
            "OPTION ttyname=/dev/tty\nOPTION ttytype=xterm\nOPTION lc-ctype=en_US.UTF-8\n\
             SETTITLE tyr\n\
             SETDESC Enter the master password of the Bitwarden profile default.\n\
             SETPROMPT Master password (default):\nGETPIN\nBYE\n"
        );
        assert!(!sent.contains("SETKEYINFO"));
    }

    #[test]
    fn the_item_secret_dialogs_have_the_documented_fixed_text() {
        for (question, desc, prompt) in [
            (
                Question::ItemPassword,
                "Enter the new password of the item.",
                "Password:",
            ),
            (
                Question::ItemTotp,
                "Enter the TOTP secret of the item.",
                "TOTP secret:",
            ),
            (
                Question::ItemNotes,
                "Enter the notes of the item (one line).",
                "Notes:",
            ),
        ] {
            let (result, sent) = run(
                b"OK\nOK\nOK\nOK\nD v\nOK\n",
                question,
                &Options::default(),
                None,
            );
            result.unwrap();
            assert_eq!(
                sent,
                format!("SETTITLE tyr\nSETDESC {desc}\nSETPROMPT {prompt}\nGETPIN\nBYE\n")
            );
        }
    }

    #[test]
    fn a_retry_sends_seterror_and_the_code_has_its_own_text() {
        let input = "OK\nOK\nOK\nOK\nOK\nD 1\nOK\n";
        let (result, sent) = run(
            input.as_bytes(),
            Question::MasterPassword,
            &Options::default(),
            Some("Wrong master password (attempt 2 of 3)"),
        );
        result.unwrap();
        assert!(sent.contains("SETERROR Wrong master password (attempt 2 of 3)\nGETPIN\n"));
        let (result, sent) = run(
            b"OK\nOK\nOK\nOK\nD 123456\nOK\n",
            Question::TotpCode,
            &Options::default(),
            None,
        );
        assert_eq!(result.unwrap().into_code().unwrap().expose_str(), "123456");
        assert!(sent.contains(
            "SETDESC Enter the code from your authenticator app for the profile default.\n"
        ));
        assert!(sent.contains("SETPROMPT Two-factor code (default):\n"));
    }

    #[test]
    fn data_is_decoded_and_concatenated_over_lines() {
        assert_eq!(
            password(&format!("{HAPPY}D ab%25c\nD %0D%0Ad\nOK\n")).unwrap(),
            b"ab%c\r\nd"
        );
        assert_eq!(password(&format!("{HAPPY}OK\n")).unwrap(), b"");
        assert_eq!(
            password(&format!("{HAPPY}# note\nS PROGRESS x\nD x\nOK closing\n")).unwrap(),
            b"x"
        );
    }

    #[test]
    fn a_cancel_is_cancelled_and_every_other_error_is_a_failure() {
        for code in ["83886179", "83886278", "99", "198"] {
            assert_eq!(
                password(&format!(
                    "{HAPPY}ERR {code} Operation cancelled <Pinentry>\n"
                )),
                Err(PromptError::Cancelled),
                "{code}"
            );
        }
        for line in [
            "ERR 83886142 Timeout <Pinentry>\n",
            "ERR\n",
            "ERR x\n",
            "INQUIRE FOO\n",
            "nonsense\n",
            "D %zz\nOK\n",
            "D %4\nOK\n",
            "D x\n",
        ] {
            assert_eq!(
                password(&format!("{HAPPY}{line}")),
                Err(PromptError::PinentryFailed),
                "{line:?}"
            );
        }
    }

    #[test]
    fn a_bad_greeting_or_answer_or_an_early_end_is_a_failure() {
        for input in [
            "",
            "ERR 1 no\n",
            "OK\n",
            "OK\nERR 1 no\n",
            "OK\nOK\nOK\nERR 5\n",
            "D x\n",
        ] {
            assert_eq!(
                password(input),
                Err(PromptError::PinentryFailed),
                "{input:?}"
            );
        }
    }

    #[test]
    fn a_long_reply_line_and_a_long_value_are_refused() {
        let long = format!("{HAPPY}D {}\nOK\n", "a".repeat(1100));
        assert_eq!(password(&long), Err(PromptError::PinentryFailed));
        // Several lines that add up to more than the limit of a value.
        let many = format!("{HAPPY}D {}\nD {}\nOK\n", "a".repeat(600), "b".repeat(600));
        assert_eq!(password(&many), Err(PromptError::TooLong));
        let edge = format!("{HAPPY}D {}\nD {}\nOK\n", "a".repeat(600), "b".repeat(424));
        assert_eq!(password(&edge).unwrap().len(), 1024);
    }

    #[test]
    fn options_with_control_characters_are_not_sent_and_an_option_error_is_ignored() {
        let options = Options {
            ttyname: Some("/dev/tty\nSETKEYINFO x".to_owned()),
            ttytype: Some("xterm".to_owned()),
            lc_ctype: Some(String::new()),
            lc_messages: None,
        };
        let (result, sent) = run(
            b"OK\nERR 1 unknown option\nOK\nOK\nOK\nD x\nOK\n",
            Question::MasterPassword,
            &options,
            None,
        );
        result.unwrap();
        assert!(sent.starts_with("OPTION ttytype=xterm\nSETTITLE tyr\n"));
        assert!(!sent.contains("SETKEYINFO"));
    }

    #[test]
    fn arguments_are_percent_escaped() {
        assert_eq!(escape("a%b\r\nc"), "a%25b%0D%0Ac");
    }
}
