//! `--password-stdin`: line 1 is the password, line 2 the code. And no prompt at all.

use std::io::{self, Read};
use std::os::fd::AsFd;

use tyr_identity::{CredentialPrompt, PromptError};
use tyr_identity_domain::{MasterPassword, TotpCode};

use crate::line::Line;

/// File descriptor 0, read with no buffering of its own: a buffered reader would swallow line 2
/// while reading line 1.
#[derive(Debug, Clone, Copy)]
pub struct Fd0;

impl Read for Fd0 {
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        // `Stdin::as_fd` borrows the descriptor without touching std's buffer.
        rustix::io::read(io::stdin().as_fd(), buffer).map_err(io::Error::from)
    }
}

/// Credentials from a reader, one line each, byte by byte. The email is never read: nothing is
/// asked on the terminal under `--password-stdin`.
#[derive(Debug)]
pub struct Stdin<R> {
    reader: R,
}

impl<R: Read> Stdin<R> {
    /// Read from `reader`.
    pub const fn new(reader: R) -> Self {
        Self { reader }
    }
}

impl Stdin<Fd0> {
    /// Read from file descriptor 0.
    #[must_use]
    pub const fn fd0() -> Self {
        Self::new(Fd0)
    }
}

impl<R: Read> Stdin<R> {
    /// The next line, without its `\n` or `\r\n`. End of input before any byte is unavailable;
    /// an empty line is an empty value.
    fn line(&mut self) -> Result<Line, PromptError> {
        let mut line = Line::new();
        let mut byte = [0_u8; 1];
        let mut any = false;
        loop {
            match self.reader.read(&mut byte) {
                Ok(0) => break,
                Ok(_) => {
                    any = true;
                    if byte[0] == b'\n' {
                        line.strip_carriage_return();
                        return Ok(line);
                    }
                    line.push(byte[0])?;
                }
                Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
                Err(_) => return Err(PromptError::Failed),
            }
        }
        if any {
            Ok(line)
        } else {
            Err(PromptError::Unavailable)
        }
    }
}

impl<R: Read> CredentialPrompt for Stdin<R> {
    fn email(&mut self) -> Result<String, PromptError> {
        Err(PromptError::Unavailable)
    }

    fn master_password(&mut self) -> Result<MasterPassword, PromptError> {
        self.line().map(Line::into_password)
    }

    fn totp_code(&mut self) -> Result<TotpCode, PromptError> {
        self.line()?.into_code()
    }
}

/// No prompt is possible: everything is unavailable.
#[derive(Debug, Default, Clone, Copy)]
pub struct NoPrompt;

impl CredentialPrompt for NoPrompt {
    fn email(&mut self) -> Result<String, PromptError> {
        Err(PromptError::Unavailable)
    }

    fn master_password(&mut self) -> Result<MasterPassword, PromptError> {
        Err(PromptError::Unavailable)
    }

    fn totp_code(&mut self) -> Result<TotpCode, PromptError> {
        Err(PromptError::Unavailable)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn prompt(input: &[u8]) -> Stdin<&[u8]> {
        Stdin::new(input)
    }

    #[test]
    fn two_lines_give_a_password_and_a_code() {
        let mut stdin = prompt(b"pass word\n 123456 \n");
        assert_eq!(
            stdin.master_password().unwrap().expose_bytes(),
            b"pass word"
        );
        assert_eq!(stdin.totp_code().unwrap().expose_str(), "123456");
    }

    #[test]
    fn carriage_return_line_endings_are_removed() {
        let mut stdin = prompt(b"secret\r\n654321\r\n");
        assert_eq!(stdin.master_password().unwrap().expose_bytes(), b"secret");
        assert_eq!(stdin.totp_code().unwrap().expose_str(), "654321");
    }

    #[test]
    fn an_empty_line_is_an_empty_value() {
        let mut stdin = prompt(b"\n\n");
        assert_eq!(stdin.master_password().unwrap().expose_bytes(), b"");
        assert_eq!(stdin.totp_code().unwrap().expose_str(), "");
    }

    #[test]
    fn a_missing_line_is_unavailable() {
        assert_eq!(
            prompt(b"").master_password().unwrap_err(),
            PromptError::Unavailable
        );
        let mut one_line = prompt(b"secret\n");
        one_line.master_password().unwrap();
        assert_eq!(one_line.totp_code().unwrap_err(), PromptError::Unavailable);
    }

    #[test]
    fn a_last_line_without_a_newline_is_taken() {
        let mut stdin = prompt(b"secret\n123456");
        stdin.master_password().unwrap();
        assert_eq!(stdin.totp_code().unwrap().expose_str(), "123456");
    }

    #[test]
    fn a_line_that_is_too_long_is_refused_and_the_next_still_reads_byte_by_byte() {
        let mut input = vec![b'x'; crate::MAX_LINE + 1];
        input.push(b'\n');
        assert_eq!(
            prompt(&input).master_password().unwrap_err(),
            PromptError::TooLong
        );
        let mut exact = vec![b'x'; crate::MAX_LINE];
        exact.push(b'\n');
        assert_eq!(
            prompt(&exact)
                .master_password()
                .unwrap()
                .expose_bytes()
                .len(),
            crate::MAX_LINE
        );
    }

    #[test]
    fn the_email_is_never_read_from_stdin() {
        let mut stdin = prompt(b"user@example.test\nsecret\n");
        assert_eq!(stdin.email().unwrap_err(), PromptError::Unavailable);
        assert_eq!(
            stdin.master_password().unwrap().expose_bytes(),
            b"user@example.test"
        );
    }

    #[test]
    fn no_prompt_is_unavailable_for_everything() {
        let mut none = NoPrompt;
        assert_eq!(none.email().unwrap_err(), PromptError::Unavailable);
        assert_eq!(
            none.master_password().unwrap_err(),
            PromptError::Unavailable
        );
        assert_eq!(none.totp_code().unwrap_err(), PromptError::Unavailable);
    }
}
