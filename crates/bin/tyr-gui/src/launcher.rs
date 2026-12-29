//! The only place where `tyr-gui` starts a process (`TM-LEAK-5`): `tyr agent start`, with the
//! `tyr` beside `tyr-gui`. Whether the service manager or `tyr` itself starts the agent, and how,
//! is that command's to decide (`cli-surface.md` section 4): the window has no rule of its own
//! for it. No type here takes a program path from outside.

use std::path::Path;
use std::process::{Command, Stdio};

use tyr_hardening::ProgramError;

use crate::backend::Failure;

/// The file of the command line client, beside `tyr-gui`.
const TYR: &str = "tyr";

/// The exit of `tyr agent start` when no agent answers after it (`cli-surface.md` section 8).
const NO_ANSWER: i32 = 11;

/// What is said when there is no `tyr` to run.
pub const NO_PROGRAM: &str = "The agent cannot be started from here: tyr is not beside tyr-gui. \
     Run tyr-agent in a terminal.";
/// What is said when the `tyr` beside `tyr-gui` fails the check of a program.
pub const UNSAFE_PROGRAM: &str = "The agent was not started: the tyr beside tyr-gui, or its \
     directory, can be written by someone else. Run tyr-agent in a terminal.";
/// What is said when the agent was started, or tried to be, and does not answer.
pub const DID_NOT_ANSWER: &str =
    "The agent was started and does not answer. Run tyr-agent in a terminal to see why.";
/// What is said when `tyr agent start` ended in another way.
pub const FAILED: &str =
    "The agent could not be started. Run tyr agent start in a terminal to see why.";

/// Runs `tyr agent start` with the `tyr` in the directory of this program, links resolved, and
/// waits for it: it ends once the agent answers.
pub fn start_agent() -> Result<(), Failure> {
    let own = std::env::current_exe()
        // arch-lint: allow(no-sync-io) reason="a short blocking call on a background thread"
        .and_then(std::fs::canonicalize)
        .map_err(|_| Failure::NotStarted(NO_PROGRAM))?;
    start_agent_beside(&own)
}

/// The `tyr` is checked as the pinentry is (`TM-ACTOR-8`). Its arguments are two fixed words and
/// its environment is inherited unchanged. It writes one line on stderr, which says how the agent
/// was started and is left where the window writes its own.
pub fn start_agent_beside(own: &Path) -> Result<(), Failure> {
    let directory = own.parent().ok_or(Failure::NotStarted(NO_PROGRAM))?;
    let tyr = tyr_hardening::check_program(&directory.join(TYR)).map_err(|error| {
        Failure::NotStarted(match error {
            ProgramError::Unsafe => UNSAFE_PROGRAM,
            ProgramError::Unusable => NO_PROGRAM,
        })
    })?;
    let status = Command::new(tyr)
        .args(["agent", "start"])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .status()
        .map_err(|_| Failure::NotStarted(NO_PROGRAM))?;
    match status.code() {
        Some(0) => Ok(()),
        Some(NO_ANSWER) => Err(Failure::NotStarted(DID_NOT_ANSWER)),
        _ => Err(Failure::NotStarted(FAILED)),
    }
}

#[cfg(test)]
mod tests {
    use std::fs;
    use std::os::unix::fs::PermissionsExt;
    use std::path::PathBuf;

    use super::*;

    /// A directory with a `tyr` that writes its arguments beside itself and exits with `code`.
    fn beside_a_tyr(name: &str, code: u8) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("tyr-gui-{name}-{}", std::process::id()));
        fs::create_dir_all(&dir).unwrap();
        fs::set_permissions(&dir, fs::Permissions::from_mode(0o700)).unwrap();
        let script = format!("#!/bin/sh\necho \"$@\" > \"$(dirname \"$0\")/asked\"\nexit {code}\n");
        fs::write(dir.join(TYR), script).unwrap();
        fs::set_permissions(dir.join(TYR), fs::Permissions::from_mode(0o700)).unwrap();
        dir
    }

    #[test]
    fn the_agent_is_started_by_the_tyr_beside_the_window_with_its_two_fixed_words() {
        let dir = beside_a_tyr("start", 0);
        assert_eq!(start_agent_beside(&dir.join("tyr-gui")), Ok(()));
        assert_eq!(
            fs::read_to_string(dir.join("asked")).unwrap(),
            "agent start\n"
        );
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn an_agent_that_does_not_answer_after_the_start_is_told_apart_from_another_failure() {
        let dir = beside_a_tyr("no-answer", 11);
        assert_eq!(
            start_agent_beside(&dir.join("tyr-gui")),
            Err(Failure::NotStarted(DID_NOT_ANSWER))
        );
        fs::remove_dir_all(dir).unwrap();
        let dir = beside_a_tyr("failed", 1);
        assert_eq!(
            start_agent_beside(&dir.join("tyr-gui")),
            Err(Failure::NotStarted(FAILED))
        );
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn nothing_is_run_when_no_tyr_is_beside_the_window_or_when_others_can_write_it() {
        let dir = beside_a_tyr("checked", 0);
        fs::set_permissions(dir.join(TYR), fs::Permissions::from_mode(0o722)).unwrap();
        assert_eq!(
            start_agent_beside(&dir.join("tyr-gui")),
            Err(Failure::NotStarted(UNSAFE_PROGRAM))
        );
        fs::remove_file(dir.join(TYR)).unwrap();
        assert_eq!(
            start_agent_beside(&dir.join("tyr-gui")),
            Err(Failure::NotStarted(NO_PROGRAM))
        );
        assert!(!dir.join("asked").exists());
        fs::remove_dir_all(dir).unwrap();
    }
}
