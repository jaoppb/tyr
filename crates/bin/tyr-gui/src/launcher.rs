//! The only place where `tyr-gui` starts a process (`TM-LEAK-5`): `tyr agent start`, with the
//! `tyr` beside `tyr-gui`. Whether the service manager or `tyr` itself starts the agent, and how,
//! is that command's to decide (`cli-surface.md` section 4): the window has no rule of its own
//! for it. No type here takes a program path from outside.

use std::ffi::{OsStr, OsString};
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

/// The variable that tells the loader of Linux where the libraries of a program are.
const LOADER_PATH: &str = "LD_LIBRARY_PATH";

/// Whether the variable `name` tells the loader of macOS which libraries a program gets.
fn is_of_dyld(name: &OsStr) -> bool {
    name.to_str().is_some_and(|name| name.starts_with("DYLD_"))
}

/// `tyr agent start` with the program `tyr`, in an environment that has the variables `inherited`.
///
/// A window may run with a loader path of its own: `just gui` gives it the directories of the
/// graphics libraries. The agent and its worker hold the keys and need none of those: what they
/// load is not chosen by a path that was set for a window.
fn command(tyr: &Path, inherited: impl IntoIterator<Item = OsString>) -> Command {
    let mut command = Command::new(tyr);
    command
        .args(["agent", "start"])
        .stdin(Stdio::null())
        .stdout(Stdio::null());
    // Taken away whether it is set or not: nothing has to read the environment right for it.
    command.env_remove(LOADER_PATH);
    for name in inherited {
        if is_of_dyld(&name) {
            command.env_remove(name);
        }
    }
    command
}

/// The `tyr` is checked as the pinentry is (`TM-ACTOR-8`). Its arguments are two fixed words and
/// its environment is the one of the window without the variables of the loader. It writes one
/// line on stderr, which says how the agent was started and is left where the window writes its
/// own.
pub fn start_agent_beside(own: &Path) -> Result<(), Failure> {
    let directory = own.parent().ok_or(Failure::NotStarted(NO_PROGRAM))?;
    let tyr = tyr_hardening::check_program(&directory.join(TYR)).map_err(|error| {
        Failure::NotStarted(match error {
            ProgramError::Unsafe => UNSAFE_PROGRAM,
            ProgramError::Unusable => NO_PROGRAM,
        })
    })?;
    let inherited = std::env::vars_os().map(|(name, _)| name);
    let status = command(&tyr, inherited).status().map_err(|error| {
        // The kind, and not the error: nothing of a path is written (`TM-LEAK-2`).
        tracing::warn!(kind = ?error.kind(), "tyr could not be run to start the agent");
        Failure::NotStarted(NO_PROGRAM)
    })?;
    match status.code() {
        Some(0) => Ok(()),
        Some(NO_ANSWER) => Err(Failure::NotStarted(DID_NOT_ANSWER)),
        code => {
            tracing::warn!(?code, "tyr did not start the agent");
            Err(Failure::NotStarted(FAILED))
        }
    }
}

#[cfg(test)]
mod tests {
    use std::fs;
    use std::os::unix::fs::PermissionsExt;
    use std::path::PathBuf;

    use super::*;

    /// A directory that goes away with the test, also with one that fails.
    struct Scratch(PathBuf);

    impl std::ops::Deref for Scratch {
        type Target = Path;

        fn deref(&self) -> &Path {
            &self.0
        }
    }

    impl Drop for Scratch {
        fn drop(&mut self) {
            // A directory that stays fails no test.
            // arch-lint: allow(no-silent-result-drop)
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    /// A directory with a `tyr` that writes its arguments beside itself and exits with `code`.
    fn beside_a_tyr(name: &str, code: u8) -> Scratch {
        let dir = std::env::temp_dir().join(format!("tyr-gui-{name}-{}", std::process::id()));
        fs::create_dir_all(&dir).unwrap();
        fs::set_permissions(&dir, fs::Permissions::from_mode(0o700)).unwrap();
        let script = format!("#!/bin/sh\necho \"$@\" > \"$(dirname \"$0\")/asked\"\nexit {code}\n");
        fs::write(dir.join(TYR), script).unwrap();
        fs::set_permissions(dir.join(TYR), fs::Permissions::from_mode(0o700)).unwrap();
        Scratch(dir)
    }

    #[test]
    fn the_agent_is_started_by_the_tyr_beside_the_window_with_its_two_fixed_words() {
        let dir = beside_a_tyr("start", 0);
        assert_eq!(start_agent_beside(&dir.join("tyr-gui")), Ok(()));
        assert_eq!(
            fs::read_to_string(dir.join("asked")).unwrap(),
            "agent start\n"
        );
    }

    #[test]
    fn the_agent_is_started_without_the_loader_path_the_window_runs_with() {
        let inherited = [
            "HOME",
            "LD_LIBRARY_PATH",
            "DYLD_INSERT_LIBRARIES",
            "WAYLAND_DISPLAY",
        ];
        let command = command(Path::new("tyr"), inherited.map(OsString::from));
        let changed: Vec<_> = command.get_envs().collect();
        assert_eq!(
            changed,
            [
                (OsStr::new("DYLD_INSERT_LIBRARIES"), None),
                (OsStr::new("LD_LIBRARY_PATH"), None)
            ]
        );
        // The path of Linux is taken away also from an environment that was not told to have it.
        let bare = super::command(Path::new("tyr"), []);
        let changed: Vec<_> = bare.get_envs().collect();
        assert_eq!(changed, [(OsStr::new("LD_LIBRARY_PATH"), None)]);
    }

    #[test]
    fn an_agent_that_does_not_answer_after_the_start_is_told_apart_from_another_failure() {
        let dir = beside_a_tyr("no-answer", 11);
        assert_eq!(
            start_agent_beside(&dir.join("tyr-gui")),
            Err(Failure::NotStarted(DID_NOT_ANSWER))
        );
        let dir = beside_a_tyr("failed", 1);
        assert_eq!(
            start_agent_beside(&dir.join("tyr-gui")),
            Err(Failure::NotStarted(FAILED))
        );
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
    }
}
