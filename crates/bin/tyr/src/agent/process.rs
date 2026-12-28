//! The only place where `tyr agent` starts a process (`TM-LEAK-5`): the `tyr-agent` beside `tyr`,
//! `systemctl` and `launchctl`. No type here takes a program path from outside.

use std::fs::File;
use std::io;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};

use tyr_hardening::ProgramError;

/// The file of the agent, beside `tyr`.
const AGENT: &str = "tyr-agent";

/// Where `systemctl` is looked for, in order. Never `PATH`.
const SYSTEMCTL: [&str; 3] = [
    "/usr/bin/systemctl",
    "/run/current-system/sw/bin/systemctl",
    "/bin/systemctl",
];
/// Where `launchctl` is.
const LAUNCHCTL: [&str; 1] = ["/bin/launchctl"];

/// The variables of socket activation, which a directly started agent is not given.
const ACTIVATION: [&str; 4] = [
    "LISTEN_PID",
    "LISTEN_PIDFDID",
    "LISTEN_FDS",
    "LISTEN_FDNAMES",
];

/// The service manager of this platform.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Manager {
    /// `systemctl --user`.
    Systemd,
    /// `launchctl`.
    Launchd,
}

impl Manager {
    /// The manager of the platform this was built for.
    pub const fn of_platform() -> Self {
        if cfg!(target_os = "macos") {
            Self::Launchd
        } else {
            Self::Systemd
        }
    }

    const fn candidates(self) -> &'static [&'static str] {
        match self {
            Self::Systemd => &SYSTEMCTL,
            Self::Launchd => &LAUNCHCTL,
        }
    }

    /// The program, when this system has it.
    pub fn program(self) -> Option<ManagerProgram> {
        self.candidates()
            .iter()
            .map(Path::new)
            // arch-lint: allow(no-sync-io) reason="a command line program with no runtime"
            .find(|path| path.is_file())
            .map(ManagerProgram)
    }
}

/// `systemctl` or `launchctl`, from the fixed list.
#[derive(Debug, Clone, Copy)]
pub struct ManagerProgram(&'static Path);

/// How a manager command ended.
#[derive(Debug)]
pub struct Ran {
    /// Whether it exited 0.
    pub ok: bool,
    /// What it wrote on stdout.
    pub stdout: String,
}

/// Runs the service manager, so that what is asked of it can be tested.
pub trait Run {
    /// Run the manager with `arguments` and wait for it.
    ///
    /// # Errors
    ///
    /// When it cannot be started.
    fn run(&self, arguments: &[&str]) -> io::Result<Ran>;
}

impl Run for ManagerProgram {
    fn run(&self, arguments: &[&str]) -> io::Result<Ran> {
        let output = Command::new(self.0)
            .args(arguments)
            .stdin(Stdio::null())
            .stderr(Stdio::null())
            .output()?;
        Ok(Ran {
            ok: output.status.success(),
            stdout: String::from_utf8_lossy(&output.stdout).into_owned(),
        })
    }
}

/// The `tyr-agent` beside a `tyr`, checked as the pinentry is (`TM-ACTOR-8`).
#[derive(Debug)]
pub struct AgentProgram(PathBuf);

impl AgentProgram {
    /// The one in the directory of this program, links resolved.
    ///
    /// # Errors
    ///
    /// [`ProgramError`] when there is none or it may not be started.
    pub fn beside_self() -> Result<Self, ProgramError> {
        let own = std::env::current_exe()
            // arch-lint: allow(no-sync-io) reason="a command line program with no runtime"
            .and_then(std::fs::canonicalize)
            .map_err(|_| ProgramError::Unusable)?;
        Self::beside(&own)
    }

    fn beside(own: &Path) -> Result<Self, ProgramError> {
        let directory = own.parent().ok_or(ProgramError::Unusable)?;
        tyr_hardening::check_program(&directory.join(AGENT)).map(Self)
    }

    /// Its path, links resolved.
    pub fn path(&self) -> &Path {
        &self.0
    }

    /// Start it detached from the terminal, logging into `log`. No argument and no variable is
    /// added; the environment is inherited. `root` moves it out of the current directory.
    ///
    /// # Errors
    ///
    /// When it cannot be started.
    pub fn start_detached(&self, log: File, root: bool) -> io::Result<Detached> {
        let mut command = Command::new(&self.0);
        command
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::from(log));
        for variable in ACTIVATION {
            command.env_remove(variable);
        }
        if root {
            command.current_dir("/");
        }
        tyr_hardening::new_session(&mut command);
        command.spawn().map(Detached)
    }
}

/// An agent started by this program. It is not waited for: it outlives `tyr`.
#[derive(Debug)]
pub struct Detached(Child);

impl Detached {
    /// Whether it has ended already.
    pub fn ended(&mut self) -> bool {
        matches!(self.0.try_wait(), Ok(Some(_)))
    }
}

#[cfg(test)]
mod tests {
    use std::fs;
    use std::os::unix::fs::PermissionsExt;

    use super::*;

    #[test]
    fn a_manager_comes_from_its_fixed_absolute_paths_only() {
        for manager in [Manager::Systemd, Manager::Launchd] {
            for path in manager.candidates() {
                assert!(Path::new(path).is_absolute(), "{path}");
                let name = Path::new(path).file_name().unwrap().to_str().unwrap();
                assert!(["systemctl", "launchctl"].contains(&name), "{path}");
            }
            if let Some(program) = manager.program() {
                assert!(manager.candidates().contains(&program.0.to_str().unwrap()));
            }
        }
    }

    /// Only the file named `tyr-agent` beside `tyr` is ever the agent.
    #[test]
    fn the_agent_is_the_file_beside_tyr_and_no_other() {
        let dir = std::env::temp_dir().join(format!("tyr-agent-program-{}", std::process::id()));
        fs::create_dir_all(&dir).unwrap();
        fs::set_permissions(&dir, fs::Permissions::from_mode(0o700)).unwrap();
        let other = dir.join("other-agent");
        fs::write(&other, b"").unwrap();
        fs::set_permissions(&other, fs::Permissions::from_mode(0o700)).unwrap();
        assert_eq!(
            AgentProgram::beside(&dir.join("tyr")).unwrap_err(),
            ProgramError::Unusable
        );
        let agent = dir.join(AGENT);
        fs::write(&agent, b"").unwrap();
        fs::set_permissions(&agent, fs::Permissions::from_mode(0o700)).unwrap();
        let found = AgentProgram::beside(&dir.join("tyr")).unwrap();
        assert_eq!(found.path(), fs::canonicalize(&agent).unwrap());
        fs::set_permissions(&agent, fs::Permissions::from_mode(0o722)).unwrap();
        assert_eq!(
            AgentProgram::beside(&dir.join("tyr")).unwrap_err(),
            ProgramError::Unsafe
        );
        fs::remove_dir_all(dir).unwrap();
    }
}
