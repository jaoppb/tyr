//! `tyr agent` (`cli-surface.md` section 3.31): the running agent and its units. No other command
//! starts the agent.

mod manager;
mod process;
mod units;

use std::fs::{self, DirBuilder, OpenOptions};
use std::io::{self, Write};
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
use std::path::{Path, PathBuf};
use std::thread;
use std::time::{Duration, Instant};

use serde::Serialize;
use tyr_agent_client::{BlockingAgent, ConnectError, Unavailable};
use tyr_hardening::ProgramError;

use crate::error::{CliError, from_request_error};
use crate::globals::Globals;
use crate::output::warn;

use self::manager::{Service, Units};
use self::process::{AgentProgram, Detached, Manager, ManagerProgram};

/// How long a started agent has to answer, and a stopped one to stop answering.
const WAIT: Duration = Duration::from_secs(10);
/// How often the socket is tried meanwhile.
const STEP: Duration = Duration::from_millis(50);
/// The log of a directly started agent, beside the socket.
const LOG: &str = "agent.log";

/// The verbs of `tyr agent`.
#[derive(Debug, Clone, Copy)]
pub enum Verb {
    /// Start the agent.
    Start,
    /// Stop it.
    Stop,
    /// Stop it, then start it.
    Restart,
    /// Say how it is.
    Status,
    /// Write and enable the units.
    Install {
        /// Replace an edited unit.
        force: bool,
    },
    /// Remove the units.
    Uninstall {
        /// Remove an edited unit.
        force: bool,
    },
}

/// What the socket says.
enum Probe {
    Up(Box<BlockingAgent>),
    Down,
    /// An agent of another protocol version.
    Other,
}

/// The environment of one command.
struct Context<'a, W> {
    globals: Globals,
    socket: PathBuf,
    /// `TYR_AGENT_SOCK` is set: no service manager is asked.
    overridden: bool,
    stderr: &'a mut W,
}

fn internal(error: &io::Error) -> CliError {
    tracing::debug!(kind = ?error.kind(), "an agent command failed");
    CliError::manager_failed()
}

fn program_error(error: ProgramError) -> CliError {
    match error {
        ProgramError::Unusable => CliError::agent_missing(),
        ProgramError::Unsafe => CliError::agent_unsafe(),
    }
}

#[derive(Serialize)]
struct Started {
    running: bool,
    via: &'static str,
}

#[derive(Serialize)]
struct Stopped {
    running: bool,
}

#[derive(Serialize)]
struct Installed {
    installed: bool,
}

#[derive(Serialize)]
struct Status {
    running: bool,
    version: Option<String>,
    service_installed: bool,
    socket_listening: bool,
}

/// Run one verb; the exit code of a command that reported no error.
///
/// # Errors
///
/// The errors of `cli-surface.md` section 3.31.
pub fn run(
    verb: Verb,
    globals: Globals,
    stdout: &mut impl Write,
    stderr: &mut impl Write,
) -> Result<u8, CliError> {
    let overridden = std::env::var_os("TYR_AGENT_SOCK").is_some_and(|v| !v.is_empty());
    let mut context = Context {
        globals,
        socket: tyr_ipc::socket_path_from_env(),
        overridden,
        stderr,
    };
    match verb {
        Verb::Start => context.start(stdout),
        Verb::Stop => context.stop_command(stdout),
        Verb::Restart => {
            context.stop()?;
            context.start(stdout)
        }
        Verb::Status => context.status(stdout),
        Verb::Install { force } => context.install(force, stdout),
        Verb::Uninstall { force } => context.uninstall(force, stdout),
    }
}

fn wrote(result: io::Result<()>) -> Result<u8, CliError> {
    result.map(|()| 0).map_err(|error| {
        tracing::debug!(kind = ?error.kind(), "cannot write stdout");
        CliError::internal()
    })
}

fn print(
    json: bool,
    document: &impl Serialize,
    human: &str,
    stdout: &mut impl Write,
) -> Result<u8, CliError> {
    wrote(if json {
        serde_json::to_string(document)
            .map_err(io::Error::from)
            .and_then(|line| writeln!(stdout, "{line}"))
    } else {
        writeln!(stdout, "{human}")
    })
}

fn home() -> Option<PathBuf> {
    std::env::var_os("HOME")
        .map(PathBuf::from)
        .filter(|path| path.is_absolute())
}

/// The manager of this user's units, when the system has one.
fn service_manager() -> Option<Service<ManagerProgram>> {
    let manager = Manager::of_platform();
    Some(Service {
        run: manager.program()?,
        manager,
        uid: tyr_ipc::current_uid(),
        plist: home().map(|home| home.join("Library/LaunchAgents").join(units::PLIST)),
    })
}

impl<W: Write> Context<'_, W> {
    /// One line for the person, not part of the `--json` answer.
    fn say(&mut self, line: &str) {
        if !self.globals.json {
            // Nothing more can be done when stderr is closed.
            // arch-lint: allow(no-silent-result-drop)
            writeln!(self.stderr, "{line}").ok();
        }
    }

    fn probe(&mut self) -> Result<Probe, CliError> {
        match BlockingAgent::connect(&self.socket) {
            Ok(agent) => Ok(Probe::Up(Box::new(agent))),
            Err(ConnectError::Unavailable(Unavailable::UnsafeLocation(reason))) => {
                warn(
                    &format!("not connecting to the agent: {reason}"),
                    None,
                    self.globals.json,
                    self.globals.colors.err,
                    self.stderr,
                );
                Err(CliError::agent_unavailable())
            }
            Err(ConnectError::Unavailable(_)) => Ok(Probe::Down),
            Err(ConnectError::VersionMismatch { .. }) => Ok(Probe::Other),
            Err(ConnectError::Protocol(_)) => Err(CliError::internal()),
        }
    }

    /// The probe, unless it would start the agent: a socket the manager listens on with no
    /// process behind it is not connected to.
    fn probe_quietly(&mut self, units: Units) -> Result<Probe, CliError> {
        if units.listening && !units.running {
            Ok(Probe::Down)
        } else {
            self.probe()
        }
    }

    /// The manager to use: one that knows the unit, and no `TYR_AGENT_SOCK`.
    fn manager(&mut self) -> Option<(Service<ManagerProgram>, Units)> {
        if self.overridden {
            self.say("TYR_AGENT_SOCK is set: the service manager is not asked");
            return None;
        }
        let service = service_manager()?;
        let units = service.units();
        units.installed.then_some((service, units))
    }

    fn wait_up(&mut self, mut child: Option<&mut Detached>) -> Result<bool, CliError> {
        let deadline = Instant::now() + WAIT;
        loop {
            if let Probe::Up(_) = self.probe()? {
                return Ok(true);
            }
            // A child that ended will not answer.
            let ended = child.as_mut().is_some_and(|child| child.ended());
            if ended || Instant::now() >= deadline {
                return Ok(matches!(self.probe()?, Probe::Up(_)));
            }
            thread::sleep(STEP);
        }
    }

    fn wait_down(&mut self) -> Result<(), CliError> {
        let deadline = Instant::now() + WAIT;
        while !matches!(self.probe()?, Probe::Down) {
            if Instant::now() >= deadline {
                return Err(CliError::agent_still_running());
            }
            thread::sleep(STEP);
        }
        Ok(())
    }

    fn start(&mut self, stdout: &mut impl Write) -> Result<u8, CliError> {
        let via = self.ensure_running()?;
        let human = if via == "already" {
            "agent already running"
        } else {
            "agent started"
        };
        print(
            self.globals.json,
            &Started { running: true, via },
            human,
            stdout,
        )
    }

    /// Start the agent unless one answers; how it was started.
    fn ensure_running(&mut self) -> Result<&'static str, CliError> {
        let manager = self.manager();
        let units = manager.as_ref().map_or_default(|(_, units)| *units);
        match self.probe_quietly(units)? {
            Probe::Up(_) => return Ok("already"),
            Probe::Other => return Err(CliError::agent_version_mismatch()),
            Probe::Down => {}
        }
        if let Some((service, _)) = manager {
            service.start().map_err(|error| internal(&error))?;
            let via = match service.manager {
                Manager::Systemd => "systemd",
                Manager::Launchd => "launchd",
            };
            self.say(&format!("started tyr-agent through {via}"));
            if !self.wait_up(None)? {
                return Err(CliError::agent_did_not_start());
            }
            return Ok(via);
        }
        let mut child = self.start_directly()?;
        let why = if self.overridden {
            "TYR_AGENT_SOCK is set"
        } else {
            "no service unit installed"
        };
        self.say(&format!("started tyr-agent directly ({why})"));
        if !self.wait_up(Some(&mut child))? {
            let log = tyr_ipc::socket_dir(&self.socket).join(LOG);
            warn(
                &format!("the log of the agent: {}", log.display()),
                None,
                self.globals.json,
                self.globals.colors.err,
                self.stderr,
            );
            return Err(CliError::agent_did_not_start());
        }
        Ok("direct")
    }

    fn start_directly(&self) -> Result<Detached, CliError> {
        let program = AgentProgram::beside_self().map_err(program_error)?;
        let directory = tyr_ipc::socket_dir(&self.socket);
        tyr_ipc::ensure_socket_dir(directory).map_err(|error| {
            tracing::debug!(%error, "unsafe socket directory");
            CliError::socket_location_unsafe()
        })?;
        let path = directory.join(LOG);
        // Truncated at each start, and never through what something else left there.
        // arch-lint: allow(no-sync-io) reason="a command line program with no runtime"
        match fs::remove_file(&path) {
            Ok(()) => {}
            Err(error) if error.kind() == io::ErrorKind::NotFound => {}
            Err(error) => return Err(internal(&error)),
        }
        let log = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&path)
            .map_err(|error| internal(&error))?;
        program
            .start_detached(log, self.socket.is_absolute())
            .map_err(|error| internal(&error))
    }

    fn stop_command(&mut self, stdout: &mut impl Write) -> Result<u8, CliError> {
        let human = if self.stop()? {
            "agent stopped"
        } else {
            "no agent is running"
        };
        print(
            self.globals.json,
            &Stopped { running: false },
            human,
            stdout,
        )
    }

    /// Stop the agent however it was started; whether there was anything to stop.
    fn stop(&mut self) -> Result<bool, CliError> {
        let by_manager = match self.manager() {
            Some((service, units)) if units.running || units.listening => {
                service.stop().map_err(|error| internal(&error))?;
                true
            }
            _ => false,
        };
        // A hand-started agent is not the manager's to stop.
        let by_request = self.ask_to_stop()?;
        Ok(by_manager || by_request)
    }

    /// Send `stop` to an agent that answers, and wait until none does.
    fn ask_to_stop(&mut self) -> Result<bool, CliError> {
        match self.probe()? {
            Probe::Down => Ok(false),
            Probe::Other => Err(CliError::agent_cannot_stop()),
            Probe::Up(mut agent) => {
                if !agent.can_stop() {
                    return Err(CliError::agent_cannot_stop());
                }
                agent.stop().map_err(|error| from_request_error(&error))?;
                drop(agent);
                self.wait_down()?;
                Ok(true)
            }
        }
    }

    fn status(&mut self, stdout: &mut impl Write) -> Result<u8, CliError> {
        let units = self
            .manager()
            .map_or_else(Units::default, |(_, units)| units);
        let version = match self.probe_quietly(units)? {
            Probe::Up(agent) => Some(agent.build().to_owned()),
            Probe::Down => None,
            Probe::Other => return Err(CliError::agent_version_mismatch()),
        };
        let status = Status {
            running: version.is_some(),
            version,
            service_installed: units.installed,
            socket_listening: units.listening,
        };
        let human = format!(
            "agent: {}\nversion: {}\nservice: {}\nsocket activation: {}",
            if status.running { "running" } else { "stopped" },
            // The agent's own word, shown only when it looks like a version.
            status
                .version
                .as_deref()
                .filter(|v| v.chars().all(|c| c.is_ascii_graphic()))
                .unwrap_or("none"),
            if status.service_installed {
                "installed"
            } else {
                "not installed"
            },
            if status.socket_listening {
                "listening"
            } else {
                "off"
            },
        );
        print(self.globals.json, &status, &human, stdout)?;
        // A stopped agent is exit 11 with the document and no error.
        Ok(if status.running {
            0
        } else {
            CliError::agent_unavailable().exit_code()
        })
    }

    /// The manager and the home the units are written under.
    fn installer(&self) -> Result<(Service<ManagerProgram>, PathBuf), CliError> {
        if self.overridden {
            return Err(CliError::socket_override_set());
        }
        let service = service_manager().ok_or_else(CliError::no_service_manager)?;
        let home = home().ok_or_else(CliError::no_service_manager)?;
        Ok((service, home))
    }

    fn install(&mut self, force: bool, stdout: &mut impl Write) -> Result<u8, CliError> {
        let (service, home) = self.installer()?;
        let program = AgentProgram::beside_self().map_err(program_error)?;
        let agent = units::stable_path(program.path(), &profile_links(&home), |link| {
            // A link that does not resolve is not a candidate.
            // arch-lint: allow(no-sync-io, no-silent-result-drop) reason="no runtime"
            fs::canonicalize(link).ok()
        })
        .ok_or_else(CliError::agent_in_nix_store)?;
        let mut environment = Vec::new();
        for name in ["XDG_STATE_HOME", "XDG_CONFIG_HOME"] {
            let Some(value) = std::env::var_os(name).filter(|v| Path::new(v).is_absolute()) else {
                continue;
            };
            let value = value.into_string().map_err(|_| CliError::unit_value())?;
            environment.push((name, value));
        }
        let agent = agent.to_str().ok_or_else(CliError::unit_value)?;
        let socket = self.socket.to_str().ok_or_else(CliError::unit_value)?;
        let values = units::Values {
            agent,
            socket,
            environment: &environment,
        };
        if !std::iter::once(agent)
            .chain([socket])
            .chain(environment.iter().map(|(_, value)| value.as_str()))
            .all(units::writable)
        {
            return Err(CliError::unit_value());
        }
        let (directory, files) = match service.manager {
            Manager::Systemd => (
                home.join(".config/systemd/user"),
                units::systemd(values).to_vec(),
            ),
            Manager::Launchd => (
                home.join("Library/LaunchAgents"),
                units::launchd(values).to_vec(),
            ),
        };
        for (name, _) in &files {
            check_replaceable(&directory.join(name), name, force)?;
        }
        for (name, _) in &environment {
            self.say(&format!("the unit sets {name} as this shell has it"));
        }
        // An agent that is not the unit's would lose its socket to the unit: stopped first.
        let units = service.units();
        if !units.running && self.probe_before_install(units)? {
            self.say("stopped the running agent; its vaults are locked");
        }
        if service.manager == Manager::Launchd {
            // launchd creates the socket, not its directory.
            tyr_ipc::ensure_socket_dir(tyr_ipc::socket_dir(&self.socket)).map_err(|error| {
                tracing::debug!(%error, "unsafe socket directory");
                CliError::socket_location_unsafe()
            })?;
        }
        write_units(&directory, &files).map_err(|error| internal(&error))?;
        service.enable().map_err(|error| internal(&error))?;
        if !self.wait_up(None)? {
            return Err(CliError::agent_did_not_start());
        }
        print(
            self.globals.json,
            &Installed { installed: true },
            "units installed",
            stdout,
        )
    }

    fn probe_before_install(&mut self, units: Units) -> Result<bool, CliError> {
        if units.listening {
            return Ok(false);
        }
        self.ask_to_stop()
    }

    fn uninstall(&mut self, force: bool, stdout: &mut impl Write) -> Result<u8, CliError> {
        let (service, home) = self.installer()?;
        let (directory, names): (PathBuf, &[&str]) = match service.manager {
            Manager::Systemd => (
                home.join(".config/systemd/user"),
                &[units::SERVICE, units::SOCKET],
            ),
            Manager::Launchd => (home.join("Library/LaunchAgents"), &[units::PLIST]),
        };
        let written: Vec<&str> = names
            .iter()
            .copied()
            // arch-lint: allow(no-sync-io) reason="a command line program with no runtime"
            .filter(|name| fs::symlink_metadata(directory.join(name)).is_ok())
            .collect();
        if written.is_empty() {
            return print(
                self.globals.json,
                &Installed { installed: false },
                "no units installed",
                stdout,
            );
        }
        for name in &written {
            check_replaceable(&directory.join(name), name, force)?;
        }
        service.disable().map_err(|error| internal(&error))?;
        self.ask_to_stop()?;
        for name in &written {
            // arch-lint: allow(no-sync-io) reason="a command line program with no runtime"
            fs::remove_file(directory.join(name)).map_err(|error| internal(&error))?;
        }
        service.reload().map_err(|error| internal(&error))?;
        print(
            self.globals.json,
            &Installed { installed: false },
            "units removed",
            stdout,
        )
    }
}

/// The profile links a `tyr-agent` of the Nix store may be reached by, in order.
fn profile_links(home: &Path) -> Vec<PathBuf> {
    let user = std::env::var("USER")
        // Without it the per-user profile is not looked at.
        // arch-lint: allow(no-silent-result-drop)
        .ok()
        .filter(|name| !name.is_empty() && !name.contains('/'));
    let mut links = vec![home.join(".nix-profile/bin/tyr-agent")];
    links.extend(user.map(|name| {
        Path::new("/etc/profiles/per-user")
            .join(name)
            .join("bin/tyr-agent")
    }));
    links.push(PathBuf::from("/run/current-system/sw/bin/tyr-agent"));
    links
}

/// Refuse to replace or remove a unit that was edited, or that `tyr` did not write.
fn check_replaceable(path: &Path, name: &str, force: bool) -> Result<(), CliError> {
    if force {
        return Ok(());
    }
    // arch-lint: allow(no-sync-io) reason="a command line program with no runtime"
    let ours = match fs::symlink_metadata(path) {
        Err(error) if error.kind() == io::ErrorKind::NotFound => true,
        // A link is somebody else's arrangement, whatever it points to.
        // arch-lint: allow(no-sync-io) reason="a command line program with no runtime"
        Ok(metadata) if metadata.is_file() => {
            fs::read_to_string(path).is_ok_and(|content| units::untouched(&content))
        }
        Ok(_) | Err(_) => false,
    };
    if ours {
        Ok(())
    } else {
        Err(CliError::unit_edited(name))
    }
}

/// Write each unit beside its place and rename it there.
fn write_units(directory: &Path, files: &[(&str, String)]) -> io::Result<()> {
    // arch-lint: allow(no-sync-io) reason="a command line program with no runtime"
    DirBuilder::new()
        .recursive(true)
        .mode(0o755)
        .create(directory)?;
    for (name, content) in files {
        let temporary = directory.join(format!(".{name}.tmp"));
        let mut file = OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .mode(0o644)
            .open(&temporary)?;
        file.write_all(content.as_bytes())?;
        drop(file);
        fs::rename(&temporary, directory.join(name))?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::os::unix::fs::PermissionsExt;
    use std::os::unix::net::UnixListener;

    use crate::globals::{Colors, Picker};
    use crate::model::DefaultMatch;

    use super::*;

    fn globals() -> Globals {
        Globals {
            json: false,
            no_prompt: false,
            colors: Colors::NONE,
            pinentry: None,
            default_match: DefaultMatch::default(),
            picker: Picker::Off,
            profile: None,
        }
    }

    /// A socket a service manager listens on with no agent behind it: a connection would start
    /// the agent, so `status` must make none (`cli-surface.md` section 3.31).
    #[test]
    fn a_listening_activation_socket_is_not_connected_to() {
        let dir = std::env::temp_dir().join(format!("tyr-quiet-{}", std::process::id()));
        DirBuilder::new().mode(0o700).create(&dir).unwrap();
        fs::set_permissions(&dir, fs::Permissions::from_mode(0o700)).unwrap();
        let socket = dir.join("agent.sock");
        let listener = UnixListener::bind(&socket).unwrap();
        listener.set_nonblocking(true).unwrap();
        let mut stderr = Vec::new();
        let mut context = Context {
            globals: globals(),
            socket,
            overridden: false,
            stderr: &mut stderr,
        };
        let units = Units {
            installed: true,
            running: false,
            listening: true,
        };

        assert!(matches!(context.probe_quietly(units), Ok(Probe::Down)));

        assert_eq!(
            listener.accept().map(|_| ()).unwrap_err().kind(),
            io::ErrorKind::WouldBlock,
            "nothing connected"
        );
        fs::remove_dir_all(dir).unwrap();
    }
}
