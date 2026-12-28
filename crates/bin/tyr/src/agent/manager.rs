//! What `tyr agent` asks of the service manager (`cli-surface.md` section 3.31).

use std::io;
use std::path::PathBuf;
use std::thread;
use std::time::Duration;

use super::process::{Manager, Run};
use super::units::{LABEL, SERVICE, SOCKET};

/// How often a `bootstrap` that follows a `bootout`, which is not immediate, is tried.
const BOOTSTRAP_TRIES: u32 = 20;

/// What the manager says about the units.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Units {
    /// It knows the shipped unit.
    pub installed: bool,
    /// The agent's process runs under it.
    pub running: bool,
    /// It holds the activation socket.
    pub listening: bool,
}

/// The manager of the user's units.
#[derive(Debug)]
pub struct Service<R> {
    pub run: R,
    pub manager: Manager,
    /// launchd: the user's domain, and where the property list is.
    pub uid: u32,
    pub plist: Option<PathBuf>,
}

fn check(ran: io::Result<super::process::Ran>) -> io::Result<()> {
    if ran?.ok {
        Ok(())
    } else {
        Err(io::Error::other("the service manager refused"))
    }
}

impl<R: Run> Service<R> {
    fn domain(&self) -> String {
        format!("gui/{}", self.uid)
    }

    fn target(&self) -> String {
        format!("gui/{}/{LABEL}", self.uid)
    }

    fn systemctl(&self, arguments: &[&str]) -> io::Result<super::process::Ran> {
        let mut all = vec!["--user"];
        all.extend_from_slice(arguments);
        self.run.run(&all)
    }

    /// Whether systemd has the unit loaded. A manager that cannot be asked knows nothing.
    fn loaded(&self, unit: &str) -> bool {
        self.systemctl(&["show", "--property=LoadState", "--value", unit])
            .is_ok_and(|ran| ran.ok && ran.stdout.trim() == "loaded")
    }

    fn active(&self, unit: &str) -> bool {
        self.systemctl(&["is-active", "--quiet", unit])
            .is_ok_and(|ran| ran.ok)
    }

    fn bootstrapped(&self) -> bool {
        self.run
            .run(&["print", &self.target()])
            .is_ok_and(|ran| ran.ok)
    }

    /// The units as the manager sees them now. Nothing is started by asking.
    pub fn units(&self) -> Units {
        match self.manager {
            Manager::Systemd => {
                let service = self.loaded(SERVICE);
                let socket = self.loaded(SOCKET);
                Units {
                    installed: service || socket,
                    running: service && self.active(SERVICE),
                    listening: socket && self.active(SOCKET),
                }
            }
            Manager::Launchd => {
                let loaded = self.bootstrapped();
                let written = self
                    .plist
                    .as_ref()
                    // arch-lint: allow(no-sync-io) reason="a command line program with no runtime"
                    .is_some_and(|path| path.is_file());
                // `list` has a `PID` entry only while the process runs.
                let running = loaded
                    && self
                        .run
                        .run(&["list", LABEL])
                        .is_ok_and(|ran| ran.ok && ran.stdout.contains("\"PID\""));
                Units {
                    installed: loaded || written,
                    running,
                    listening: loaded,
                }
            }
        }
    }

    /// The systemd units there are, the socket first.
    fn present(&self) -> Vec<&'static str> {
        [SOCKET, SERVICE]
            .into_iter()
            .filter(|unit| self.loaded(unit))
            .collect()
    }

    fn bootstrap(&self) -> io::Result<()> {
        let plist = self
            .plist
            .as_ref()
            .and_then(|path| path.to_str())
            .ok_or_else(|| io::Error::from(io::ErrorKind::NotFound))?;
        check(self.run.run(&["enable", &self.target()]))?;
        for _ in 1..BOOTSTRAP_TRIES {
            if self.run.run(&["bootstrap", &self.domain(), plist])?.ok {
                return Ok(());
            }
            thread::sleep(Duration::from_millis(100));
        }
        check(self.run.run(&["bootstrap", &self.domain(), plist]))
    }

    /// Start the units.
    pub fn start(&self) -> io::Result<()> {
        match self.manager {
            Manager::Systemd => {
                let mut started = Err(io::Error::from(io::ErrorKind::NotFound));
                // One at a time: a socket cannot start while its service already runs.
                for unit in self.present() {
                    let one = check(self.systemctl(&["start", unit]));
                    if started.is_err() {
                        started = one;
                    }
                }
                started
            }
            Manager::Launchd => {
                if !self.bootstrapped() {
                    self.bootstrap()?;
                }
                check(self.run.run(&["kickstart", &self.target()]))
            }
        }
    }

    /// Stop the units; they stay enabled.
    pub fn stop(&self) -> io::Result<()> {
        match self.manager {
            Manager::Systemd => {
                let mut arguments = vec!["stop"];
                arguments.extend(self.present());
                if arguments.len() == 1 {
                    return Ok(());
                }
                check(self.systemctl(&arguments))
            }
            Manager::Launchd => {
                if self.bootstrapped() {
                    check(self.run.run(&["bootout", &self.target()]))?;
                }
                Ok(())
            }
        }
    }

    /// Enable the units that were just written, and start them.
    pub fn enable(&self) -> io::Result<()> {
        match self.manager {
            Manager::Systemd => {
                check(self.systemctl(&["daemon-reload"]))?;
                check(self.systemctl(&["enable", SOCKET, SERVICE]))?;
                check(self.systemctl(&["stop", SOCKET, SERVICE]))?;
                check(self.systemctl(&["start", SOCKET, SERVICE]))
            }
            Manager::Launchd => {
                self.stop()?;
                self.bootstrap()
            }
        }
    }

    /// Stop and disable the units, before their files are removed.
    pub fn disable(&self) -> io::Result<()> {
        match self.manager {
            Manager::Systemd => {
                // Only what is there: naming a missing unit fails the whole command.
                let mut arguments = vec!["disable", "--now"];
                arguments.extend(self.present());
                if arguments.len() == 2 {
                    return Ok(());
                }
                check(self.systemctl(&arguments))
            }
            Manager::Launchd => self.stop(),
        }
    }

    /// Have the manager read the unit files again.
    pub fn reload(&self) -> io::Result<()> {
        match self.manager {
            Manager::Systemd => check(self.systemctl(&["daemon-reload"])),
            Manager::Launchd => Ok(()),
        }
    }
}

#[cfg(test)]
mod tests {
    use std::cell::RefCell;

    use super::super::process::Ran;
    use super::*;

    /// A manager with a socket unit that listens and a service that does not run.
    struct Fake {
        asked: RefCell<Vec<String>>,
        service_active: bool,
    }

    impl Run for &Fake {
        fn run(&self, arguments: &[&str]) -> io::Result<Ran> {
            let line = arguments.join(" ");
            self.asked.borrow_mut().push(line.clone());
            let ok =
                !(line.contains("is-active") && line.ends_with(SERVICE)) || self.service_active;
            let stdout = if line.contains("show") {
                "loaded\n".to_owned()
            } else {
                String::new()
            };
            Ok(Ran { ok, stdout })
        }
    }

    fn service(fake: &Fake) -> Service<&Fake> {
        Service {
            run: fake,
            manager: Manager::Systemd,
            uid: 7,
            plist: None,
        }
    }

    fn fake() -> Fake {
        Fake {
            asked: RefCell::new(Vec::new()),
            service_active: false,
        }
    }

    #[test]
    fn a_listening_socket_with_no_service_is_read_without_starting_anything() {
        let fake = fake();
        let units = service(&fake).units();
        assert_eq!(
            units,
            Units {
                installed: true,
                running: false,
                listening: true
            }
        );
        for line in fake.asked.borrow().iter() {
            assert!(
                line.contains("show") || line.contains("is-active"),
                "{line}"
            );
        }
    }

    #[test]
    fn stop_names_the_socket_and_the_service_together() {
        let fake = fake();
        service(&fake).stop().unwrap();
        assert_eq!(
            fake.asked.borrow().last().unwrap(),
            &format!("--user stop {SOCKET} {SERVICE}")
        );
    }

    #[test]
    fn disable_names_the_units_that_are_there() {
        let fake = fake();
        service(&fake).disable().unwrap();
        assert_eq!(
            fake.asked.borrow().last().unwrap(),
            &format!("--user disable --now {SOCKET} {SERVICE}")
        );
    }

    #[test]
    fn enable_turns_both_units_on_and_restarts_them() {
        let fake = fake();
        service(&fake).enable().unwrap();
        assert_eq!(
            *fake.asked.borrow(),
            [
                "--user daemon-reload".to_owned(),
                format!("--user enable {SOCKET} {SERVICE}"),
                format!("--user stop {SOCKET} {SERVICE}"),
                format!("--user start {SOCKET} {SERVICE}"),
            ]
        );
    }
}
