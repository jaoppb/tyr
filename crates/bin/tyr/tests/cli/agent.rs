//! `tyr agent` against the real `tyr-agent`, with `TYR_AGENT_SOCK` set, so that no service manager
//! is ever asked (`cli-surface.md` section 3.31). The three binaries are copied beside each other
//! into a scratch directory; `tyr-agent` and its worker come from the build of the workspace.

use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

use serde_json::json;

use crate::harness::{assert_valid, example, fake_agent, json_of, scratch};

/// A scratch install with its own socket and state; the agent is stopped when it is dropped.
struct Install {
    dir: PathBuf,
}

impl Install {
    fn new(binaries: &[&str]) -> Self {
        let dir = scratch();
        let built = Path::new(env!("CARGO_BIN_EXE_tyr"));
        fs::create_dir(dir.join("bin")).unwrap();
        fs::set_permissions(dir.join("bin"), fs::Permissions::from_mode(0o700)).unwrap();
        for name in binaries {
            let from = built.with_file_name(name);
            assert!(
                from.is_file(),
                "build the workspace first: {name} is missing"
            );
            let to = dir.join("bin").join(name);
            fs::copy(&from, &to).unwrap();
            fs::set_permissions(&to, fs::Permissions::from_mode(0o700)).unwrap();
        }
        Self { dir }
    }

    fn whole() -> Self {
        Self::new(&["tyr", "tyr-agent", "tyr-agent-worker"])
    }

    fn sock(&self) -> PathBuf {
        self.dir.join("agent.sock")
    }

    fn tyr(&self, args: &[&str]) -> Output {
        Command::new(self.dir.join("bin/tyr"))
            .args(args)
            .env_clear()
            .env("HOME", self.dir.join("home"))
            .env("XDG_STATE_HOME", self.dir.join("state"))
            .env("TYR_AGENT_SOCK", self.sock())
            .output()
            .unwrap()
    }
}

impl Drop for Install {
    fn drop(&mut self) {
        if self.sock().exists() {
            self.tyr(&["agent", "stop"]);
        }
        fs::remove_dir_all(&self.dir).ok();
    }
}

fn text(bytes: &[u8]) -> String {
    String::from_utf8(bytes.to_vec()).unwrap()
}

#[test]
fn the_agent_is_started_directly_reported_and_stopped() {
    let install = Install::whole();

    let started = install.tyr(&["agent", "start"]);
    assert_eq!(started.status.code(), Some(0), "{}", text(&started.stderr));
    assert_eq!(text(&started.stdout), "agent started\n");
    assert!(
        text(&started.stderr).contains("started tyr-agent directly (TYR_AGENT_SOCK is set)"),
        "{}",
        text(&started.stderr)
    );
    let log = install.dir.join("agent.log");
    assert_eq!(
        fs::metadata(&log).unwrap().permissions().mode() & 0o7777,
        0o600
    );
    assert!(fs::read_to_string(&log).unwrap().contains("listening"));

    let again = install.tyr(&["agent", "start"]);
    assert_eq!(text(&again.stdout), "agent already running\n");

    let status = install.tyr(&["agent", "status", "--json"]);
    assert_eq!(status.status.code(), Some(0));
    let document = json_of(&status.stdout);
    assert_valid("agent_status", &document);
    assert_eq!(document["running"], true);
    assert_eq!(document["version"], env!("CARGO_PKG_VERSION"));

    let stopped = install.tyr(&["agent", "stop"]);
    assert_eq!(stopped.status.code(), Some(0), "{}", text(&stopped.stderr));
    assert_eq!(text(&stopped.stdout), "agent stopped\n");
    assert!(
        !install.sock().exists(),
        "stop returns once nothing answers"
    );

    let idle = install.tyr(&["agent", "stop"]);
    assert_eq!(idle.status.code(), Some(0));
    assert_eq!(text(&idle.stdout), "no agent is running\n");

    let down = install.tyr(&["agent", "status"]);
    assert_eq!(down.status.code(), Some(11));
    assert_eq!(
        text(&down.stdout),
        "agent: stopped\nversion: none\nservice: not installed\nsocket activation: off\n"
    );
    assert!(!text(&down.stderr).contains("tyr:"), "no error document");
}

#[test]
fn restart_and_the_json_documents() {
    let install = Install::whole();
    for args in [["agent", "start", "--json"], ["agent", "restart", "--json"]] {
        let out = install.tyr(&args);
        assert_eq!(
            out.status.code(),
            Some(0),
            "{args:?}: {}",
            text(&out.stderr)
        );
        let document = json_of(&out.stdout);
        assert_valid("agent_start", &document);
        assert_eq!(document["via"], "direct");
    }
    let out = install.tyr(&["agent", "stop", "--json"]);
    let document = json_of(&out.stdout);
    assert_valid("agent_stop", &document);
    assert_eq!(document, json!({"running": false}));
    for (name, definition) in [
        ("agent-start", "agent_start"),
        ("agent-restart", "agent_start"),
        ("agent-stop", "agent_stop"),
        ("agent-status", "agent_status"),
        ("agent-install", "agent_install"),
        ("agent-uninstall", "agent_uninstall"),
    ] {
        assert_valid(definition, &example(name));
    }
}

#[test]
fn a_tyr_with_no_agent_beside_it_starts_nothing() {
    let install = Install::new(&["tyr"]);
    let out = install.tyr(&["agent", "start"]);
    assert_eq!(out.status.code(), Some(1));
    assert!(
        text(&out.stderr).contains("cannot run tyr-agent"),
        "{}",
        text(&out.stderr)
    );
    assert!(!install.sock().exists());
}

#[test]
fn the_units_are_not_touched_while_the_socket_is_overridden() {
    let install = Install::whole();
    for verb in ["install", "uninstall"] {
        let out = install.tyr(&["agent", verb, "--force"]);
        assert_eq!(out.status.code(), Some(2), "{verb}");
        assert!(text(&out.stderr).contains("TYR_AGENT_SOCK is set"));
    }
    assert!(!install.dir.join("home").exists(), "nothing was written");
}

#[test]
fn an_agent_without_stop_is_left_to_the_person() {
    let install = Install::new(&["tyr"]);
    let agent = fake_agent(&install.dir, 2);
    let out = install.tyr(&["agent", "stop"]);
    assert_eq!(out.status.code(), Some(12), "{}", text(&out.stderr));
    assert!(text(&out.stderr).contains("Stop it by hand"));
    agent.join().unwrap();
}

/// The launchd agent on a real launchd (`cli-surface.md` section 3.31). It writes and loads a
/// job, so it runs only where `TYR_TEST_LAUNCHD` says so: the macOS job of CI, never a person's
/// machine.
#[cfg(target_os = "macos")]
mod launchd {
    use super::*;

    /// Unloads the job however the test ends.
    struct Loaded {
        install: Install,
        home: PathBuf,
    }

    impl Loaded {
        /// The units are written and loaded without `TYR_AGENT_SOCK`, so the socket is the
        /// default under `HOME`, which is kept short for `sun_path`.
        fn tyr(&self, args: &[&str]) -> Output {
            Command::new(self.install.dir.join("bin/tyr"))
                .args(args)
                .env_clear()
                .env("HOME", &self.home)
                .env("XDG_STATE_HOME", self.home.join("state"))
                .output()
                .unwrap()
        }
    }

    impl Drop for Loaded {
        fn drop(&mut self) {
            self.tyr(&["agent", "uninstall", "--force"]);
            fs::remove_dir_all(&self.home).ok();
        }
    }

    #[test]
    fn launchd_passes_its_socket_to_the_agent() {
        if std::env::var_os("TYR_TEST_LAUNCHD").is_none() {
            // Said aloud, so that a run that did nothing does not read as one that passed.
            eprintln!("launchd test skipped: TYR_TEST_LAUNCHD is not set");
            return;
        }
        let home = PathBuf::from(format!("/tmp/tyr-ld-{}", std::process::id()));
        fs::create_dir_all(home.join("Library/Application Support")).unwrap();
        let loaded = Loaded {
            install: Install::whole(),
            home: home.clone(),
        };
        let socket = home.join("Library/Application Support/tyr/agent.sock");
        let ok = |args: &[&str]| {
            let out = loaded.tyr(args);
            assert_eq!(
                out.status.code(),
                Some(0),
                "{args:?}: {}{}",
                text(&out.stdout),
                text(&out.stderr)
            );
            eprintln!(
                "launchd test: {args:?}\n{}{}",
                text(&out.stdout),
                text(&out.stderr)
            );
            text(&out.stdout)
        };

        ok(&["agent", "install"]);
        assert_eq!(
            fs::metadata(&socket).unwrap().permissions().mode() & 0o7777,
            0o600
        );
        // The agent would refuse to bind a path launchd listens on: an answer is the passed
        // socket being served.
        let status = ok(&["agent", "status"]);
        assert!(status.contains("agent: running"), "{status}");
        assert!(status.contains("socket activation: listening"), "{status}");
        ok(&["auth", "list"]);

        ok(&["agent", "stop"]);
        let down = loaded.tyr(&["agent", "status"]);
        assert_eq!(down.status.code(), Some(11), "{}", text(&down.stdout));

        ok(&["agent", "start"]);
        ok(&["agent", "restart"]);
        ok(&["agent", "uninstall"]);
        assert!(
            !home
                .join("Library/LaunchAgents/io.github.jaoppb.tyr-agent.plist")
                .exists()
        );
    }
}
