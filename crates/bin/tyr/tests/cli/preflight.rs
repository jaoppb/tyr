//! The check order of `cli-surface.md` section 3: account, then agent, then key.

use tyr_cli::error::{CliError, ErrorCode};
use tyr_cli::preflight::{Needs, Probes, run};

#[derive(Default)]
struct Recorder {
    calls: Vec<&'static str>,
    failing: Option<&'static str>,
}

impl Recorder {
    fn probe(&mut self, name: &'static str, error: fn() -> CliError) -> Result<(), CliError> {
        self.calls.push(name);
        if self.failing == Some(name) {
            Err(error())
        } else {
            Ok(())
        }
    }
}

impl Probes for Recorder {
    fn account(&mut self) -> Result<(), CliError> {
        self.probe("account", CliError::not_logged_in)
    }
    fn agent(&mut self) -> Result<(), CliError> {
        self.probe("agent", CliError::agent_unavailable)
    }
    fn key(&mut self) -> Result<(), CliError> {
        self.probe("key", CliError::vault_locked)
    }
}

const ALL: Needs = Needs {
    account: true,
    agent: true,
    key: true,
};

#[test]
fn the_probes_run_in_order() {
    let mut probes = Recorder::default();
    run(ALL, &mut probes).unwrap();
    assert_eq!(probes.calls, ["account", "agent", "key"]);
}

#[test]
fn the_first_failure_stops_the_run() {
    for (failing, calls, code) in [
        ("account", &["account"][..], ErrorCode::NotLoggedIn),
        ("agent", &["account", "agent"], ErrorCode::AgentUnavailable),
        ("key", &["account", "agent", "key"], ErrorCode::VaultLocked),
    ] {
        let mut probes = Recorder {
            failing: Some(failing),
            ..Recorder::default()
        };
        let error = run(ALL, &mut probes).unwrap_err();
        assert_eq!(error.code(), code);
        assert_eq!(probes.calls, calls);
    }
}

#[test]
fn a_need_that_is_not_set_is_never_probed() {
    let mut probes = Recorder::default();
    run(
        Needs {
            account: false,
            agent: true,
            key: false,
        },
        &mut probes,
    )
    .unwrap();
    assert_eq!(probes.calls, ["agent"]);
    let mut probes = Recorder::default();
    run(Needs::default(), &mut probes).unwrap();
    assert_eq!(probes.calls, [] as [&str; 0]);
}
