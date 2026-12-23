//! The check order of `cli-surface.md` section 3: account, then agent, then key.

use tyr_agent_client::{AgentStatus, RequestError, SecretBytes};
use tyr_cli::error::{CliError, ErrorCode};
use tyr_cli::preflight::{Needs, Probes, UnlockPrompt, Unlocker, ensure_unlocked, run};
use tyr_ipc::{
    BackgroundState, BackgroundSync, ErrorCode as AgentCode, LockState, NotificationState,
};
use tyr_prompt::{Code, CredentialPrompt, Password, PromptError};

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

// The key probe, driven by fakes.

/// A refusal of the agent with `code`.
fn refusal(code: AgentCode) -> RequestError {
    RequestError::Agent {
        code,
        detail: None,
        message: "m".to_owned(),
        refusal: None,
    }
}

struct FakeAgent {
    state: Option<Result<LockState, fn() -> RequestError>>,
    unlock: fn() -> Result<(), RequestError>,
    /// Answers to the first unlocks, before `unlock` applies.
    unlock_script: Vec<fn() -> Result<(), RequestError>>,
    unlocks: Vec<(Vec<u8>, Option<String>)>,
}

impl FakeAgent {
    fn new(state: LockState) -> Self {
        Self {
            state: Some(Ok(state)),
            unlock: || Ok(()),
            unlock_script: Vec::new(),
            unlocks: Vec::new(),
        }
    }
}

impl Unlocker for FakeAgent {
    fn status(&mut self) -> Result<AgentStatus, RequestError> {
        let state = self.state.take().unwrap().map_err(|error| error())?;
        Ok(AgentStatus {
            logged_in: true,
            stamp: Some("c3RhbXA".to_owned()),
            state,
            idle_timeout_secs: 900,
            last_sync: None,
            background_sync: BackgroundSync {
                state: BackgroundState::Off,
                last_success: None,
                last_failure: None,
            },
            notifications: NotificationState::Off,
        })
    }

    fn unlock(&mut self, password: &SecretBytes, stamp: Option<&str>) -> Result<(), RequestError> {
        self.unlocks
            .push((password.expose_bytes().to_vec(), stamp.map(str::to_owned)));
        if self.unlock_script.is_empty() {
            (self.unlock)()
        } else {
            (self.unlock_script.remove(0))()
        }
    }
}

struct Asker {
    answer: Result<Vec<u8>, PromptError>,
    /// Answers to the first questions, before `answer` applies.
    script: Vec<Result<Vec<u8>, PromptError>>,
    asked: usize,
    attempts: u32,
    wrong: Vec<(u32, u32)>,
}

impl Asker {
    fn typing(password: &[u8]) -> Self {
        Self {
            answer: Ok(password.to_vec()),
            script: Vec::new(),
            asked: 0,
            attempts: 1,
            wrong: Vec::new(),
        }
    }
}

impl UnlockPrompt for Asker {
    fn attempts(&self) -> u32 {
        self.attempts
    }
    fn wrong_password(&mut self, attempt: u32, total: u32) {
        self.wrong.push((attempt, total));
    }
}

impl CredentialPrompt for Asker {
    fn email(&mut self) -> Result<String, PromptError> {
        unreachable!()
    }
    fn master_password(&mut self) -> Result<Password, PromptError> {
        self.asked += 1;
        let answer = if self.script.is_empty() {
            self.answer.clone()
        } else {
            self.script.remove(0)
        };
        answer.map(Password::new)
    }
    fn totp_code(&mut self) -> Result<Code, PromptError> {
        unreachable!()
    }
}

const WRONG: fn() -> Result<(), RequestError> = || Err(refusal(AgentCode::WrongPassword));

#[test]
fn an_unlocked_agent_asks_nothing() {
    for possible in [true, false] {
        let mut agent = FakeAgent::new(LockState::Unlocked);
        let mut asker = Asker::typing(b"x");
        ensure_unlocked(&mut agent, &mut asker, possible).unwrap();
        assert_eq!(asker.asked, 0);
        assert_eq!(agent.unlocks.len(), 0);
    }
}

#[test]
fn a_locked_agent_with_a_prompt_asks_once_and_sends_the_password_with_the_stamp() {
    let mut agent = FakeAgent::new(LockState::Locked);
    let mut asker = Asker::typing(b"synthetic-password");
    ensure_unlocked(&mut agent, &mut asker, true).unwrap();
    assert_eq!(asker.asked, 1);
    assert_eq!(
        agent.unlocks,
        [(b"synthetic-password".to_vec(), Some("c3RhbXA".to_owned()))]
    );
}

#[test]
fn a_locked_agent_without_a_prompt_is_exit_4_and_nothing_is_asked_or_sent() {
    let mut agent = FakeAgent::new(LockState::Locked);
    let mut asker = Asker::typing(b"x");
    let error = ensure_unlocked(&mut agent, &mut asker, false).unwrap_err();
    assert_eq!(error.code(), ErrorCode::VaultLocked);
    assert_eq!(error.exit_code(), 4);
    assert_eq!(asker.asked, 0);
    assert_eq!(agent.unlocks.len(), 0);
}

#[test]
fn prompt_and_agent_failures_map_to_their_exits() {
    for (prompt, unlock, exit) in [
        (Ok(b"x".to_vec()), WRONG, 5),
        (Err(PromptError::Cancelled), (|| Ok(())) as fn() -> _, 130),
        (Err(PromptError::TooLong), || Ok(()), 2),
        (Err(PromptError::Failed), || Ok(()), 1),
        (
            Ok(b"x".to_vec()),
            || Err(refusal(AgentCode::Unsupported)),
            1,
        ),
        (Ok(b"x".to_vec()), || Err(refusal(AgentCode::Internal)), 1),
        (
            Ok(b"x".to_vec()),
            || Err(refusal(AgentCode::NotLoggedIn)),
            3,
        ),
        (Ok(b"x".to_vec()), || Err(RequestError::Timeout), 11),
    ] {
        let mut agent = FakeAgent::new(LockState::Locked);
        agent.unlock = unlock;
        let mut asker = Asker {
            answer: prompt,
            ..Asker::typing(b"")
        };
        let error = ensure_unlocked(&mut agent, &mut asker, true).unwrap_err();
        assert_eq!(error.exit_code(), exit, "{error:?}");
        // One attempt, never a retry.
        assert_eq!(asker.asked, 1);
        assert!(agent.unlocks.len() <= 1);
    }
}

#[test]
fn a_failed_status_request_maps_through_the_request_error() {
    for (error, exit) in [
        ((|| RequestError::Timeout) as fn() -> RequestError, 11),
        (|| RequestError::Closed, 11),
        (|| RequestError::Protocol("x"), 1),
        (|| refusal(AgentCode::Internal), 1),
        (|| refusal(AgentCode::StateUnsafe), 22),
    ] {
        let mut agent = FakeAgent::new(LockState::Locked);
        agent.state = Some(Err(error));
        let mut asker = Asker::typing(b"x");
        let failed = ensure_unlocked(&mut agent, &mut asker, true).unwrap_err();
        assert_eq!(failed.exit_code(), exit);
        assert_eq!(asker.asked, 0);
    }
}

#[test]
fn a_wrong_password_is_asked_again_up_to_the_attempts_of_the_prompt() {
    // Wrong, wrong, right: three attempts, and the prompt is told before each retry.
    let mut agent = FakeAgent::new(LockState::Locked);
    agent.unlock_script = vec![WRONG, WRONG, || Ok(())];
    let mut asker = Asker::typing(b"synthetic-password");
    asker.attempts = 3;
    ensure_unlocked(&mut agent, &mut asker, true).unwrap();
    assert_eq!(asker.asked, 3);
    assert_eq!(agent.unlocks.len(), 3);
    assert_eq!(asker.wrong, [(2, 3), (3, 3)]);
    // Three wrong: exit 5 after the last attempt, with no fourth.
    let mut agent = FakeAgent::new(LockState::Locked);
    agent.unlock = WRONG;
    let mut asker = Asker::typing(b"x");
    asker.attempts = 3;
    let error = ensure_unlocked(&mut agent, &mut asker, true).unwrap_err();
    assert_eq!(error.exit_code(), 5);
    assert_eq!((asker.asked, agent.unlocks.len()), (3, 3));
    assert_eq!(asker.wrong, [(2, 3), (3, 3)]);
}

#[test]
fn a_prompt_with_one_attempt_never_retries() {
    let mut agent = FakeAgent::new(LockState::Locked);
    agent.unlock = WRONG;
    let mut asker = Asker::typing(b"x");
    let error = ensure_unlocked(&mut agent, &mut asker, true).unwrap_err();
    assert_eq!(error.exit_code(), 5);
    assert_eq!((asker.asked, agent.unlocks.len()), (1, 1));
    assert_eq!(asker.wrong, [] as [(u32, u32); 0]);
}

#[test]
fn a_cancel_or_another_error_ends_the_loop_at_once() {
    let mut agent = FakeAgent::new(LockState::Locked);
    agent.unlock_script = vec![WRONG];
    let mut asker = Asker::typing(b"x");
    asker.attempts = 3;
    asker.script = vec![Ok(b"x".to_vec()), Err(PromptError::Cancelled)];
    let error = ensure_unlocked(&mut agent, &mut asker, true).unwrap_err();
    assert_eq!(error.exit_code(), 130);
    assert_eq!((asker.asked, agent.unlocks.len()), (2, 1));
    let mut agent = FakeAgent::new(LockState::Locked);
    agent.unlock = || Err(refusal(AgentCode::Internal));
    let mut asker = Asker::typing(b"x");
    asker.attempts = 3;
    let error = ensure_unlocked(&mut agent, &mut asker, true).unwrap_err();
    assert_eq!(error.exit_code(), 1);
    assert_eq!(asker.asked, 1);
}

#[test]
fn the_pinentry_failures_are_exit_17() {
    for (prompt, code) in [
        (PromptError::PinentryUnsafe, ErrorCode::PinentryUnsafe),
        (PromptError::PinentryFailed, ErrorCode::PinentryFailed),
    ] {
        let mut agent = FakeAgent::new(LockState::Locked);
        let mut asker = Asker::typing(b"x");
        asker.answer = Err(prompt);
        asker.attempts = 3;
        let error = ensure_unlocked(&mut agent, &mut asker, true).unwrap_err();
        assert_eq!((error.code(), error.exit_code()), (code, 17));
        assert_eq!(asker.asked, 1);
    }
}
