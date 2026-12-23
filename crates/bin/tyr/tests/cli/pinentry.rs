//! The master password through a configured pinentry (`pinentry-protocol.md`, `cli-surface.md`
//! section 5), with the real binary, the real agent in process and the scripted fake pinentry.
//! Synthetic values only (`TM-LEAK-7`).

use std::fs;
use std::io::Write;
use std::os::unix::fs::PermissionsExt;
use std::process::Output;
use std::time::Duration;

use crate::auth_login::vectors::{self, Account};
use crate::harness::{
    FakePinentry, LONG_LOCK_WAIT, RealAgent, StateHome, assert_error, assert_valid, error_of,
    example, json_of, scratch, tyr_state, tyr_stdin, vector_snapshot,
};

struct World {
    agent: RealAgent,
    home: StateHome,
    pinentry: FakePinentry,
    account: Account,
}

impl World {
    fn new() -> Self {
        Self::waiting(tyr_store::LOCK_WAIT)
    }

    /// With `wait` as the agent's bound of the state lock.
    fn waiting(wait: std::time::Duration) -> Self {
        let account = vectors::pbkdf2();
        let home = StateHome::new();
        home.seed_vector_account(&account);
        Self {
            agent: RealAgent::start_waiting(&home, wait),
            home,
            pinentry: FakePinentry::new(),
            account,
        }
    }

    fn run(&self, args: &[&str]) -> Output {
        let config = self.pinentry.config_home();
        tyr_stdin(
            &self.agent.sock(),
            self.home.path(),
            args,
            &[("XDG_CONFIG_HOME", &config)],
            b"",
        )
    }

    fn state(&self) -> String {
        let out = self.run(&["vault", "status", "--json"]);
        assert_eq!(out.status.code(), Some(0));
        json_of(&out.stdout)["state"].as_str().unwrap().to_owned()
    }
}

#[test]
fn unlock_asks_through_the_program_with_no_terminal_and_no_flag() {
    let world = World::new();
    world.pinentry.answer_always(&world.account.password);
    let out = world.run(&["vault", "unlock", "--json"]);
    assert_eq!(out.status.code(), Some(0), "{:?}", out.stderr);
    assert_valid("vault_unlock", &json_of(&out.stdout));
    assert_eq!(world.state(), "unlocked");
    assert_eq!(world.pinentry.runs(), 1);
    let sent = world.pinentry.record("in", 1);
    assert!(sent.contains("SETPROMPT Master password:\n"), "{sent}");
    assert!(!sent.contains("SETKEYINFO"));
}

#[test]
fn no_secret_reaches_the_program_through_argv_or_the_environment() {
    let world = World::new();
    world.pinentry.answer(1, "wrong synthetic password");
    world.pinentry.answer(2, &world.account.password);
    let out = world.run(&["vault", "unlock"]);
    assert_eq!(out.status.code(), Some(0));
    assert_eq!(world.pinentry.runs(), 2);
    // Nothing `tyr` sent or started the program with, on any run, carries a secret.
    let seen = world.pinentry.everything_seen();
    for secret in [world.account.password.as_str(), "wrong synthetic password"] {
        assert!(!seen.contains(secret));
    }
    // The program, the records and the scenario are the whole argv.
    let argv = world.pinentry.record("argv", 1);
    assert_eq!(argv.lines().count(), 2, "{argv}");
}

#[test]
fn a_wrong_password_is_asked_again_and_the_dialog_says_which_attempt() {
    let world = World::new();
    world.pinentry.answer(1, "wrong synthetic password");
    world.pinentry.answer(2, &world.account.password);
    let out = world.run(&["vault", "unlock"]);
    assert_eq!(out.status.code(), Some(0));
    assert_eq!(world.pinentry.runs(), 2);
    assert!(!world.pinentry.record("in", 1).contains("SETERROR"));
    assert!(
        world
            .pinentry
            .record("in", 2)
            .contains("SETERROR Wrong master password (attempt 2 of 3)\n")
    );
    assert_eq!(world.state(), "unlocked");
}

#[test]
fn three_wrong_passwords_are_exit_5_after_exactly_three_dialogs() {
    let world = World::new();
    world.pinentry.answer_always("wrong synthetic password");
    let out = world.run(&["vault", "unlock", "--json"]);
    assert_eq!(out.status.code(), Some(5));
    assert_error(&out, "wrong_password");
    assert_eq!(world.pinentry.runs(), 3);
    assert!(world.pinentry.record("in", 3).contains("(attempt 3 of 3)"));
    assert_eq!(world.state(), "locked");
}

#[test]
fn a_cancel_at_the_second_attempt_is_exit_130_with_nothing_on_stdout() {
    let world = World::new();
    world.pinentry.answer(1, "wrong synthetic password");
    world.pinentry.answer(2, "CANCEL");
    let out = world.run(&["vault", "unlock", "--json"]);
    assert_eq!(out.status.code(), Some(130));
    assert_error(&out, "cancelled");
    assert_eq!(out.stdout, [] as [u8; 0]);
    assert_eq!(world.pinentry.runs(), 2);
}

#[test]
fn a_read_command_on_a_locked_vault_unlocks_through_the_program() {
    let world = World::new();
    world
        .home
        .seed_snapshot(&vector_snapshot(&world.account.clone()));
    world.pinentry.answer_always(&world.account.password);
    let out = world.run(&["item", "list", "--json"]);
    assert_eq!(out.status.code(), Some(0), "{:?}", out.stderr);
    assert_eq!(world.pinentry.runs(), 1);
    assert_eq!(world.state(), "unlocked");
}

#[test]
fn the_stdin_flag_and_no_prompt_win_over_a_configured_pinentry() {
    let world = World::new();
    world.pinentry.answer_always("wrong synthetic password");
    let config = world.pinentry.config_home();
    let out = tyr_stdin(
        &world.agent.sock(),
        world.home.path(),
        &["vault", "unlock", "--password-stdin"],
        &[("XDG_CONFIG_HOME", &config)],
        format!("{}\n", world.account.password).as_bytes(),
    );
    assert_eq!(out.status.code(), Some(0));
    let out = world.run(&["vault", "unlock", "--no-prompt", "--json"]);
    assert_eq!(out.status.code(), Some(10));
    assert_error(&out, "prompt_required");
    let out = world.run(&["vault", "lock"]);
    assert_eq!(out.status.code(), Some(0));
    let out = world.run(&["item", "list", "--no-prompt", "--json"]);
    assert_ne!(out.status.code(), Some(17));
    assert_eq!(world.pinentry.runs(), 0, "the program was never started");
}

#[test]
fn a_program_that_cannot_be_used_is_exit_17_and_nothing_else_is_affected() {
    let missing = scratch().join("absent");
    let unsafe_dir = scratch().join("bin");
    fs::create_dir(&unsafe_dir).unwrap();
    // The umask of the moment may be tighter than the default (a real agent lowers it).
    fs::set_permissions(&unsafe_dir, fs::Permissions::from_mode(0o755)).unwrap();
    let writable = unsafe_dir.join("pinentry");
    fs::write(&writable, "#!/bin/sh\nexit 1\n").unwrap();
    fs::set_permissions(&writable, fs::Permissions::from_mode(0o777)).unwrap();
    for (program, code) in [(missing, "pinentry_failed"), (writable, "pinentry_unsafe")] {
        let mut world = World::new();
        world.pinentry = FakePinentry::with_program(&program);
        let out = world.run(&["vault", "unlock", "--json"]);
        assert_eq!(out.status.code(), Some(17), "{code}");
        assert_error(&out, code);
        let document = error_of(&out);
        assert_valid("error", &document);
        // One line, no path, no argument.
        let message = document["error"]["message"].as_str().unwrap();
        assert!(!message.contains(program.to_str().unwrap()), "{message}");
        assert!(!message.contains("answers"), "{message}");
        // Commands that never ask are unaffected, and the vault stays locked.
        assert_eq!(world.state(), "locked");
        assert_eq!(world.pinentry.runs(), 0);
        // So is the key probe of a read command that is not asked to prompt.
        let out = world.run(&["config", "get", "pinentry.program"]);
        assert_eq!(out.status.code(), Some(0));
    }
}

#[test]
fn the_exit_17_example_is_the_document_of_the_default_error() {
    let document = example("error-exit-17-pinentry_failed");
    assert_valid("error", &document);
    assert_eq!(document["error"]["exit_code"], 17);
}

/// `vault unlock` on another thread, with the pinentry configuration and a long lock wait.
fn unlock_in_background(world: &World) -> std::thread::JoinHandle<Output> {
    let sock = world.agent.sock();
    let home = world.home.path().to_owned();
    let config = world.pinentry.config_home();
    std::thread::spawn(move || {
        tyr_stdin(
            &sock,
            &home,
            &["vault", "unlock", "--json"],
            &[
                ("XDG_CONFIG_HOME", &config),
                (LONG_LOCK_WAIT[0].0, LONG_LOCK_WAIT[0].1),
            ],
            b"",
        )
    })
}

fn type_password(fifo: &std::path::Path, password: &str) {
    let mut pipe = fs::OpenOptions::new().write(true).open(fifo).unwrap();
    writeln!(pipe, "{password}").unwrap();
}

#[test]
fn no_lock_is_held_while_the_prompt_is_open_and_an_unchanged_state_unlocks() {
    let world = World::new();
    let fifo = world.pinentry.answer_when_written(1);
    let unlock = unlock_in_background(&world);
    world.pinentry.wait_for_prompt(1);
    // The prompt is open: the lock is free, so a `vault sync` or a logout is not delayed.
    drop(
        world
            .home
            .store()
            .lock(Duration::from_millis(300))
            .expect("the unlock holds no lock while its prompt is open"),
    );
    type_password(&fifo, &world.account.password);
    let out = unlock.join().unwrap();
    assert_eq!(out.status.code(), Some(0), "{:?}", out.stderr);
    assert_eq!(world.state(), "unlocked");
}

/// The sign-out goes through the agent, which is what ends the account stamp (`local-state.md`
/// section 6.2).
fn logout(world: &World) {
    let out = tyr_state(&world.agent.sock(), world.home.path(), &["auth", "logout"]);
    assert_eq!(out.status.code(), Some(0));
}

#[test]
fn a_prompt_that_spans_a_logout_and_a_login_to_another_account_sends_no_unlock() {
    let world = World::new();
    let fifo = world.pinentry.answer_when_written(1);
    let unlock = unlock_in_background(&world);
    world.pinentry.wait_for_prompt(1);
    // A logout and a login to another account while the password is being typed.
    logout(&world);
    world.home.seed_vector_account(&vectors::argon2id());
    type_password(&fifo, &world.account.password);
    let out = unlock.join().unwrap();
    assert_error(&out, "not_logged_in");
    assert_eq!(out.status.code(), Some(3));
    let message = error_of(&out)["error"]["message"]
        .as_str()
        .unwrap()
        .to_owned();
    assert!(
        message.contains("the account changed while the prompt was open"),
        "{message}"
    );
    // The agent was never asked to unlock, whatever key it holds for the new account.
    assert_eq!(world.state(), "locked");
}

#[test]
fn an_unlock_against_a_held_lock_is_state_busy_after_the_prompt_and_hands_no_key() {
    let world = World::waiting(std::time::Duration::from_millis(300));
    world.pinentry.answer_always(&world.account.password);
    let guard = world.home.hold_lock();
    let config = world.pinentry.config_home();
    let out = tyr_stdin(
        &world.agent.sock(),
        world.home.path(),
        &["vault", "unlock", "--json"],
        &[("XDG_CONFIG_HOME", &config)],
        b"",
    );
    assert_error(&out, "state_busy");
    assert_eq!(out.status.code(), Some(18));
    // It asked first: the lock is taken after the prompt.
    assert_eq!(world.pinentry.runs(), 1);
    drop(guard);
    assert_eq!(world.state(), "locked");
}
