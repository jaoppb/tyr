//! `tyr vault unlock` through the real binary, against the real agent in process and a scripted
//! fake one. The accounts are the two of `vectors.json`. Every test passes `--password-stdin` or
//! `--no-prompt`, so `/dev/tty` is never opened. Synthetic values only (`TM-LEAK-7`).

use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::process::Output;
use std::sync::atomic::Ordering;

use crate::auth_login::vectors::{self, Account};
use crate::harness::{
    OnUnlock, RealAgent, StateHome, assert_error, assert_valid, error_of, example, fake_agent,
    fake_agent_unlocking, json_of, scratch, tyr_stdin,
};

struct World {
    agent: RealAgent,
    home: StateHome,
    account: Account,
}

impl World {
    fn new(account: Account) -> Self {
        let home = StateHome::new();
        home.seed_vector_account(&account);
        Self {
            agent: RealAgent::start(&home),
            home,
            account,
        }
    }

    fn run(&self, args: &[&str], stdin: &str) -> Output {
        tyr_stdin(
            &self.agent.sock(),
            self.home.path(),
            args,
            &[],
            stdin.as_bytes(),
        )
    }

    fn unlock(&self, password: &str) -> Output {
        self.run(
            &["vault", "unlock", "--password-stdin", "--json"],
            &format!("{password}\n"),
        )
    }

    fn state(&self) -> String {
        let out = self.run(&["vault", "status", "--json"], "");
        assert_eq!(out.status.code(), Some(0));
        json_of(&out.stdout)["state"].as_str().unwrap().to_owned()
    }
}

fn accounts() -> [Account; 2] {
    [vectors::pbkdf2(), vectors::argon2id()]
}

#[test]
fn the_contract_holds_for_both_accounts() {
    for account in accounts() {
        let world = World::new(account);
        let out = world.unlock(&world.account.password);
        assert_eq!(out.status.code(), Some(0), "{}", world.account.suffix);
        assert_eq!(out.stderr, [] as [u8; 0]);
        let document = json_of(&out.stdout);
        assert_valid("vault_unlock", &document);
        assert_eq!(document, example("vault-unlock"));
        assert_eq!(world.state(), "unlocked");
    }
}

#[test]
fn the_human_output_is_one_word() {
    let world = World::new(vectors::pbkdf2());
    let out = world.run(
        &["vault", "unlock", "--password-stdin"],
        &format!("{}\n", world.account.password),
    );
    assert_eq!(out.status.code(), Some(0));
    assert_eq!(String::from_utf8(out.stdout).unwrap(), "unlocked\n");
}

#[test]
fn a_wrong_password_is_exit_5_and_the_agent_stays_locked() {
    let world = World::new(vectors::pbkdf2());
    let out = world.unlock("not the password");
    assert_eq!(out.status.code(), Some(5));
    assert_error(&out, "wrong_password");
    assert_eq!(world.state(), "locked");
}

#[test]
fn an_already_unlocked_agent_still_asks_and_keeps_the_old_key_on_a_wrong_password() {
    let world = World::new(vectors::pbkdf2());
    assert_eq!(world.unlock(&world.account.password).status.code(), Some(0));
    assert_eq!(world.unlock(&world.account.password).status.code(), Some(0));
    let out = world.unlock("not the password");
    assert_eq!(out.status.code(), Some(5));
    assert_error(&out, "wrong_password");
    assert_eq!(world.state(), "unlocked");
}

#[test]
fn an_empty_first_line_is_sent_and_is_a_wrong_password() {
    let world = World::new(vectors::pbkdf2());
    let out = world.run(&["vault", "unlock", "--password-stdin", "--json"], "\n");
    assert_eq!(out.status.code(), Some(5));
    assert_error(&out, "wrong_password");
}

#[test]
fn not_logged_in_is_exit_3_before_any_password_is_read() {
    let home = StateHome::new();
    let agent = RealAgent::start(&home);
    let unlock = || {
        tyr_stdin(
            &agent.sock(),
            home.path(),
            &["vault", "unlock", "--password-stdin", "--json"],
            &[],
            b"",
        )
    };
    let out = unlock();
    assert_eq!(out.status.code(), Some(3));
    assert_error(&out, "not_logged_in");

    // An account without a session is not logged in either.
    home.seed_account();
    let out = unlock();
    assert_eq!(out.status.code(), Some(3));
    assert_error(&out, "not_logged_in");
}

#[test]
fn a_session_without_an_account_is_not_logged_in_before_any_password_is_read() {
    let home = StateHome::new();
    home.seed_logged_in();
    fs::remove_file(home.default_dir().join("account.json")).unwrap();
    let agent = RealAgent::start(&home);
    let out = tyr_stdin(
        &agent.sock(),
        home.path(),
        &["vault", "unlock", "--password-stdin", "--json"],
        &[],
        b"",
    );
    assert_eq!(out.status.code(), Some(3));
    assert_error(&out, "not_logged_in");
}

#[test]
fn no_agent_is_exit_11_and_another_protocol_is_exit_12() {
    let home = StateHome::new();
    home.seed_logged_in();
    let dir = scratch();
    let args = ["vault", "unlock", "--password-stdin", "--json"];
    let out = tyr_stdin(&dir.join("agent.sock"), home.path(), &args, &[], b"x\n");
    assert_eq!(out.status.code(), Some(11));
    assert_error(&out, "agent_unavailable");

    let agent = fake_agent(&dir, 1);
    let out = tyr_stdin(&dir.join("agent.sock"), home.path(), &args, &[], b"x\n");
    assert_eq!(out.status.code(), Some(12));
    assert_error(&out, "agent_version_mismatch");
    agent.join().unwrap();
    fs::remove_dir_all(dir).unwrap();
}

#[test]
fn an_unsafe_socket_directory_warns_and_is_exit_11() {
    let home = StateHome::new();
    home.seed_logged_in();
    let dir = scratch();
    fs::set_permissions(&dir, fs::Permissions::from_mode(0o755)).unwrap();
    let out = tyr_stdin(
        &dir.join("agent.sock"),
        home.path(),
        &["vault", "unlock", "--password-stdin", "--json"],
        &[],
        b"x\n",
    );
    assert_eq!(out.status.code(), Some(11));
    let lines: Vec<_> = String::from_utf8(out.stderr.clone())
        .unwrap()
        .lines()
        .map(str::to_owned)
        .collect();
    assert_eq!(lines.len(), 2, "{lines:?}");
    assert!(
        lines[0].contains("not connecting to the agent") && lines[0].contains("warning"),
        "{lines:?}"
    );
    assert_eq!(error_of(&out)["error"]["code"], "agent_unavailable");
    fs::remove_dir(dir).unwrap();
}

#[test]
fn input_that_cannot_be_read_sends_no_unlock() {
    let home = StateHome::new();
    home.seed_logged_in();
    let long = format!("{}\n", "a".repeat(70_000));
    let cases: [(&[&str], &[u8], i32, &str); 3] = [
        (
            &["--no-prompt", "vault", "unlock", "--json"],
            b"",
            10,
            "prompt_required",
        ),
        (
            &["vault", "unlock", "--password-stdin", "--json"],
            b"",
            10,
            "prompt_required",
        ),
        (
            &["vault", "unlock", "--password-stdin", "--json"],
            long.as_bytes(),
            2,
            "usage",
        ),
    ];
    for (args, stdin, exit, code) in cases {
        let dir = scratch();
        let (agent, seen) = fake_agent_unlocking(&dir, OnUnlock::Ok);
        let out = tyr_stdin(&dir.join("agent.sock"), home.path(), args, &[], stdin);
        assert_eq!(out.status.code(), Some(exit), "{args:?}");
        assert_error(&out, code);
        assert_eq!(seen.load(Ordering::SeqCst), 0, "{args:?}");
        drop(out);
        agent.join().unwrap();
        fs::remove_dir_all(dir).unwrap();
    }
}

#[test]
fn the_agents_errors_are_mapped() {
    let home = StateHome::new();
    home.seed_logged_in();
    let cases = [
        (OnUnlock::Error("unsupported"), 1, "unsupported"),
        (OnUnlock::Error("invalid_request"), 1, "internal"),
        (OnUnlock::Error("internal"), 1, "internal"),
        (OnUnlock::Error("locked"), 4, "vault_locked"),
        (OnUnlock::Close, 11, "agent_unavailable"),
    ];
    for (on_unlock, exit, code) in cases {
        let dir = scratch();
        let (agent, seen) = fake_agent_unlocking(&dir, on_unlock);
        let out = tyr_stdin(
            &dir.join("agent.sock"),
            home.path(),
            &["vault", "unlock", "--password-stdin", "--json"],
            &[],
            b"x\n",
        );
        assert_eq!(out.status.code(), Some(exit), "{on_unlock:?}");
        assert_error(&out, code);
        assert_eq!(seen.load(Ordering::SeqCst), 1);
        agent.join().unwrap();
        fs::remove_dir_all(dir).unwrap();
    }
}

#[test]
fn an_unsafe_state_directory_and_a_corrupt_session_are_exit_22() {
    let home = StateHome::new();
    home.seed_logged_in();
    fs::write(home.default_dir().join("session.json"), "{").unwrap();
    fs::set_permissions(
        home.default_dir().join("session.json"),
        fs::Permissions::from_mode(0o600),
    )
    .unwrap();
    let args = ["vault", "unlock", "--password-stdin", "--json"];
    let agent = RealAgent::start(&home);
    let out = tyr_stdin(&agent.sock(), home.path(), &args, &[], b"x\n");
    assert_eq!(out.status.code(), Some(22));
    assert_error(&out, "state_unreadable");

    let home = StateHome::new();
    home.seed_logged_in();
    fs::set_permissions(home.state_dir(), fs::Permissions::from_mode(0o755)).unwrap();
    let agent = RealAgent::start(&home);
    let out = tyr_stdin(&agent.sock(), home.path(), &args, &[], b"x\n");
    assert_eq!(out.status.code(), Some(22));
    assert_error(&out, "state_unsafe");
    fs::set_permissions(home.state_dir(), fs::Permissions::from_mode(0o700)).unwrap();
}

#[test]
fn the_state_files_are_byte_identical_after_an_unlock() {
    let world = World::new(vectors::pbkdf2());
    let read = || {
        (
            fs::read(world.home.default_dir().join("account.json")).unwrap(),
            fs::read(world.home.default_dir().join("session.json")).unwrap(),
        )
    };
    let before = read();
    assert_eq!(world.unlock(&world.account.password).status.code(), Some(0));
    assert_eq!(read(), before);
}
