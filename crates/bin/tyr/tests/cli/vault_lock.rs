//! `tyr vault lock` through the real binary, against the real agent in process and a scripted
//! fake one. It never reads the state directory. Synthetic values only (`TM-LEAK-7`).

use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::process::Output;

use crate::auth_login::vectors;
use crate::harness::{
    OnLock, RealAgent, StateHome, assert_error, assert_valid, error_of, example,
    fake_agent_locking, json_of, no_socket, scratch, tyr_state, tyr_stdin,
};

fn lock(agent: &RealAgent, home: &std::path::Path, args: &[&str]) -> Output {
    let mut full = vec!["vault", "lock"];
    full.extend(args);
    tyr_state(&agent.sock(), home, &full)
}

#[test]
fn the_contract_holds_and_a_second_lock_succeeds() {
    let account = vectors::pbkdf2();
    let home = StateHome::new();
    home.seed_vector_account(&account);
    let agent = RealAgent::start(&home);
    let unlock = tyr_stdin(
        &agent.sock(),
        home.path(),
        &["vault", "unlock", "--password-stdin"],
        &[],
        format!("{}\n", account.password).as_bytes(),
    );
    assert_eq!(unlock.status.code(), Some(0));

    let out = lock(&agent, home.path(), &["--json"]);
    assert_eq!(out.status.code(), Some(0));
    let document = json_of(&out.stdout);
    assert_valid("vault_lock", &document);
    assert_eq!(document, example("vault-lock"));

    let status = tyr_state(&agent.sock(), home.path(), &["vault", "status", "--json"]);
    assert_eq!(json_of(&status.stdout)["state"], "locked");

    let again = lock(&agent, home.path(), &[]);
    assert_eq!(again.status.code(), Some(0));
    assert_eq!(String::from_utf8(again.stdout).unwrap(), "locked\n");
}

#[test]
fn it_works_with_no_state_and_with_an_unsafe_one() {
    let home = StateHome::new();
    let agent = RealAgent::start(&home);
    let out = lock(&agent, home.path(), &["--json"]);
    assert_eq!(out.status.code(), Some(0));

    home.seed_logged_in();
    fs::set_permissions(home.state_dir(), fs::Permissions::from_mode(0o755)).unwrap();
    let out = lock(&agent, home.path(), &["--json"]);
    assert_eq!(out.status.code(), Some(0));
    fs::set_permissions(home.state_dir(), fs::Permissions::from_mode(0o700)).unwrap();
}

#[test]
fn no_agent_is_exit_11_and_another_protocol_is_exit_12() {
    let dir = scratch();
    let out = tyr_state(
        &dir.join("agent.sock"),
        no_socket(),
        &["vault", "lock", "--json"],
    );
    assert_eq!(out.status.code(), Some(11));
    assert_error(&out, "agent_unavailable");

    let agent = fake_agent_locking(&dir, 1, OnLock::Ok);
    let out = tyr_state(
        &dir.join("agent.sock"),
        no_socket(),
        &["vault", "lock", "--json"],
    );
    assert_eq!(out.status.code(), Some(12));
    assert_error(&out, "agent_version_mismatch");
    agent.join().unwrap();
    fs::remove_dir_all(dir).unwrap();
}

#[test]
fn an_unsafe_socket_directory_warns_and_is_exit_11() {
    let dir = scratch();
    fs::set_permissions(&dir, fs::Permissions::from_mode(0o755)).unwrap();
    let out = tyr_state(
        &dir.join("agent.sock"),
        no_socket(),
        &["vault", "lock", "--json"],
    );
    assert_eq!(out.status.code(), Some(11));
    let text = String::from_utf8(out.stderr.clone()).unwrap();
    assert_eq!(text.lines().count(), 2, "{text}");
    assert!(text.contains("not connecting to the agent"), "{text}");
    assert_eq!(error_of(&out)["error"]["code"], "agent_unavailable");
    fs::remove_dir(dir).unwrap();
}

#[test]
fn a_failed_lock_request_is_mapped() {
    for (on_lock, exit, code) in [
        (OnLock::Close, 11, "agent_unavailable"),
        (OnLock::Error("internal"), 1, "internal"),
    ] {
        let dir = scratch();
        let agent = fake_agent_locking(&dir, 2, on_lock);
        let out = tyr_state(
            &dir.join("agent.sock"),
            no_socket(),
            &["vault", "lock", "--json"],
        );
        assert_eq!(out.status.code(), Some(exit), "{on_lock:?}");
        assert_error(&out, code);
        agent.join().unwrap();
        fs::remove_dir_all(dir).unwrap();
    }
}
