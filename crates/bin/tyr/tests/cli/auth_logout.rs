//! `tyr auth logout`: one `sign-out` request to the agent, which drops the key, takes the state
//! lock, deletes the cache and deletes the session last (`local-state.md` sections 6 and 10).
//! Synthetic values only (`TM-LEAK-7`).

use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::process::Output;
use std::time::Duration;

use tyr_vault::SnapshotStore;
use tyr_vault_domain::{Snapshot, SyncTime};

use crate::harness::{
    OnLock, RealAgent, StateHome, assert_error, assert_valid, example, fake_agent_locking, json_of,
    make_dir, no_socket, released_during, scratch, tyr_state, tyr_stdin,
};

const SHORT: Duration = Duration::from_millis(300);

fn session_exists(home: &StateHome) -> bool {
    home.state_dir().join("session.json").exists()
}

fn logout_json(sock: &std::path::Path, home: &StateHome) -> Output {
    tyr_state(sock, home.path(), &["auth", "logout", "--json"])
}

fn unlock(sock: &std::path::Path, home: &StateHome, password: &str) {
    let out = tyr_stdin(
        sock,
        home.path(),
        &["vault", "unlock", "--password-stdin"],
        &[],
        format!("{password}\n").as_bytes(),
    );
    assert_eq!(out.status.code(), Some(0));
}

fn state_of(sock: &std::path::Path, home: &StateHome) -> String {
    let status = tyr_state(sock, home.path(), &["vault", "status", "--json"]);
    json_of(&status.stdout)["state"]
        .as_str()
        .unwrap()
        .to_owned()
}

#[test]
fn not_logged_in_is_exit_3() {
    let home = StateHome::new();
    let agent = RealAgent::start(&home);
    let out = logout_json(&agent.sock(), &home);
    assert_eq!(out.status.code(), Some(3));
    assert_error(&out, "not_logged_in");

    // An account without a session is logged out as well.
    home.seed_account();
    let out = logout_json(&agent.sock(), &home);
    assert_eq!(out.status.code(), Some(3));
    assert_error(&out, "not_logged_in");
}

#[test]
fn without_an_agent_it_is_exit_11_and_nothing_is_deleted() {
    let home = StateHome::new();
    home.seed_logged_in();
    let out = logout_json(no_socket(), &home);
    assert_eq!(out.status.code(), Some(11));
    assert_error(&out, "agent_unavailable");
    assert!(session_exists(&home));
}

#[test]
fn an_unsafe_socket_location_warns_and_is_exit_11() {
    let home = StateHome::new();
    home.seed_logged_in();
    let dir = scratch();
    fs::set_permissions(&dir, fs::Permissions::from_mode(0o755)).unwrap();
    let out = tyr_state(&dir.join("agent.sock"), home.path(), &["auth", "logout"]);
    assert_eq!(out.status.code(), Some(11));
    let text = String::from_utf8(out.stderr).unwrap();
    assert!(
        text.starts_with("tyr: warning: not connecting to the agent: "),
        "{text}"
    );
    assert!(session_exists(&home));
    fs::remove_dir(dir).unwrap();
}

#[test]
fn it_deletes_the_session_and_keeps_the_account_and_the_human_form_is_one_line() {
    for json in [false, true] {
        let home = StateHome::new();
        home.seed_logged_in();
        let account = fs::read(home.state_dir().join("account.json")).unwrap();
        let agent = RealAgent::start(&home);
        let args: &[&str] = if json {
            &["auth", "logout", "--json"]
        } else {
            &["auth", "logout"]
        };
        let out = tyr_state(&agent.sock(), home.path(), args);
        assert_eq!(out.status.code(), Some(0));
        assert_eq!(out.stderr, [] as [u8; 0]);
        if json {
            let document = json_of(&out.stdout);
            assert_valid("auth_logout", &document);
            assert_eq!(document, example("auth-logout"));
        } else {
            assert_eq!(String::from_utf8(out.stdout).unwrap(), "logged out\n");
        }
        assert!(!session_exists(&home));
        assert_eq!(
            fs::read(home.state_dir().join("account.json")).unwrap(),
            account
        );
    }
}

#[test]
fn after_logout_status_keeps_the_server_and_email_and_a_second_one_is_exit_3() {
    let home = StateHome::new();
    home.seed_logged_in();
    let agent = RealAgent::start(&home);
    assert_eq!(logout_json(&agent.sock(), &home).status.code(), Some(0));
    let out = tyr_state(&agent.sock(), home.path(), &["auth", "status", "--json"]);
    assert_eq!(out.status.code(), Some(0));
    let document = json_of(&out.stdout);
    assert_valid("auth_status", &document);
    assert_eq!(
        document,
        serde_json::json!({"logged_in": false, "server": "https://vault.example.test", "email": "user@example.test"})
    );
    assert_eq!(logout_json(&agent.sock(), &home).status.code(), Some(3));
}

#[test]
fn another_protocol_version_is_exit_12_and_nothing_is_deleted() {
    let home = StateHome::new();
    home.seed_logged_in();
    let dir = scratch();
    let agent = fake_agent_locking(&dir, 1, OnLock::Ok);
    let out = logout_json(&dir.join("agent.sock"), &home);
    assert_eq!(out.status.code(), Some(12));
    assert_error(&out, "agent_version_mismatch");
    assert!(session_exists(&home));
    agent.join().unwrap();
    fs::remove_dir_all(dir).unwrap();
}

#[test]
fn a_refused_or_broken_sign_out_maps_to_its_exit() {
    for (on_sign_out, code, exit) in [
        (OnLock::Close, "agent_unavailable", 11),
        (OnLock::Error("internal"), "internal", 1),
        (OnLock::Error("unsupported"), "agent_version_mismatch", 12),
        (OnLock::Error("state_busy"), "state_busy", 18),
        (OnLock::Error("state_unsafe"), "state_unsafe", 22),
    ] {
        let home = StateHome::new();
        let dir = scratch();
        let agent = fake_agent_locking(&dir, 2, on_sign_out);
        let out = logout_json(&dir.join("agent.sock"), &home);
        assert_eq!(out.status.code(), Some(exit), "{on_sign_out:?}");
        assert_error(&out, code);
        agent.join().unwrap();
        fs::remove_dir_all(dir).unwrap();
    }
}

/// A cache and a leftover temporary file, as a sync and a killed sync leave them.
fn plant_cache(home: &StateHome) {
    fs::write(home.state_dir().join("vault.json"), b"{}").unwrap();
    fs::write(home.state_dir().join(".vault.json.tmp.4242"), b"{}").unwrap();
}

#[test]
fn logout_deletes_the_cache_and_its_leftovers_and_keeps_the_account() {
    let home = StateHome::new();
    home.seed_logged_in();
    plant_cache(&home);
    let account = fs::read(home.state_dir().join("account.json")).unwrap();
    let agent = RealAgent::start(&home);
    assert_eq!(logout_json(&agent.sock(), &home).status.code(), Some(0));
    let mut names: Vec<String> = fs::read_dir(home.state_dir())
        .unwrap()
        .map(|entry| entry.unwrap().file_name().into_string().unwrap())
        .collect();
    names.sort();
    // `lock` is the empty state lock file: created on first use, never deleted.
    assert_eq!(names, ["account.json", "lock"]);
    assert_eq!(
        fs::read(home.state_dir().join("account.json")).unwrap(),
        account
    );
}

#[test]
fn a_cache_that_cannot_be_deleted_keeps_the_session_and_holds_no_key() {
    let account = crate::auth_login::vectors::pbkdf2();
    let home = StateHome::new();
    home.seed_vector_account(&account);
    let agent = RealAgent::start(&home);
    unlock(&agent.sock(), &home, &account.password);
    // A directory the cache's name cannot be unlinked from.
    let cache = home.state_dir().join("vault.json");
    make_dir(&cache);
    fs::write(cache.join("keep"), b"x").unwrap();
    let out = logout_json(&agent.sock(), &home);
    assert_eq!(out.status.code(), Some(1));
    assert_error(&out, "internal");
    assert!(session_exists(&home));
    // Once the obstacle is gone, the logout goes through.
    fs::remove_dir_all(&cache).unwrap();
    assert_eq!(state_of(&agent.sock(), &home), "locked");
    assert_eq!(logout_json(&agent.sock(), &home).status.code(), Some(0));
    assert!(!session_exists(&home));
}

/// `local-state.md` section 10.1, which holds until #196: the key goes at once, then the wait for
/// the state lock.
#[test]
fn a_logout_against_a_held_lock_is_state_busy_with_the_key_gone_and_nothing_deleted() {
    let account = crate::auth_login::vectors::pbkdf2();
    let home = StateHome::new();
    home.seed_vector_account(&account);
    home.store()
        .save(&Snapshot {
            synced_at: SyncTime::parse("2026-01-15T10:30:00Z").unwrap(),
            user_id: None,
            folders: Vec::new(),
            ciphers: Vec::new(),
        })
        .unwrap();
    let agent = RealAgent::start_waiting(&home, SHORT);
    unlock(&agent.sock(), &home, &account.password);
    let guard = home.hold_lock();
    let out = logout_json(&agent.sock(), &home);
    assert_eq!(out.status.code(), Some(18));
    assert_error(&out, "state_busy");
    assert_eq!(state_of(&agent.sock(), &home), "locked");
    assert!(session_exists(&home));
    assert!(home.state_dir().join("vault.json").exists());
    drop(guard);
    // The same command, unchanged, now succeeds.
    assert_eq!(logout_json(&agent.sock(), &home).status.code(), Some(0));
}

#[test]
fn a_logout_waits_for_a_holder_and_then_leaves_no_cache_and_no_session() {
    let home = StateHome::new();
    home.seed_logged_in();
    plant_cache(&home);
    let agent = RealAgent::start(&home);
    let guard = home.hold_lock();
    let (path, sock) = (home.path().to_owned(), agent.sock());
    let out = released_during(guard, move || {
        tyr_state(&sock, &path, &["auth", "logout", "--json"])
    });
    assert_eq!(out.status.code(), Some(0));
    assert!(!session_exists(&home));
    assert!(!home.state_dir().join("vault.json").exists());
}

#[test]
fn a_logout_that_waited_behind_another_is_not_logged_in() {
    let home = StateHome::new();
    home.seed_logged_in();
    let agent = RealAgent::start(&home);
    let guard = home.hold_lock();
    let (path, sock) = (home.path().to_owned(), agent.sock());
    let waiting =
        std::thread::spawn(move || tyr_state(&sock, &path, &["auth", "logout", "--json"]));
    std::thread::sleep(Duration::from_millis(400));
    fs::remove_file(home.state_dir().join("session.json")).unwrap();
    drop(guard);
    let out = waiting.join().unwrap();
    assert_error(&out, "not_logged_in");
}
