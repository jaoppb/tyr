//! `tyr auth logout`: the order read state, connect, lock, delete. Synthetic values only
//! (`TM-LEAK-7`).

use std::fs;

use crate::harness::{
    LONG_LOCK_WAIT, OnLock, RealAgent, SHORT_LOCK_WAIT, StateHome, assert_error, assert_valid,
    example, fake_agent_locking, json_of, make_dir, no_socket, released_during, scratch, tyr_state,
    tyr_state_env, tyr_stdin,
};

fn session_exists(home: &StateHome) -> bool {
    home.state_dir().join("session.json").exists()
}

fn logout_json(sock: &std::path::Path, home: &StateHome) -> std::process::Output {
    tyr_state(sock, home.path(), &["auth", "logout", "--json"])
}

#[test]
fn not_logged_in_is_exit_3() {
    let home = StateHome::new();
    let out = logout_json(no_socket(), &home);
    assert_eq!(out.status.code(), Some(3));
    assert_error(&out, "not_logged_in");

    // An account without a session is logged out as well.
    home.seed_account();
    let out = logout_json(no_socket(), &home);
    assert_eq!(out.status.code(), Some(3));
    assert_error(&out, "not_logged_in");
}

#[test]
fn without_an_agent_it_succeeds_and_deletes_the_session() {
    let home = StateHome::new();
    home.seed_logged_in();
    let account = fs::read(home.state_dir().join("account.json")).unwrap();
    let out = logout_json(no_socket(), &home);
    assert_eq!(out.status.code(), Some(0));
    let document = json_of(&out.stdout);
    assert_valid("auth_logout", &document);
    assert_eq!(document, example("auth-logout"));
    assert_eq!(out.stderr, [] as [u8; 0]);
    assert!(!session_exists(&home));
    assert_eq!(
        fs::read(home.state_dir().join("account.json")).unwrap(),
        account
    );
}

#[test]
fn the_human_form_is_one_line() {
    let home = StateHome::new();
    home.seed_logged_in();
    let out = tyr_state(no_socket(), home.path(), &["auth", "logout"]);
    assert_eq!(out.status.code(), Some(0));
    assert_eq!(String::from_utf8(out.stdout).unwrap(), "logged out\n");
}

#[test]
fn an_agent_that_confirms_the_lock_is_told_to_lock_first() {
    let home = StateHome::new();
    home.seed_logged_in();
    let dir = scratch();
    let agent = fake_agent_locking(&dir, 1, OnLock::Ok);
    let out = logout_json(&dir.join("agent.sock"), &home);
    assert_eq!(out.status.code(), Some(0));
    assert_valid("auth_logout", &json_of(&out.stdout));
    assert!(!session_exists(&home));
    agent.join().unwrap();
    fs::remove_dir_all(dir).unwrap();
}

#[test]
fn another_protocol_version_is_exit_12_and_nothing_is_deleted() {
    let home = StateHome::new();
    home.seed_logged_in();
    let dir = scratch();
    let agent = fake_agent_locking(&dir, 2, OnLock::Ok);
    let out = logout_json(&dir.join("agent.sock"), &home);
    assert_eq!(out.status.code(), Some(12));
    assert_error(&out, "agent_version_mismatch");
    assert!(session_exists(&home));
    agent.join().unwrap();
    fs::remove_dir_all(dir).unwrap();
}

#[test]
fn a_lock_that_fails_keeps_the_session() {
    for (on_lock, code, exit) in [
        (OnLock::Close, "agent_unavailable", 11),
        (OnLock::Error("wrong_password"), "wrong_password", 5),
        (OnLock::Error("unsupported"), "unsupported", 1),
        (OnLock::Error("internal"), "internal", 1),
        (OnLock::Error("locked"), "internal", 1),
    ] {
        let home = StateHome::new();
        home.seed_logged_in();
        let dir = scratch();
        let agent = fake_agent_locking(&dir, 1, on_lock);
        let out = logout_json(&dir.join("agent.sock"), &home);
        assert_eq!(out.status.code(), Some(exit), "{on_lock:?}");
        assert_error(&out, code);
        assert!(session_exists(&home), "{on_lock:?}");
        agent.join().unwrap();
        fs::remove_dir_all(dir).unwrap();
    }
}

#[test]
fn after_logout_status_keeps_the_server_and_email() {
    let home = StateHome::new();
    home.seed_logged_in();
    let account = fs::read(home.state_dir().join("account.json")).unwrap();
    assert_eq!(logout_json(no_socket(), &home).status.code(), Some(0));
    let out = tyr_state(no_socket(), home.path(), &["auth", "status", "--json"]);
    assert_eq!(out.status.code(), Some(0));
    let document = json_of(&out.stdout);
    assert_valid("auth_status", &document);
    assert_eq!(
        document,
        serde_json::json!({"logged_in": false, "server": "https://vault.example.test", "email": "user@example.test"})
    );
    assert_eq!(
        fs::read(home.state_dir().join("account.json")).unwrap(),
        account
    );
    // A second logout is exit 3.
    assert_eq!(logout_json(no_socket(), &home).status.code(), Some(3));
}

#[test]
fn an_unsafe_socket_location_warns_and_continues_without_locking() {
    use std::os::unix::fs::PermissionsExt;
    let home = StateHome::new();
    home.seed_logged_in();
    let dir = scratch();
    fs::set_permissions(&dir, fs::Permissions::from_mode(0o755)).unwrap();
    let out = tyr_state(&dir.join("agent.sock"), home.path(), &["auth", "logout"]);
    assert_eq!(out.status.code(), Some(0));
    let line = String::from_utf8(out.stderr).unwrap();
    assert!(
        line.starts_with("tyr: warning: not connecting to the agent: "),
        "{line}"
    );
    assert!(!session_exists(&home));
    fs::remove_dir(dir).unwrap();
}

/// A cache and a leftover temporary file, as a sync and a killed sync leave them.
fn plant_cache(home: &StateHome) {
    fs::write(home.state_dir().join("vault.json"), b"{}").unwrap();
    fs::write(home.state_dir().join(".vault.json.tmp.4242"), b"{}").unwrap();
}

#[test]
fn logout_deletes_the_cache_and_its_leftovers_and_keeps_the_account() {
    for json in [false, true] {
        let home = StateHome::new();
        home.seed_logged_in();
        plant_cache(&home);
        let account = fs::read(home.state_dir().join("account.json")).unwrap();
        let args: &[&str] = if json {
            &["auth", "logout", "--json"]
        } else {
            &["auth", "logout"]
        };
        let out = tyr_state(no_socket(), home.path(), args);
        assert_eq!(out.status.code(), Some(0));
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
}

#[test]
fn logout_without_a_cache_still_succeeds() {
    let home = StateHome::new();
    home.seed_logged_in();
    assert_eq!(logout_json(no_socket(), &home).status.code(), Some(0));
}

#[test]
fn a_lock_that_fails_keeps_the_cache_and_the_session_and_the_account() {
    let home = StateHome::new();
    home.seed_logged_in();
    plant_cache(&home);
    let account = fs::read(home.state_dir().join("account.json")).unwrap();
    let dir = scratch();
    let agent = fake_agent_locking(&dir, 1, OnLock::Error("internal"));
    let out = logout_json(&dir.join("agent.sock"), &home);
    assert_eq!(out.status.code(), Some(1));
    assert_error(&out, "internal");
    assert!(session_exists(&home));
    assert!(home.state_dir().join("vault.json").exists());
    assert!(home.state_dir().join(".vault.json.tmp.4242").exists());
    assert_eq!(
        fs::read(home.state_dir().join("account.json")).unwrap(),
        account
    );
    agent.join().unwrap();
    fs::remove_dir_all(dir).unwrap();
}

#[test]
fn a_cache_that_cannot_be_deleted_keeps_the_session_so_logout_can_run_again() {
    let home = StateHome::new();
    home.seed_logged_in();
    // A directory the cache's name cannot be unlinked from.
    let cache = home.state_dir().join("vault.json");
    make_dir(&cache);
    fs::write(cache.join("keep"), b"x").unwrap();
    let out = logout_json(no_socket(), &home);
    assert_eq!(out.status.code(), Some(1));
    assert_error(&out, "internal");
    assert!(session_exists(&home));
    // Once the obstacle is gone, the logout goes through.
    fs::remove_dir_all(&cache).unwrap();
    assert_eq!(logout_json(no_socket(), &home).status.code(), Some(0));
    assert!(!session_exists(&home));
}

fn logout_env(home: &StateHome, env: &[(&str, &str)]) -> std::process::Output {
    tyr_state_env(no_socket(), home.path(), &["auth", "logout", "--json"], env)
}

#[test]
fn a_logout_against_a_held_lock_is_state_busy_and_deletes_nothing() {
    let home = StateHome::new();
    home.seed_logged_in();
    plant_cache(&home);
    let guard = home.hold_lock();
    let out = logout_env(&home, &SHORT_LOCK_WAIT);
    assert_eq!(out.status.code(), Some(18));
    assert_error(&out, "state_busy");
    assert!(session_exists(&home));
    assert!(home.state_dir().join("vault.json").exists());
    assert!(home.state_dir().join("account.json").exists());
    drop(guard);
    // The same command, unchanged, now succeeds.
    assert_eq!(logout_env(&home, &SHORT_LOCK_WAIT).status.code(), Some(0));
}

#[test]
fn a_logout_waits_for_a_holder_and_then_leaves_no_cache_and_no_session() {
    let home = StateHome::new();
    home.seed_logged_in();
    plant_cache(&home);
    let guard = home.hold_lock();
    let path = home.path().to_owned();
    let out = released_during(guard, move || {
        tyr_state_env(
            no_socket(),
            &path,
            &["auth", "logout", "--json"],
            &LONG_LOCK_WAIT,
        )
    });
    assert_eq!(out.status.code(), Some(0));
    assert!(!session_exists(&home));
    assert!(!home.state_dir().join("vault.json").exists());
}

#[test]
fn a_logout_that_waited_behind_another_is_not_logged_in() {
    let home = StateHome::new();
    home.seed_logged_in();
    let guard = home.hold_lock();
    let path = home.path().to_owned();
    let waiting = std::thread::spawn(move || {
        tyr_state_env(
            no_socket(),
            &path,
            &["auth", "logout", "--json"],
            &LONG_LOCK_WAIT,
        )
    });
    std::thread::sleep(std::time::Duration::from_millis(400));
    fs::remove_file(home.state_dir().join("session.json")).unwrap();
    drop(guard);
    let out = waiting.join().unwrap();
    assert_error(&out, "not_logged_in");
}

#[test]
fn a_logout_that_waited_leaves_the_real_agent_locked() {
    let account = crate::auth_login::vectors::pbkdf2();
    let home = StateHome::new();
    home.seed_vector_account(&account);
    let agent = RealAgent::start();
    let sock = agent.sock();
    let unlocked = tyr_stdin(
        &sock,
        home.path(),
        &["vault", "unlock", "--password-stdin"],
        &[],
        format!("{}\n", account.password).as_bytes(),
    );
    assert_eq!(unlocked.status.code(), Some(0));
    let guard = home.hold_lock();
    let path = home.path().to_owned();
    let sock_for_logout = sock.clone();
    let out = released_during(guard, move || {
        tyr_state_env(
            &sock_for_logout,
            &path,
            &["auth", "logout", "--json"],
            &LONG_LOCK_WAIT,
        )
    });
    assert_eq!(out.status.code(), Some(0));
    assert!(!session_exists(&home));
    let status = tyr_state(&sock, home.path(), &["vault", "status", "--json"]);
    assert_eq!(json_of(&status.stdout)["state"], "locked");
}
