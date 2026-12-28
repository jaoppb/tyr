//! `tyr auth status`: one `account` request to the agent, no network. Synthetic values only
//! (`TM-LEAK-7`).

use std::fs;
use std::os::unix::fs::PermissionsExt;

use serde_json::json;

use crate::harness::{
    RealAgent, StateHome, assert_error, assert_valid, example, json_of, no_socket, scratch,
    tyr_state,
};

#[test]
fn before_the_first_login_it_is_logged_out_with_null_values() {
    let home = StateHome::new();
    let agent = RealAgent::start(&home);
    let out = tyr_state(&agent.sock(), home.path(), &["auth", "status", "--json"]);
    assert_eq!(out.status.code(), Some(0));
    let document = json_of(&out.stdout);
    assert_valid("auth_status", &document);
    assert_eq!(
        document,
        json!({"logged_in": false, "server": null, "email": null})
    );
    assert_eq!(out.stderr, [] as [u8; 0]);
}

#[test]
fn an_account_without_a_session_is_logged_out_with_its_values() {
    let home = StateHome::new();
    home.seed_account();
    let agent = RealAgent::start(&home);
    let out = tyr_state(&agent.sock(), home.path(), &["auth", "status", "--json"]);
    assert_eq!(out.status.code(), Some(0));
    let document = json_of(&out.stdout);
    assert_valid("auth_status", &document);
    assert_eq!(
        document,
        json!({"logged_in": false, "server": "https://vault.example.test", "email": "user@example.test"})
    );
}

#[test]
fn both_files_mean_logged_in_and_equal_the_example() {
    let home = StateHome::new();
    home.seed_logged_in();
    let agent = RealAgent::start(&home);
    let out = tyr_state(&agent.sock(), home.path(), &["auth", "status", "--json"]);
    assert_eq!(out.status.code(), Some(0));
    let document = json_of(&out.stdout);
    assert_valid("auth_status", &document);
    assert_eq!(document, example("auth-status"));
}

#[test]
fn the_human_forms() {
    let home = StateHome::new();
    // A supervisor looks for the profiles when it starts, so each look is at a new one.
    let run = |home: &StateHome| {
        let agent = RealAgent::start(home);
        let out = tyr_state(&agent.sock(), home.path(), &["auth", "status"]);
        assert_eq!(out.status.code(), Some(0));
        String::from_utf8(out.stdout).unwrap()
    };
    assert_eq!(run(&home), "not logged in\n");
    home.seed_account();
    assert_eq!(
        run(&home),
        "logged out; last account user@example.test on https://vault.example.test\n"
    );
    home.seed_logged_in();
    assert_eq!(
        run(&home),
        "logged in as user@example.test on https://vault.example.test\n"
    );
}

#[test]
fn without_an_agent_it_is_exit_11_and_an_unsafe_socket_location_warns() {
    let home = StateHome::new();
    home.seed_logged_in();
    let out = tyr_state(no_socket(), home.path(), &["auth", "status", "--json"]);
    assert_eq!(out.status.code(), Some(11));
    assert_error(&out, "agent_unavailable");
    let dir = scratch();
    fs::set_permissions(&dir, fs::Permissions::from_mode(0o755)).unwrap();
    let out = tyr_state(&dir.join("agent.sock"), home.path(), &["auth", "status"]);
    assert_eq!(out.status.code(), Some(11));
    let text = String::from_utf8(out.stderr).unwrap();
    assert!(
        text.starts_with("tyr: warning: not connecting to the agent: "),
        "{text}"
    );
    fs::remove_dir(dir).unwrap();
}

/// What an agent before the supervisor left in the state directory itself is moved to
/// `profiles/default/` when the supervisor starts (`local-state.md` section 8.1).
#[test]
fn the_state_of_the_old_place_is_moved_and_served() {
    let home = StateHome::new();
    home.seed_logged_in();
    let moved = ["account.json", "session.json"];
    for file in moved {
        fs::rename(home.default_dir().join(file), home.state_dir().join(file)).unwrap();
    }
    fs::remove_dir_all(home.state_dir().join("profiles")).unwrap();

    let agent = RealAgent::start(&home);
    let out = tyr_state(&agent.sock(), home.path(), &["auth", "status", "--json"]);
    assert_eq!(out.status.code(), Some(0), "{out:?}");
    assert_eq!(json_of(&out.stdout), example("auth-status"));
    for file in moved {
        assert!(!home.state_dir().join(file).exists(), "{file}");
        assert!(home.default_dir().join(file).exists(), "{file}");
    }
}
