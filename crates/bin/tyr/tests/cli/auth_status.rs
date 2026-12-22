//! `tyr auth status`: local state only, no agent and no network. Synthetic values only
//! (`TM-LEAK-7`).

use std::fs;
use std::os::unix::fs::PermissionsExt;

use serde_json::json;

use crate::harness::{
    StateHome, assert_error, assert_valid, example, json_of, no_socket, scratch, tyr_state,
};

#[test]
fn before_the_first_login_it_is_logged_out_with_null_values() {
    let home = StateHome::new();
    let out = tyr_state(no_socket(), home.path(), &["auth", "status", "--json"]);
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
    let out = tyr_state(no_socket(), home.path(), &["auth", "status", "--json"]);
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
    let out = tyr_state(no_socket(), home.path(), &["auth", "status", "--json"]);
    assert_eq!(out.status.code(), Some(0));
    let document = json_of(&out.stdout);
    assert_valid("auth_status", &document);
    assert_eq!(document, example("auth-status"));
}

#[test]
fn the_human_forms() {
    let home = StateHome::new();
    let run = |home: &StateHome| {
        let out = tyr_state(no_socket(), home.path(), &["auth", "status"]);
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
fn it_never_needs_the_agent_and_prints_no_warning() {
    // The socket directory is unsafe, which `vault status` would warn about; `auth status` does
    // not look at the agent at all.
    let home = StateHome::new();
    home.seed_logged_in();
    let dir = scratch();
    fs::set_permissions(&dir, fs::Permissions::from_mode(0o755)).unwrap();
    let out = tyr_state(&dir.join("agent.sock"), home.path(), &["auth", "status"]);
    assert_eq!(out.status.code(), Some(0));
    assert_eq!(out.stderr, [] as [u8; 0]);
    fs::remove_dir(dir).unwrap();
}

#[test]
fn no_usable_state_directory_is_unreadable() {
    for (xdg, home) in [("", None), ("relative", None), ("", Some("relative"))] {
        let mut command = std::process::Command::new(env!("CARGO_BIN_EXE_tyr"));
        command
            .args(["auth", "status", "--json"])
            .env_remove("TYR_LOG")
            .env("XDG_CONFIG_HOME", "/nonexistent/config-home")
            .env("XDG_STATE_HOME", xdg);
        if let Some(home) = home {
            command.env("HOME", home);
        } else {
            command.env_remove("HOME");
        }
        let out = command.output().unwrap();
        assert_eq!(out.status.code(), Some(22), "{xdg:?} {home:?}");
        assert_error(&out, "state_unreadable");
        assert_eq!(
            json_of(out.stderr.split(|b| *b == b'\n').next().unwrap())["error"]["message"],
            "the tyr state is unreadable. Remove the state directory and log in again."
        );
    }
}
