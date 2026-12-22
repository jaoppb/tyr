//! An unsafe or unreadable state is exit 22 with its own `code` and fixed message, for every
//! command that reads it, and never shows a path or file content (`TM-LEAK-1`, `TM-LEAK-2`). Synthetic values only.

use std::fs;
use std::os::unix::fs::PermissionsExt;

use crate::harness::{
    REFRESH_SENTINEL, StateHome, assert_error, error_of, no_socket, tyr_state, tyr_state_env,
};

const UNSAFE: &str = "the tyr state directory or a file in it has unsafe ownership or permissions. Fix them, or remove the directory and log in again.";
const UNREADABLE: &str =
    "the tyr state is unreadable. Remove the state directory and log in again.";

const COMMANDS: [&[&str]; 2] = [&["auth", "status"], &["auth", "logout"]];

/// Every command that reads the cache, one or more per family. None needs an agent: the state is
/// read before the socket.
const CACHE_READERS: [&[&str]; 9] = [
    &["vault", "status"],
    &["item", "list"],
    &["item", "get", "name"],
    &["item", "totp", "name"],
    &["item", "create", "--name", "name"],
    &["folder", "list"],
    &["folder", "create", "name"],
    &["folder", "rename", "name", "other"],
    &["folder", "delete", "name"],
];

fn check(home: &StateHome, message: &str) {
    check_commands(home, &COMMANDS, message);
}

fn check_commands(home: &StateHome, commands: &[&[&str]], message: &str) {
    let code = if message == UNSAFE {
        "state_unsafe"
    } else {
        "state_unreadable"
    };
    for &command in commands {
        let human = tyr_state(no_socket(), home.path(), command);
        assert_eq!(human.status.code(), Some(22), "{command:?}");
        assert_eq!(human.stdout, [] as [u8; 0]);
        assert_eq!(
            String::from_utf8(human.stderr.clone()).unwrap(),
            format!("tyr: {message}\n"),
            "{command:?}"
        );

        let mut args = command.to_vec();
        args.push("--json");
        let json = tyr_state(no_socket(), home.path(), &args);
        assert_eq!(json.status.code(), Some(22), "{command:?}");
        assert_error(&json, code);
        assert_eq!(error_of(&json)["error"]["message"], message);

        for output in [&human, &json] {
            let text = String::from_utf8_lossy(&output.stderr);
            assert!(!text.contains(home.path().to_str().unwrap()), "{text}");
            assert!(!text.contains(REFRESH_SENTINEL), "{text}");
            assert!(!text.contains("user@example.test"), "{text}");
        }
    }
}

#[test]
fn an_unsafe_directory() {
    let home = StateHome::new();
    home.seed_logged_in();
    fs::set_permissions(home.state_dir(), fs::Permissions::from_mode(0o755)).unwrap();
    check(&home, UNSAFE);
    // Nothing was deleted, and the mode was not repaired.
    assert!(home.state_dir().join("session.json").exists());
    assert_eq!(
        fs::metadata(home.state_dir()).unwrap().permissions().mode() & 0o777,
        0o755
    );
}

#[test]
fn an_unsafe_file() {
    let home = StateHome::new();
    home.seed_logged_in();
    fs::set_permissions(
        home.state_dir().join("session.json"),
        fs::Permissions::from_mode(0o640),
    )
    .unwrap();
    check(&home, UNSAFE);
}

#[test]
fn a_symlinked_directory() {
    let home = StateHome::new();
    home.seed_logged_in();
    let real = home.path().join("real");
    fs::rename(home.state_dir(), &real).unwrap();
    std::os::unix::fs::symlink(&real, home.state_dir()).unwrap();
    check(&home, UNSAFE);
}

#[test]
fn unreadable_content() {
    for (name, content) in [
        ("session.json", "not json".to_owned()),
        ("session.json", r#"{"version":2}"#.to_owned()),
        ("account.json", "{".to_owned()),
    ] {
        let home = StateHome::new();
        home.seed_logged_in();
        let file = home.state_dir().join(name);
        fs::write(&file, content).unwrap();
        fs::set_permissions(&file, fs::Permissions::from_mode(0o600)).unwrap();
        check(&home, UNREADABLE);
        assert!(home.state_dir().join("session.json").exists());
    }
}

fn plant_cache(home: &StateHome, content: &str) {
    let file = home.state_dir().join("vault.json");
    fs::write(&file, content).unwrap();
    fs::set_permissions(&file, fs::Permissions::from_mode(0o600)).unwrap();
}

#[test]
fn a_cache_of_an_unknown_version_is_unreadable_for_every_reader() {
    for content in [
        r#"{"version":4}"#,
        r#"{"version":4,"synced_at":"2026-01-15T10:30:00Z","user_id":null,"folders":[],"ciphers":[]}"#,
    ] {
        let home = StateHome::new();
        home.seed_logged_in();
        plant_cache(&home, content);
        check_commands(&home, &CACHE_READERS, UNREADABLE);
        assert_eq!(
            fs::read_to_string(home.state_dir().join("vault.json")).unwrap(),
            content
        );
    }
}

#[test]
fn an_unsafe_cache_is_refused_by_every_reader() {
    let home = StateHome::new();
    home.seed_logged_in();
    plant_cache(&home, r#"{"version":3}"#);
    fs::set_permissions(
        home.state_dir().join("vault.json"),
        fs::Permissions::from_mode(0o644),
    )
    .unwrap();
    check_commands(&home, &CACHE_READERS, UNSAFE);
}

#[test]
fn a_session_without_an_account() {
    let home = StateHome::new();
    home.seed_logged_in();
    fs::remove_file(home.state_dir().join("account.json")).unwrap();
    check(&home, UNREADABLE);
}

#[test]
fn debug_logging_may_name_the_path_but_the_default_never_does() {
    let home = StateHome::new();
    home.seed_logged_in();
    fs::set_permissions(home.state_dir(), fs::Permissions::from_mode(0o755)).unwrap();
    let quiet = tyr_state(no_socket(), home.path(), &["auth", "status"]);
    assert!(!String::from_utf8_lossy(&quiet.stderr).contains(home.path().to_str().unwrap()));
    let loud = tyr_state_env(
        no_socket(),
        home.path(),
        &["auth", "status"],
        &[("TYR_LOG", "debug")],
    );
    assert_eq!(loud.status.code(), Some(22));
}
