//! `tyr vault status`: one `status` request to the agent. Its output and exit code do not depend
//! on `--no-prompt`.

use std::fs;
use std::os::unix::fs::PermissionsExt;

use serde_json::{Value, json};

// arch-lint: allow(allow-dep) reason="test-only edges; tyr-cli is kept clear of them by the cargo tree gate"
use tyr_vault::SnapshotStore;
// arch-lint: allow(allow-dep) reason="test-only edges; tyr-cli is kept clear of them by the cargo tree gate"
use tyr_vault_domain::Snapshot;
// arch-lint: allow(allow-dep) reason="test-only edges; tyr-cli is kept clear of them by the cargo tree gate"
use tyr_vault_domain::SyncTime;

use crate::auth_login::vectors;
use crate::harness::{
    RealAgent, StateHome, assert_error, assert_valid, error_of, example, fake_agent,
    fake_agent_answering, json_of, scratch, status_ok, tyr, tyr_state, tyr_stdin,
};

#[test]
fn an_absent_agent_is_exit_11_with_empty_stdout() {
    let dir = scratch();
    for args in [&["vault", "status"][..], &["vault", "status", "--json"]] {
        let out = tyr(&dir.join("agent.sock"), args);
        assert_eq!(out.status.code(), Some(11));
        assert_eq!(out.stdout, [] as [u8; 0]);
    }
    fs::remove_dir(dir).unwrap();
}

#[test]
fn another_protocol_is_exit_12_and_only_hello_was_sent() {
    let dir = scratch();
    let agent = fake_agent(&dir, 1);
    let out = tyr(&dir.join("agent.sock"), &["vault", "status", "--json"]);
    assert_eq!(out.status.code(), Some(12));
    assert_eq!(out.stdout, [] as [u8; 0]);
    assert_error(&out, "agent_version_mismatch");
    agent.join().unwrap();
    fs::remove_dir_all(dir).unwrap();
}

#[test]
fn a_scripted_answer_is_printed_as_the_example() {
    let dir = scratch();
    let mut ok = example("vault-status");
    ok["logged_in"] = json!(true);
    ok["stamp"] = json!("c3RhbXA");
    let agent = fake_agent_answering(&dir, ok);
    let out = tyr(&dir.join("agent.sock"), &["vault", "status", "--json"]);
    assert_eq!(out.status.code(), Some(0));
    assert_eq!(json_of(&out.stdout), example("vault-status"));
    assert_valid("vault_status", &json_of(&out.stdout));
    agent.join().unwrap();
    fs::remove_dir_all(dir).unwrap();
}

#[test]
fn human_output_is_key_value_lines() {
    let dir = scratch();
    let agent = fake_agent_answering(&dir, status_ok("locked"));
    let out = tyr(&dir.join("agent.sock"), &["vault", "status"]);
    assert_eq!(
        String::from_utf8(out.stdout).unwrap(),
        "profile: default\nstate: locked\nidle timeout: 15m\nlast sync: never\nbackground sync: off\nnotifications: off\n"
    );
    agent.join().unwrap();
    fs::remove_dir_all(dir).unwrap();
}

#[test]
fn an_unsafe_directory_warns_and_is_exit_11() {
    let dir = scratch();
    fs::set_permissions(&dir, fs::Permissions::from_mode(0o755)).unwrap();
    let sock = dir.join("agent.sock");
    let human = tyr(&sock, &["vault", "status"]);
    assert_eq!(human.status.code(), Some(11));
    let text = String::from_utf8(human.stderr).unwrap();
    assert!(
        text.starts_with("tyr: warning: ") && text.contains(dir.to_str().unwrap()),
        "{text}"
    );
    fs::remove_dir(dir).unwrap();
}

#[test]
fn the_status_document_is_valid_and_no_prompt_changes_nothing() {
    let home = StateHome::new();
    home.seed_logged_in();
    let agent = RealAgent::start(&home);
    let mut outputs = Vec::new();
    for flags in [
        &["vault", "status", "--json"][..],
        &["--no-prompt", "vault", "status", "--json"],
    ] {
        let out = tyr(&agent.sock(), flags);
        assert_eq!(out.status.code(), Some(0));
        assert_valid("vault_status", &json_of(&out.stdout));
        outputs.push(out.stdout);
    }
    assert_eq!(outputs[0], outputs[1]);
}

const SYNCED: &str = "2026-01-15T10:30:00Z";

fn plant(home: &StateHome) {
    home.ensure_default();
    home.store()
        .save(&Snapshot {
            synced_at: SyncTime::parse(SYNCED).unwrap(),
            user_id: None,
            folders: Vec::new(),
            ciphers: Vec::new(),
        })
        .unwrap();
}

#[test]
fn an_unlocked_agent_with_a_cache_reports_the_key_and_the_last_sync() {
    let account = vectors::pbkdf2();
    let home = StateHome::new();
    home.seed_vector_account(&account);
    plant(&home);
    let agent = RealAgent::start(&home);
    let unlock = tyr_stdin(
        &agent.sock(),
        home.path(),
        &["vault", "unlock", "--password-stdin"],
        &[],
        format!("{}\n", account.password).as_bytes(),
    );
    assert_eq!(unlock.status.code(), Some(0));
    let out = tyr_state(&agent.sock(), home.path(), &["vault", "status", "--json"]);
    assert_eq!(
        json_of(&out.stdout),
        json!({"profile": "default", "state": "unlocked", "idle_timeout_secs": 900, "last_sync": SYNCED,
            "background_sync": {"state": "off", "last_success": null, "last_failure": null},
            "notifications": "off"})
    );
}

#[test]
fn no_cache_is_null_and_never() {
    let home = StateHome::new();
    home.ensure_dir();
    let agent = RealAgent::start(&home);
    let out = tyr_state(&agent.sock(), home.path(), &["vault", "status", "--json"]);
    assert_eq!(json_of(&out.stdout)["last_sync"], Value::Null);
    let out = tyr_state(&agent.sock(), home.path(), &["vault", "status"]);
    assert!(
        String::from_utf8(out.stdout)
            .unwrap()
            .contains("last sync: never\n")
    );
}

#[test]
fn an_unsafe_or_corrupt_cache_is_exit_22_with_empty_stdout() {
    let home = StateHome::new();
    // Without an account `default` is no profile, and its cache is not read.
    home.seed_account();
    plant(&home);
    let cache = home.default_dir().join("vault.json");
    let agent = RealAgent::start(&home);
    let sock = agent.sock();

    fs::set_permissions(&cache, fs::Permissions::from_mode(0o644)).unwrap();
    home.reload();
    let out = tyr_state(&sock, home.path(), &["vault", "status", "--json"]);
    assert_eq!(out.status.code(), Some(22));
    assert_eq!(out.stdout, [] as [u8; 0]);
    assert_error(&out, "state_unsafe");
    assert!(
        error_of(&out)["error"]["message"]
            .as_str()
            .unwrap()
            .contains("unsafe ownership or permissions")
    );

    fs::write(&cache, "{").unwrap();
    fs::set_permissions(&cache, fs::Permissions::from_mode(0o600)).unwrap();
    home.reload();
    let out = tyr_state(&sock, home.path(), &["vault", "status", "--json"]);
    assert_eq!(out.status.code(), Some(22));
    assert_error(&out, "state_unreadable");
    assert!(
        error_of(&out)["error"]["message"]
            .as_str()
            .unwrap()
            .contains("unreadable")
    );
}

#[test]
fn a_failed_background_sync_is_reported_as_the_schema_says() {
    let account = vectors::pbkdf2();
    let home = StateHome::new();
    // Nothing listens on the discard port: the sync at start cannot reach the server.
    home.seed_logged_in_for(
        "http://127.0.0.1:9",
        &account.protected_key,
        "SYNTHETIC-REFRESH-TOKEN",
    );
    let agent = RealAgent::start_syncing(&home);
    let start = std::time::Instant::now();
    let document = loop {
        let out = tyr_state(&agent.sock(), home.path(), &["vault", "status", "--json"]);
        assert_eq!(out.status.code(), Some(0));
        let document = json_of(&out.stdout);
        if document["background_sync"]["last_failure"] != Value::Null {
            break document;
        }
        assert!(start.elapsed().as_secs() < 10, "{document}");
        std::thread::sleep(std::time::Duration::from_millis(20));
    };
    assert_valid("vault_status", &document);
    assert_eq!(document["background_sync"]["state"], "on");
    assert_eq!(
        document["background_sync"]["last_failure"]["kind"],
        "server_unreachable"
    );
    let out = tyr_state(&agent.sock(), home.path(), &["vault", "status"]);
    let text = String::from_utf8(out.stdout).unwrap();
    assert!(
        text.contains("background sync: on, last failure ")
            && text.contains("(server_unreachable)"),
        "{text}"
    );
}

#[test]
fn the_selected_profile_is_the_first_line_and_a_field() {
    let dir = scratch();
    let agent = fake_agent_answering(&dir, status_ok("locked"));
    let out = tyr(
        &dir.join("agent.sock"),
        &["--profile", "work", "vault", "status"],
    );
    let text = String::from_utf8(out.stdout).unwrap();
    assert!(text.starts_with("profile: work\n"), "{text}");
    agent.join().unwrap();
    fs::remove_dir_all(dir).unwrap();
}
