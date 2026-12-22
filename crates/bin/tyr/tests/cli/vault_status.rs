//! `tyr vault status` against the fake agent. Its output and exit code do not depend on `--no-prompt`.

use std::fs;
use std::os::unix::fs::PermissionsExt;

use serde_json::{Value, json};

use tyr_vault::SnapshotStore;
use tyr_vault_domain::{Snapshot, SyncTime};

use crate::auth_login::vectors;
use crate::harness::{
    RealAgent, StateHome, assert_error, assert_valid, error_of, example, fake_agent, json_of,
    scratch, tyr, tyr_state, tyr_stdin,
};

#[test]
fn an_absent_agent_is_unreachable_with_exit_0() {
    let dir = scratch();
    let out = tyr(&dir.join("agent.sock"), &["vault", "status", "--json"]);
    assert_eq!(out.status.code(), Some(0));
    assert_eq!(
        json_of(&out.stdout),
        json!({"agent": "unreachable", "state": null, "idle_timeout_secs": null, "last_sync": null})
    );
    assert!(
        out.stderr.is_empty(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    fs::remove_dir(dir).unwrap();
}

#[test]
fn another_protocol_is_incompatible_with_exit_0() {
    let dir = scratch();
    let agent = fake_agent(&dir, 2);
    let out = tyr(&dir.join("agent.sock"), &["vault", "status", "--json"]);
    assert_eq!(out.status.code(), Some(0));
    assert_eq!(json_of(&out.stdout)["agent"], "incompatible");
    assert_eq!(json_of(&out.stdout)["state"], Value::Null);
    agent.join().unwrap();
    fs::remove_dir_all(dir).unwrap();
}

#[test]
fn a_protocol_1_agent_is_reachable_and_locked() {
    let dir = scratch();
    let agent = fake_agent(&dir, 1);
    let out = tyr(&dir.join("agent.sock"), &["vault", "status", "--json"]);
    assert_eq!(out.status.code(), Some(0));
    assert_eq!(
        json_of(&out.stdout),
        json!({"agent": "reachable", "state": "locked", "idle_timeout_secs": 900, "last_sync": null})
    );
    agent.join().unwrap();
    fs::remove_dir_all(dir).unwrap();
}

#[test]
fn human_output_is_key_value_lines() {
    let dir = scratch();
    let agent = fake_agent(&dir, 1);
    let out = tyr(&dir.join("agent.sock"), &["vault", "status"]);
    assert_eq!(
        String::from_utf8(out.stdout).unwrap(),
        "agent: reachable\nstate: locked\nidle timeout: 900s\nlast sync: never\n"
    );
    agent.join().unwrap();
    fs::remove_dir_all(dir).unwrap();
}

#[test]
fn an_unreachable_agent_names_how_to_start_it() {
    let dir = scratch();
    let out = tyr(&dir.join("agent.sock"), &["vault", "status"]);
    let text = String::from_utf8(out.stdout).unwrap();
    assert!(
        text.starts_with("agent: unreachable (start it with: tyr-agent)\n"),
        "{text}"
    );
    fs::remove_dir(dir).unwrap();
}

#[test]
fn an_unsafe_directory_warns_and_reports_unreachable() {
    let dir = scratch();
    fs::set_permissions(&dir, fs::Permissions::from_mode(0o755)).unwrap();
    let sock = dir.join("agent.sock");
    let human = tyr(&sock, &["vault", "status"]);
    let line = String::from_utf8(human.stderr).unwrap();
    assert!(
        line.starts_with("tyr: warning: ") && line.contains(dir.to_str().unwrap()),
        "{line}"
    );
    let out = tyr(&sock, &["vault", "status", "--json"]);
    assert_eq!(out.status.code(), Some(0));
    assert_eq!(json_of(&out.stdout)["agent"], "unreachable");
    let warning = json_of(&out.stderr);
    assert!(
        warning["warning"]["message"]
            .as_str()
            .unwrap()
            .contains(dir.to_str().unwrap()),
        "{warning}"
    );
    fs::remove_dir(dir).unwrap();
}

#[test]
fn the_status_document_is_valid_and_no_prompt_changes_nothing() {
    for protocol in [1, 2] {
        let mut outputs = Vec::new();
        for flags in [
            &["vault", "status", "--json"][..],
            &["--no-prompt", "vault", "status", "--json"],
        ] {
            let dir = scratch();
            let agent = fake_agent(&dir, protocol);
            let out = tyr(&dir.join("agent.sock"), flags);
            assert_eq!(out.status.code(), Some(0));
            assert_valid("vault_status", &json_of(&out.stdout));
            outputs.push(out.stdout);
            agent.join().unwrap();
            fs::remove_dir_all(dir).unwrap();
        }
        assert_eq!(outputs[0], outputs[1]);
    }
}

const SYNCED: &str = "2026-01-15T10:30:00Z";

fn plant(home: &StateHome) {
    home.ensure_dir();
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
fn the_last_sync_is_reported_for_every_agent_state() {
    let home = StateHome::new();
    plant(&home);
    let dir = scratch();
    let sock = dir.join("agent.sock");
    let out = tyr_state(&sock, home.path(), &["vault", "status", "--json"]);
    assert_eq!(json_of(&out.stdout)["agent"], "unreachable");
    assert_eq!(json_of(&out.stdout)["last_sync"], SYNCED);
    assert_valid("vault_status", &json_of(&out.stdout));

    let agent = fake_agent(&dir, 2);
    let out = tyr_state(&sock, home.path(), &["vault", "status", "--json"]);
    assert_eq!(json_of(&out.stdout)["agent"], "incompatible");
    assert_eq!(json_of(&out.stdout)["last_sync"], SYNCED);
    assert_valid("vault_status", &json_of(&out.stdout));
    agent.join().unwrap();
    fs::remove_dir_all(&dir).unwrap();

    let dir = scratch();
    let agent = fake_agent(&dir, 1);
    let out = tyr_state(&dir.join("agent.sock"), home.path(), &["vault", "status"]);
    assert_eq!(
        String::from_utf8(out.stdout).unwrap(),
        format!("agent: reachable\nstate: locked\nidle timeout: 900s\nlast sync: {SYNCED}\n")
    );
    agent.join().unwrap();
    fs::remove_dir_all(dir).unwrap();
}

#[test]
fn an_unlocked_agent_with_a_cache_matches_the_example() {
    let account = vectors::pbkdf2();
    let home = StateHome::new();
    home.seed_vector_account(&account);
    plant(&home);
    let agent = RealAgent::start();
    let unlock = tyr_stdin(
        &agent.sock(),
        home.path(),
        &["vault", "unlock", "--password-stdin"],
        &[],
        format!("{}\n", account.password).as_bytes(),
    );
    assert_eq!(unlock.status.code(), Some(0));
    let out = tyr_state(&agent.sock(), home.path(), &["vault", "status", "--json"]);
    assert_eq!(json_of(&out.stdout), example("vault-status"));
}

#[test]
fn no_cache_is_null_and_never() {
    let home = StateHome::new();
    home.ensure_dir();
    let dir = scratch();
    let sock = dir.join("agent.sock");
    let out = tyr_state(&sock, home.path(), &["vault", "status", "--json"]);
    assert_eq!(json_of(&out.stdout)["last_sync"], Value::Null);
    let out = tyr_state(&sock, home.path(), &["vault", "status"]);
    assert!(
        String::from_utf8(out.stdout)
            .unwrap()
            .ends_with("last sync: never\n")
    );
    fs::remove_dir(dir).unwrap();
}

#[test]
fn an_unsafe_or_corrupt_cache_is_exit_22_with_empty_stdout() {
    let home = StateHome::new();
    plant(&home);
    let cache = home.state_dir().join("vault.json");
    let dir = scratch();
    let sock = dir.join("agent.sock");

    fs::set_permissions(&cache, fs::Permissions::from_mode(0o644)).unwrap();
    let out = tyr_state(&sock, home.path(), &["vault", "status", "--json"]);
    assert_eq!(out.status.code(), Some(22));
    assert_error(&out, "state_unsafe");
    assert!(
        error_of(&out)["error"]["message"]
            .as_str()
            .unwrap()
            .contains("unsafe ownership or permissions")
    );

    fs::write(&cache, "{").unwrap();
    fs::set_permissions(&cache, fs::Permissions::from_mode(0o600)).unwrap();
    let out = tyr_state(&sock, home.path(), &["vault", "status", "--json"]);
    assert_eq!(out.status.code(), Some(22));
    assert_error(&out, "state_unreadable");
    assert!(
        error_of(&out)["error"]["message"]
            .as_str()
            .unwrap()
            .contains("unreadable")
    );
    fs::remove_dir(dir).unwrap();
}
