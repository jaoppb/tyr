//! `tyr vault status` against the fake agent. Its output and exit code do not depend on `--no-prompt`.

use std::fs;
use std::os::unix::fs::PermissionsExt;

use serde_json::{Value, json};

use crate::harness::{assert_valid, fake_agent, json_of, scratch, tyr};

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
