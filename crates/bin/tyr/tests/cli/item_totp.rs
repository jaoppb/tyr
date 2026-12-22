//! `tyr item totp` through the real binary. The real agent runs in this process with a fixed wall
//! clock, so the codes are the known answers of the vectors; the format cases (Steam, an
//! unsupported secret) use secrets encrypted under the vector keys (`vectors::totp`), and the
//! scripted fake agents cover the capability and every error answer. The shared checks of both
//! item commands are here too. Synthetic values only (`TM-LEAK-7`).

use std::fs;
use std::process::Output;

use serde_json::json;
use tyr_vault_domain::VaultView;

use crate::auth_login::vectors::{self, Account};
use crate::harness::{
    Held, ITEM_A_ID, OnDecrypt, OnTotp, StateHome, assert_error, assert_valid, error_of, example,
    fake_agent, fake_agent_scripted, item, json_of, no_socket, plain, scratch, stderr_lines,
    tyr_stdin, vector_snapshot,
};
use crate::item_list::World;

const ITEM_C_ID: &str = "10000003-4f50-4a61-8b72-93a4b5c6d7e8";
const ITEM_D_ID: &str = "10000004-4f50-4a61-8b72-93a4b5c6d7e8";
const ITEM_E_ID: &str = "10000005-4f50-4a61-8b72-93a4b5c6d7e8";

const STEAM_ALPHABET: &str = "23456789BCDFGHJKMNPQRTVWXY";

fn accounts() -> [(Account, &'static str); 2] {
    [
        (vectors::pbkdf2(), "324550"),
        (vectors::argon2id(), "017492"),
    ]
}

/// Item A and B, plus: C with a Steam secret, D with an `hotp` secret (not supported) and E
/// without a TOTP.
fn snapshot_with(account: &Account) -> VaultView {
    let mut snapshot = vector_snapshot(account);
    let name = account
        .item_fields
        .iter()
        .find(|f| f.0 == "name")
        .unwrap()
        .1
        .clone();
    let (steam, hotp) = if account.suffix == "pbkdf2" {
        (vectors::totp::PBKDF2_STEAM, vectors::totp::PBKDF2_HOTP)
    } else {
        (vectors::totp::ARGON2ID_STEAM, vectors::totp::PBKDF2_HOTP)
    };
    for (id, secret) in [
        (ITEM_C_ID, Some(steam)),
        (ITEM_D_ID, Some(hotp)),
        (ITEM_E_ID, None),
    ] {
        let mut extra = item(id, account, &name, None, None, true);
        extra.held_mut().totp = secret.map(|s| s.parse().unwrap());
        snapshot.items.push(extra);
    }
    snapshot
}

fn totp(world: &World, args: &[&str]) -> Output {
    let mut all = vec!["item", "totp"];
    all.extend(args);
    world.run(&all)
}

fn stdout(out: &Output) -> String {
    String::from_utf8(out.stdout.clone()).unwrap()
}

#[test]
fn the_code_is_the_known_answer_for_both_accounts() {
    for (account, code) in accounts() {
        let world = World::new(account, true);
        // A pipe: no trailing newline by default.
        let out = totp(&world, &[ITEM_A_ID]);
        assert_eq!(out.status.code(), Some(0), "{}", world.account.suffix);
        assert_eq!(stdout(&out), code);
        assert_eq!(out.stderr, [] as [u8; 0]);
        assert_eq!(
            stdout(&totp(&world, &[ITEM_A_ID, "--newline"])),
            format!("{code}\n")
        );
        assert_eq!(stdout(&totp(&world, &[ITEM_A_ID, "--no-newline"])), code);
        // The contract document.
        let out = world.run(&["--json", "item", "totp", ITEM_A_ID]);
        assert_eq!(out.status.code(), Some(0));
        let document = json_of(&out.stdout);
        assert_valid("item_totp", &document);
        assert_eq!(
            document,
            json!({"code": code, "period": 30, "remaining_secs": 10})
        );
        let text = stdout(&out);
        assert_eq!(text.lines().count(), 1);
        assert!(text.ends_with('\n'));
        assert!(!text.contains(&plain(&world.account, "totp_secret")));
    }
}

#[test]
fn a_steam_secret_gives_five_characters_of_the_steam_alphabet() {
    for (account, _) in accounts() {
        let snapshot = snapshot_with(&account);
        let world = World::with_snapshot(account, &snapshot, true);
        let out = totp(&world, &[ITEM_C_ID, "--newline"]);
        assert_eq!(out.status.code(), Some(0), "{}", world.account.suffix);
        let text = stdout(&out);
        let code = text.trim_end();
        assert_eq!(code.len(), 5);
        assert!(code.chars().all(|c| STEAM_ALPHABET.contains(c)), "{code}");
        let out = world.run(&["--json", "item", "totp", ITEM_C_ID]);
        let document = json_of(&out.stdout);
        assert_valid("item_totp", &document);
        assert_eq!(document["period"], 30);
    }
}

#[test]
fn an_unsupported_secret_is_exit_15_with_the_example_document() {
    let account = vectors::pbkdf2();
    let snapshot = snapshot_with(&account);
    let world = World::with_snapshot(account, &snapshot, true);
    let out = world.run(&["--json", "item", "totp", ITEM_D_ID]);
    assert_eq!(out.status.code(), Some(15));
    assert_error(&out, "totp_unsupported");
    assert_eq!(error_of(&out), example("error-exit-15-totp_unsupported"));
    let out = totp(&world, &[ITEM_D_ID]);
    assert_eq!(out.status.code(), Some(15));
    assert_eq!(
        stderr_lines(&out),
        ["tyr: the item's TOTP secret is in a format tyr does not support."]
    );
}

#[test]
fn an_item_without_a_totp_secret_is_exit_13() {
    let account = vectors::pbkdf2();
    let snapshot = snapshot_with(&account);
    let world = World::with_snapshot(account, &snapshot, true);
    let out = world.run(&["--json", "item", "totp", ITEM_E_ID]);
    assert_eq!(out.status.code(), Some(13));
    assert_error(&out, "field_absent");
    assert_eq!(error_of(&out), example("error-exit-13-field_absent"));
}

#[test]
fn selection_works_as_for_item_get() {
    let account = vectors::pbkdf2();
    let snapshot = snapshot_with(&account);
    let world = World::with_snapshot(account, &snapshot, true);
    let name = plain(&world.account, "name");
    // A, C, D and E share the name: ambiguous, and the flags narrow.
    let out = world.run(&["--json", "item", "totp", &name]);
    assert_eq!(out.status.code(), Some(9));
    assert_error(&out, "ambiguous_match");
    let username = plain(&world.account, "username");
    let out = totp(&world, &[&name, "--username", &username]);
    assert_eq!(stdout(&out), "324550");
    let out = totp(&world, &["no such item"]);
    assert_eq!(out.status.code(), Some(8));
}

fn scripted(
    capabilities: &'static [&'static str],
    on_totp: OnTotp,
    args: &[&str],
) -> (Output, Vec<String>) {
    let account = vectors::pbkdf2();
    let home = StateHome::new();
    home.seed_vector_account(&account);
    home.seed_snapshot(&vector_snapshot(&account));
    let dir = scratch();
    let (agent, seen) =
        fake_agent_scripted(&dir, "unlocked", capabilities, OnDecrypt::Value, on_totp);
    let mut all = vec!["--no-prompt"];
    all.extend(args);
    let out = tyr_stdin(&dir.join("agent.sock"), home.path(), &all, &[], b"");
    drop(agent);
    let seen = seen.lock().unwrap().clone();
    fs::remove_dir_all(dir).ok();
    (out, seen)
}

const TOTP_ARGS: [&str; 4] = ["--json", "item", "totp", ITEM_A_ID];

#[test]
fn an_agent_without_the_capability_is_exit_12_before_any_decrypt() {
    let (out, seen) = scripted(&[], OnTotp::Code, &TOTP_ARGS);
    assert_eq!(out.status.code(), Some(12));
    assert_error(&out, "agent_version_mismatch");
    assert_eq!(seen, ["status"]);
    assert_eq!(
        error_of(&out),
        example("error-exit-12-agent_version_mismatch")
    );
}

#[test]
fn the_answers_of_the_totp_request_map_as_documented() {
    let (out, seen) = scripted(&["totp"], OnTotp::Code, &TOTP_ARGS);
    assert_eq!(out.status.code(), Some(0));
    assert_eq!(
        json_of(&out.stdout),
        json!({"code": "123456", "period": 30, "remaining_secs": 7})
    );
    assert_eq!(seen, ["status", "decrypt", "totp"]);
    for (answer, exit, code) in [
        ("locked", 4, "vault_locked"),
        ("unsupported", 15, "totp_unsupported"),
        ("invalid_request", 1, "internal"),
        ("internal", 1, "internal"),
        ("too_large", 1, "internal"),
    ] {
        let (out, seen) = scripted(&["totp"], OnTotp::Error(answer), &TOTP_ARGS);
        assert_eq!(out.status.code(), Some(exit), "{answer}");
        assert_error(&out, code);
        // No second prompt and no unlock.
        assert_eq!(seen, ["status", "decrypt", "totp"], "{answer}");
    }
    let (out, _) = scripted(&["totp"], OnTotp::Error("invalid_request"), &TOTP_ARGS);
    assert_eq!(
        error_of(&out)["error"]["message"],
        "the item could not be decrypted. Run: tyr vault sync"
    );
    let (out, _) = scripted(&["totp"], OnTotp::Close, &TOTP_ARGS);
    assert_eq!(out.status.code(), Some(11));
    assert_error(&out, "agent_unavailable");
}

fn both(rest: &[&str]) -> [Vec<String>; 2] {
    let mut get = vec!["item".to_owned(), "get".to_owned(), ITEM_A_ID.to_owned()];
    let mut totp = vec!["item".to_owned(), "totp".to_owned(), ITEM_A_ID.to_owned()];
    for arg in rest {
        get.push((*arg).to_owned());
        totp.push((*arg).to_owned());
    }
    [get, totp]
}

fn run_args(world: &World, args: &[String]) -> Output {
    let args: Vec<&str> = args.iter().map(String::as_str).collect();
    world.run(&args)
}

#[test]
fn a_locked_vault_with_no_prompt_is_exit_4_and_stays_locked_for_both_commands() {
    let world = World::new(vectors::pbkdf2(), false);
    for args in both(&["--json"]) {
        let out = run_args(&world, &args);
        assert_eq!(out.status.code(), Some(4), "{args:?}");
        assert_error(&out, "vault_locked");
        assert_eq!(error_of(&out), example("error-exit-04-vault_locked"));
        assert_eq!(world.state(), "locked");
    }
}

#[test]
fn state_and_agent_failures_are_the_same_for_both_commands() {
    let account = vectors::pbkdf2();
    let synced = StateHome::new();
    synced.seed_vector_account(&account);
    synced.seed_snapshot(&vector_snapshot(&account));
    let no_cache = StateHome::new();
    no_cache.seed_vector_account(&account);
    let none = StateHome::new();
    for args in both(&["--json"]) {
        let mut all = vec!["--no-prompt"];
        all.extend(args.iter().map(String::as_str));
        // No vault.json: exit 14, with no socket at all.
        let out = tyr_stdin(no_socket(), no_cache.path(), &all, &[], b"");
        assert_eq!(out.status.code(), Some(14), "{args:?}");
        assert_eq!(error_of(&out), example("error-exit-14-not_synced"));
        // Not logged in: exit 3.
        let out = tyr_stdin(no_socket(), none.path(), &all, &[], b"");
        assert_eq!(out.status.code(), Some(3), "{args:?}");
        assert_error(&out, "not_logged_in");
        // No agent: exit 11.
        let out = tyr_stdin(no_socket(), synced.path(), &all, &[], b"");
        assert_eq!(out.status.code(), Some(11), "{args:?}");
        assert_error(&out, "agent_unavailable");
        // A protocol 2 agent: exit 12.
        let dir = scratch();
        let agent = fake_agent(&dir, 2);
        let out = tyr_stdin(&dir.join("agent.sock"), synced.path(), &all, &[], b"");
        drop(agent);
        fs::remove_dir_all(dir).ok();
        assert_eq!(out.status.code(), Some(12), "{args:?}");
        assert_error(&out, "agent_version_mismatch");
    }
}

#[test]
fn usage_errors_are_exit_2_and_echo_nothing_typed() {
    let world = World::new(vectors::pbkdf2(), true);
    let typed = "TYPED-SENTINEL-4711";
    for args in [
        vec!["item", "totp", typed, "--newline", "--no-newline"],
        vec!["item", "totp", typed, "--newline", "--json"],
        vec!["item", "totp", typed, "--no-newline", "--json"],
        vec!["item", "totp", typed, "--field", "password"],
        vec!["item", "totp", typed, typed],
        vec!["item", "totp", typed, "--folder", typed, "--folder", typed],
        vec!["item", "totp"],
    ] {
        let out = world.run(&args);
        assert_eq!(out.status.code(), Some(2), "{args:?}");
        assert_eq!(out.stdout, [] as [u8; 0]);
        let lines = stderr_lines(&out);
        assert_eq!(lines.len(), 1, "{args:?}: {lines:?}");
        assert!(!lines[0].contains(typed), "{args:?}: {}", lines[0]);
    }
}

#[test]
fn the_state_files_are_byte_identical_after_a_totp() {
    let world = World::new(vectors::pbkdf2(), true);
    let read = |name: &str| fs::read(world.home.state_dir().join(name)).unwrap();
    let before = ["account.json", "session.json", "vault.json"].map(read);
    assert_eq!(totp(&world, &[ITEM_A_ID]).status.code(), Some(0));
    let after = ["account.json", "session.json", "vault.json"].map(read);
    assert_eq!(before, after);
}
