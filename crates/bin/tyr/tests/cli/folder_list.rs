//! `tyr folder list` through the real binary, against the real agent in process, with the cache
//! built from the cipherstrings of `vectors.json` (both accounts), and against scripted fake
//! agents. Every test passes `--no-prompt`. Synthetic values only (`TM-LEAK-7`).

use std::fs;

use serde_json::json;

use crate::auth_login::vectors::{self, Account};
use crate::harness::{
    FOLDER_ID, OnDecrypt, StateHome, assert_error, assert_valid, error_of, example,
    fake_agent_reading, folder, json_of, no_socket, scratch, stderr_lines, tyr_stdin,
    vector_snapshot,
};
use crate::item_list::World;

fn accounts() -> [Account; 2] {
    [vectors::pbkdf2(), vectors::argon2id()]
}

#[test]
fn the_contract_holds_for_both_accounts() {
    for account in accounts() {
        let world = World::new(account, true);
        let out = world.run(&["folder", "list", "--json"]);
        assert_eq!(out.status.code(), Some(0), "{}", world.account.suffix);
        assert_eq!(out.stderr, [] as [u8; 0]);
        let document = json_of(&out.stdout);
        assert_valid("folder_list", &document);
        assert_eq!(
            document,
            json!([{"id": FOLDER_ID, "name": world.account.folder_plain}])
        );
    }
}

#[test]
fn the_human_output_is_one_line_per_folder() {
    let account = vectors::pbkdf2();
    let mut snapshot = vector_snapshot(&account);
    let second = "f0000009-4f50-4a61-8b72-93a4b5c6d7e8";
    snapshot
        .folders
        .push(folder(second, &account.folder_cipher));
    let world = World::with_snapshot(account, &snapshot, true);
    let out = world.run(&["folder", "list"]);
    assert_eq!(out.status.code(), Some(0));
    // Equal names: ordered by ID. Folders are listed even when empty (the second has no item).
    let name = &world.account.folder_plain;
    assert_eq!(
        String::from_utf8(out.stdout).unwrap(),
        format!("{FOLDER_ID}  {name}\n{second}  {name}\n")
    );
}

#[test]
fn no_folders_is_an_empty_document_or_nothing_but_still_checks_the_key() {
    let account = vectors::pbkdf2();
    let mut snapshot = vector_snapshot(&account);
    snapshot.folders.clear();
    snapshot.items.clear();
    let unlocked = World::with_snapshot(account.clone(), &snapshot, true);
    let json = unlocked.run(&["folder", "list", "--json"]);
    assert_eq!(json.status.code(), Some(0));
    assert_eq!(String::from_utf8(json.stdout).unwrap(), "[]\n");
    let human = unlocked.run(&["folder", "list"]);
    assert_eq!(human.status.code(), Some(0));
    assert_eq!(human.stdout, [] as [u8; 0]);

    let locked = World::with_snapshot(account, &snapshot, false);
    let out = locked.run(&["folder", "list", "--json"]);
    assert_eq!(out.status.code(), Some(4));
    assert_error(&out, "vault_locked");
    assert_eq!(error_of(&out), example("error-exit-04-vault_locked"));
}

#[test]
fn a_damaged_folder_is_left_out_with_a_count_warning() {
    let account = vectors::pbkdf2();
    let mut snapshot = vector_snapshot(&account);
    snapshot.folders.push(folder(
        "f0000002-4f50-4a61-8b72-93a4b5c6d7e8",
        &account.user_negatives[0].cipherstring,
    ));
    let world = World::with_snapshot(account, &snapshot, true);
    let out = world.run(&["folder", "list", "--json"]);
    assert_eq!(out.status.code(), Some(0));
    assert_eq!(
        json_of(&out.stdout),
        json!([{"id": FOLDER_ID, "name": world.account.folder_plain}])
    );
    assert_eq!(
        stderr_lines(&out),
        [r#"{"warning":{"message":"1 folder could not be decrypted and was left out"}}"#]
    );
    let human = world.run(&["folder", "list"]);
    assert_eq!(
        stderr_lines(&human),
        ["tyr: warning: 1 folder could not be decrypted and was left out"]
    );
}

#[test]
fn another_accounts_cache_is_exit_1_with_nothing_on_stdout() {
    let world = World::with_snapshot(
        vectors::pbkdf2(),
        &vector_snapshot(&vectors::argon2id()),
        true,
    );
    let out = world.run(&["folder", "list", "--json"]);
    assert_eq!(out.status.code(), Some(1));
    assert_error(&out, "internal");
}

#[test]
fn the_checks_run_in_order() {
    // Not logged in, then not synced, both before any socket is used.
    let home = StateHome::new();
    let args = ["--no-prompt", "folder", "list", "--json"];
    let out = tyr_stdin(no_socket(), home.path(), &args, &[], b"");
    assert_eq!(out.status.code(), Some(3));
    home.seed_vector_account(&vectors::pbkdf2());
    let out = tyr_stdin(no_socket(), home.path(), &args, &[], b"");
    assert_eq!(out.status.code(), Some(14));
    assert_eq!(error_of(&out), example("error-exit-14-not_synced"));
    // Synced, no agent.
    home.seed_snapshot(&vector_snapshot(&vectors::pbkdf2()));
    let out = tyr_stdin(no_socket(), home.path(), &args, &[], b"");
    assert_eq!(out.status.code(), Some(11));
}

#[test]
fn request_errors_of_decrypt_map_as_documented() {
    for (answer, exit) in [("locked", 4), ("internal", 1), ("too_large", 1)] {
        let account = vectors::pbkdf2();
        let home = StateHome::new();
        home.seed_vector_account(&account);
        home.seed_snapshot(&vector_snapshot(&account));
        let dir = scratch();
        let (agent, seen) = fake_agent_reading(&dir, "unlocked", OnDecrypt::Error(answer));
        let out = tyr_stdin(
            &dir.join("agent.sock"),
            home.path(),
            &["--no-prompt", "folder", "list", "--json"],
            &[],
            b"",
        );
        assert_eq!(out.status.code(), Some(exit), "{answer}");
        assert_eq!(*seen.lock().unwrap(), ["status", "decrypt"]);
        drop(agent);
        fs::remove_dir_all(dir).ok();
    }
}
