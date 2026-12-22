//! `tyr folder rename` and `tyr folder delete` through the real binary, the real agent in process
//! and a scripted mock of the server, on the seams of `folder create`. Every test passes
//! `--no-prompt`, so `/dev/tty` is never opened. Synthetic values only (`TM-LEAK-7`).

use std::process::Output;

use serde_json::{Value, json};

use crate::auth_login::mock::Reply;
use crate::auth_login::vectors::{self, Account};
use crate::folder_create::{NEW_ID, Post, TYPED, World, fixed, html};
use crate::harness::{
    FOLDER_ID, ITEM_A_ID, SHORT_LOCK_WAIT, assert_error, assert_valid, error_of, example,
    fake_agent, folder, item, json_of, no_socket, raw_login, scratch, stderr_lines, tyr_stdin,
    vector_snapshot,
};

fn accounts() -> [Account; 2] {
    [vectors::pbkdf2(), vectors::argon2id()]
}

fn rename(world: &World, folder: &str, name: &str) -> Output {
    world.run_with(
        &["--no-prompt", "--json", "folder", "rename", folder, name],
        "",
        &[],
    )
}

fn delete(world: &World, folder: &str) -> Output {
    world.run_with(
        &["--no-prompt", "--json", "folder", "delete", folder],
        "",
        &[],
    )
}

#[test]
fn a_rename_by_name_or_id_sends_one_put_and_replaces_exactly_one_entry() {
    for account in accounts() {
        for by_id in [false, true] {
            let world = World::new(account.clone(), vec![Post::Echo]);
            let before = world.cache();
            let selector = if by_id {
                FOLDER_ID.to_owned()
            } else {
                account.folder_plain.to_uppercase()
            };
            let out = rename(&world, &selector, TYPED);
            assert_eq!(
                out.status.code(),
                Some(0),
                "{}: {:?}",
                account.suffix,
                stderr_lines(&out)
            );
            let document = json_of(&out.stdout);
            assert_valid("folder_rename", &document);
            assert_valid("folder_rename", &example("folder-rename"));
            assert_eq!(document, json!({"id": FOLDER_ID}));
            let puts = world.requests("/api/folders");
            assert_eq!(puts.len(), 1);
            assert_eq!(puts[0].method, "PUT");
            assert_eq!(puts[0].path, format!("/api/folders/{FOLDER_ID}"));
            assert_eq!(
                puts[0].header("authorization"),
                Some("Bearer SYNTHETIC-ACCESS-1")
            );
            let body = json_of(&puts[0].body);
            assert_eq!(body.as_object().unwrap().len(), 1);
            assert!(body["name"].as_str().unwrap().starts_with("2."));
            assert!(!String::from_utf8_lossy(&puts[0].body).contains(TYPED));
            assert!(world.requests("/api/sync").is_empty());
            // One entry replaced; every other entry and the rest of the file are as they were.
            let after = world.cache();
            assert_eq!(after["ciphers"], before["ciphers"]);
            assert_eq!(after["synced_at"], before["synced_at"]);
            assert_eq!(after["folders"].as_array().unwrap().len(), 1);
            assert_eq!(after["folders"][0]["id"], FOLDER_ID);
            assert_ne!(after["folders"][0]["name"], before["folders"][0]["name"]);
            let listed = world.list();
            assert_eq!(listed, json!([{"id": FOLDER_ID, "name": TYPED}]));
        }
    }
}

#[test]
fn the_human_line_names_the_id_never_a_name() {
    let world = World::new(vectors::pbkdf2(), vec![Post::Echo]);
    let out = world.run_with(
        &["--no-prompt", "folder", "rename", FOLDER_ID, TYPED],
        "",
        &[],
    );
    assert_eq!(out.status.code(), Some(0));
    assert_eq!(
        String::from_utf8(out.stdout).unwrap(),
        format!("renamed {FOLDER_ID}\n")
    );
}

#[test]
fn a_new_name_a_folder_has_is_exists_also_the_folders_own_and_nothing_is_sent() {
    let account = vectors::pbkdf2();
    let world = World::new(account.clone(), vec![Post::Echo]);
    let before = world.cache_text();
    for typed in [
        account.folder_plain.clone(),
        account.folder_plain.to_lowercase(),
    ] {
        let out = rename(&world, FOLDER_ID, &typed);
        assert_error(&out, "folder_exists");
        assert_eq!(out.status.code(), Some(19));
    }
    assert!(world.mock.requests().is_empty());
    assert_eq!(world.cache_text(), before);
}

#[test]
fn a_selector_that_matches_nothing_or_more_than_one_is_exit_8_or_9_with_nothing_sent() {
    let account = vectors::pbkdf2();
    // No match, also for an ID that is not a cached folder's.
    let world = World::new(account.clone(), vec![Post::Echo]);
    for selector in ["nothing like it", NEW_ID] {
        let out = rename(&world, selector, TYPED);
        assert_error(&out, "no_match");
        assert_eq!(out.status.code(), Some(8));
        assert_eq!(
            error_of(&out)["error"]["message"],
            "no folder matches. Run: tyr folder list"
        );
    }
    // Two folders with one name.
    let mut snapshot = vector_snapshot(&account);
    let second = "f0000009-4f50-4a61-8b72-93a4b5c6d7e8";
    snapshot
        .folders
        .push(folder(second, &account.folder_cipher));
    let world = World::new(account.clone(), vec![Post::Echo]);
    world.home.seed_snapshot(&snapshot);
    for out in [
        rename(&world, &account.folder_plain, TYPED),
        delete(&world, &account.folder_plain),
    ] {
        assert_error(&out, "ambiguous_match");
        assert_eq!(out.status.code(), Some(9));
        let document = error_of(&out);
        assert_eq!(document["error"]["candidates"], json!([FOLDER_ID, second]));
        assert_eq!(document["error"]["message"], "2 folders match. Use the ID.");
    }
    let human = world.run_with(
        &[
            "--no-prompt",
            "folder",
            "rename",
            &account.folder_plain,
            TYPED,
        ],
        "",
        &[],
    );
    assert_eq!(
        String::from_utf8(human.stderr).unwrap(),
        format!("tyr: 2 folders match: {FOLDER_ID}, {second}. Use the ID.\n")
    );
    // By ID the same folder is fine.
    assert_eq!(rename(&world, second, TYPED).status.code(), Some(0));
    assert_eq!(world.requests("/api/folders").len(), 1);
}

#[test]
fn an_empty_new_name_is_a_usage_error() {
    let world = World::new(vectors::pbkdf2(), vec![Post::Echo]);
    let out = rename(&world, FOLDER_ID, "");
    assert_error(&out, "usage");
    assert_eq!(out.status.code(), Some(2));
    assert!(world.mock.requests().is_empty());
}

#[test]
fn rename_failures_map_like_create_and_leave_the_cache_alone_where_nothing_was_applied() {
    // 401, then one refresh and one retry.
    let world = World::new(vectors::pbkdf2(), vec![Post::Fixed(html(401)), Post::Echo]);
    assert_eq!(rename(&world, FOLDER_ID, TYPED).status.code(), Some(0));
    assert_eq!(world.requests("/api/folders").len(), 2);
    // A JSON 400: rejected after one ordinary sync.
    let world = World::new(
        vectors::pbkdf2(),
        fixed(Reply::json(400, r#"{"message":"Invalid folder"}"#)),
    );
    let out = rename(&world, FOLDER_ID, TYPED);
    assert_error(&out, "write_rejected");
    assert_eq!(out.status.code(), Some(20));
    assert_eq!(world.requests("/api/sync").len(), 1);
    assert_eq!(world.cache()["folders"], json!([]));
    // An unknown outcome: never retried, no sync, cache untouched.
    let world = World::new(vectors::pbkdf2(), fixed(Reply::json(500, "{}")));
    let before = world.cache_text();
    let out = rename(&world, FOLDER_ID, TYPED);
    assert_error(&out, "outcome_unknown");
    assert_eq!(out.status.code(), Some(21));
    assert_eq!(world.requests("/api/folders").len(), 1);
    assert!(world.requests("/api/sync").is_empty());
    assert_eq!(world.cache_text(), before);
    // An unparseable 2xx is a success that syncs.
    let world = World::new(vectors::pbkdf2(), fixed(Reply::json(200, "{}")));
    let out = rename(&world, FOLDER_ID, TYPED);
    assert_eq!(out.status.code(), Some(0));
    assert_eq!(json_of(&out.stdout), json!({"id": FOLDER_ID}));
    assert_eq!(world.requests("/api/sync").len(), 1);
}

#[test]
fn rename_needs_the_agent_the_capability_and_an_unlocked_vault() {
    let world = World::build(vectors::pbkdf2(), vec![Post::Echo], None, false, true);
    let out = rename(&world, FOLDER_ID, TYPED);
    assert_error(&out, "vault_locked");
    assert_eq!(out.status.code(), Some(4));
    let dir = scratch();
    let agent = fake_agent(&dir, 1);
    let out = tyr_stdin(
        &dir.join("agent.sock"),
        world.home.path(),
        &[
            "--no-prompt",
            "--json",
            "folder",
            "rename",
            FOLDER_ID,
            TYPED,
        ],
        &[],
        b"",
    );
    assert_error(&out, "agent_version_mismatch");
    drop(agent);
    assert!(world.mock.requests().is_empty());
}

/// A `/api/sync` answer in which the folder is gone and the item that was in it is as the server
/// left it: no folder.
fn synced_after_delete(account: &Account) -> Reply {
    let mut moved = item(
        ITEM_A_ID,
        account,
        &account
            .item_fields
            .iter()
            .find(|f| f.0 == "name")
            .unwrap()
            .1,
        None,
        None,
        true,
    );
    moved.folder_id = None;
    let cipher: Value = serde_json::from_str(raw_login(&moved, false).as_str()).unwrap();
    Reply::json(
        200,
        &json!({"profile": {"key": account.protected_key, "id": NEW_ID},
                "folders": [], "ciphers": [cipher]})
        .to_string(),
    )
}

#[test]
fn a_delete_by_id_needs_no_agent_and_no_key_and_the_cache_comes_from_the_sync() {
    for account in accounts() {
        let sync = synced_after_delete(&account);
        let world = World::build(
            account.clone(),
            fixed(Reply::text(200, "text/plain", "")),
            Some(sync),
            false,
            true,
        );
        let before = world.cache();
        assert_eq!(before["folders"].as_array().unwrap().len(), 1);
        // No agent runs for this command at all, and the vault was never unlocked.
        let out = tyr_stdin(
            no_socket(),
            world.home.path(),
            &["--no-prompt", "--json", "folder", "delete", FOLDER_ID],
            &[],
            b"",
        );
        assert_eq!(
            out.status.code(),
            Some(0),
            "{}: {:?}",
            account.suffix,
            stderr_lines(&out)
        );
        let document = json_of(&out.stdout);
        assert_valid("folder_delete", &document);
        assert_valid("folder_delete", &example("folder-delete"));
        assert_eq!(document, json!({"id": FOLDER_ID}));
        let deletes = world.requests("/api/folders");
        assert_eq!(deletes.len(), 1);
        assert_eq!(deletes[0].method, "DELETE");
        assert_eq!(deletes[0].path, format!("/api/folders/{FOLDER_ID}"));
        assert_eq!(deletes[0].body.len(), 0);
        // The ordinary sync ran once, inside the command: the folder is gone and the item is as
        // the server left it, with no cached object rewritten locally.
        assert_eq!(world.requests("/api/sync").len(), 1);
        let after = world.cache();
        assert_eq!(after["folders"], json!([]));
        assert_eq!(after["ciphers"].as_array().unwrap().len(), 1);
        assert_eq!(after["ciphers"][0]["folderId"], Value::Null);
        assert_eq!(after["ciphers"][0]["id"], ITEM_A_ID);
    }
}

#[test]
fn the_human_line_of_a_delete_names_the_id() {
    let world = World::new(vectors::pbkdf2(), fixed(Reply::text(200, "text/plain", "")));
    let out = world.run_with(&["--no-prompt", "folder", "delete", FOLDER_ID], "", &[]);
    assert_eq!(out.status.code(), Some(0));
    assert_eq!(
        String::from_utf8(out.stdout).unwrap(),
        format!("deleted {FOLDER_ID}\n")
    );
}

#[test]
fn a_delete_by_name_needs_the_agent_and_the_key() {
    let account = vectors::pbkdf2();
    let world = World::build(
        account.clone(),
        fixed(Reply::text(200, "text/plain", "")),
        None,
        false,
        true,
    );
    let out = delete(&world, &account.folder_plain);
    assert_error(&out, "vault_locked");
    assert_eq!(out.status.code(), Some(4));
    assert!(world.mock.requests().is_empty());
    let out = tyr_stdin(
        no_socket(),
        world.home.path(),
        &[
            "--no-prompt",
            "--json",
            "folder",
            "delete",
            &account.folder_plain,
        ],
        &[],
        b"",
    );
    assert_error(&out, "agent_unavailable");
    let world = World::new(account.clone(), fixed(Reply::text(200, "text/plain", "")));
    let out = delete(&world, &account.folder_plain);
    assert_eq!(out.status.code(), Some(0), "{:?}", stderr_lines(&out));
    assert_eq!(json_of(&out.stdout), json!({"id": FOLDER_ID}));
}

#[test]
fn a_delete_the_server_rejects_or_cannot_answer_is_exit_20_or_21() {
    // Already gone: `400`, JSON; one sync, then exit 20.
    let world = World::new(
        vectors::pbkdf2(),
        fixed(Reply::json(400, r#"{"message":"Invalid folder"}"#)),
    );
    let out = delete(&world, FOLDER_ID);
    assert_error(&out, "write_rejected");
    assert_eq!(out.status.code(), Some(20));
    assert_eq!(error_of(&out), example("error-exit-20-write_rejected"));
    assert_eq!(world.requests("/api/sync").len(), 1);
    // No answer: exit 21, never repeated, no sync, cache untouched.
    let world = World::new(vectors::pbkdf2(), fixed(Reply::json(502, "{}")));
    let before = world.cache_text();
    let out = delete(&world, FOLDER_ID);
    assert_error(&out, "outcome_unknown");
    assert_eq!(out.status.code(), Some(21));
    assert_eq!(world.requests("/api/folders").len(), 1);
    assert!(world.requests("/api/sync").is_empty());
    assert_eq!(world.cache_text(), before);
    // A selector that is not a folder of the cache is exit 8, nothing sent.
    let world = World::new(vectors::pbkdf2(), fixed(Reply::text(200, "text/plain", "")));
    let out = delete(&world, NEW_ID);
    assert_error(&out, "no_match");
    assert!(world.mock.requests().is_empty());
}

#[test]
fn an_accepted_delete_whose_sync_fails_is_exit_0_with_the_warning_and_the_old_cache() {
    let world = World::build(
        vectors::pbkdf2(),
        fixed(Reply::text(200, "text/plain", "")),
        Some(Reply::json(500, "{}")),
        true,
        true,
    );
    let before = world.cache_text();
    let out = delete(&world, FOLDER_ID);
    assert_eq!(out.status.code(), Some(0));
    assert_eq!(json_of(&out.stdout), json!({"id": FOLDER_ID}));
    let warning: Value = json_of(stderr_lines(&out).last().unwrap().as_bytes());
    assert_eq!(
        warning["warning"]["message"],
        "the change was saved, but the local cache could not be updated. Run: tyr vault sync"
    );
    assert_eq!(world.cache_text(), before);
}

#[test]
fn a_delete_against_a_held_lock_is_state_busy_and_its_own_follow_up_sync_does_not_wait() {
    let world = World::new(vectors::pbkdf2(), fixed(Reply::text(200, "text/plain", "")));
    let guard = world.home.hold_lock();
    let before = world.cache_text();
    let out = world.run_with(
        &["--no-prompt", "--json", "folder", "delete", FOLDER_ID],
        "",
        &SHORT_LOCK_WAIT,
    );
    assert_error(&out, "state_busy");
    assert_eq!(out.status.code(), Some(18));
    assert!(world.mock.requests().is_empty(), "nothing was sent");
    assert_eq!(world.cache_text(), before);
    drop(guard);
    // End to end with a bound of 300 ms: the sync inside the command takes no second lock.
    let out = world.run_with(
        &["--no-prompt", "--json", "folder", "delete", FOLDER_ID],
        "",
        &SHORT_LOCK_WAIT,
    );
    assert_eq!(out.status.code(), Some(0), "{:?}", stderr_lines(&out));
    assert_eq!(world.requests("/api/sync").len(), 1);
}

#[test]
fn a_selector_and_a_new_name_never_reach_the_output_or_the_log() {
    let account = vectors::pbkdf2();
    let world = World::new(account.clone(), vec![Post::Echo]);
    let out = world.run_with(
        &[
            "--no-prompt",
            "--json",
            "folder",
            "rename",
            &account.folder_plain,
            TYPED,
        ],
        "",
        &[("TYR_LOG", "trace")],
    );
    assert_eq!(out.status.code(), Some(0));
    let everything = format!(
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(!everything.contains(TYPED));
    assert!(!everything.contains(&account.folder_plain));
    let out = world.run_with(
        &[
            "--no-prompt",
            "folder",
            "delete",
            "a name that matches nothing",
        ],
        "",
        &[("TYR_LOG", "trace")],
    );
    let text = String::from_utf8_lossy(&out.stderr).into_owned();
    assert!(!text.contains("a name that matches nothing"), "{text}");
}
