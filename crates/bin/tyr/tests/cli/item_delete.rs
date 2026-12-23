//! `tyr item delete` and `tyr item restore` through the real binary, the real agent in process
//! and a scripted mock of the server. The accounts are the two of `vectors.json`. Every test
//! passes `--no-prompt` or a stdin flag, so `/dev/tty` is never opened. Synthetic values only
//! (`TM-LEAK-7`).

use std::fs;
use std::process::Output;
use std::sync::Mutex;

use serde_json::{Value, json};
use tyr_vault::SnapshotStore;
use tyr_vault_domain::{RawCipher, Snapshot};

use crate::auth_login::mock::{Mock, Reply, Request};
use crate::auth_login::vectors::{self, Account};
use crate::harness::{
    FOLDER_ID, ITEM_A_ID, ITEM_B_ID, RealAgent, SHORT_LOCK_WAIT, StateHome, assert_error,
    assert_valid, blob_case, error_of, example, json_of, no_socket, plain, raw_login,
    released_during, stderr_lines, tyr_stdin, vector_snapshot,
};

const TRASHED: &str = "10000009-4f50-4a61-8b72-93a4b5c6d7e8";
const ORG: &str = "10000010-4f50-4a61-8b72-93a4b5c6d7e8";
const NOTE: &str = "10000011-4f50-4a61-8b72-93a4b5c6d7e8";
const BLOB: &str = "10000012-4f50-4a61-8b72-93a4b5c6d7e8";
const OLD_TYPE: &str = "10000013-4f50-4a61-8b72-93a4b5c6d7e8";
const TWIN: &str = "10000014-4f50-4a61-8b72-93a4b5c6d7e8";
const UNCACHED: &str = "10000099-4f50-4a61-8b72-93a4b5c6d7e8";
const USER_ID: &str = "e0000001-4f50-4a61-8b72-93a4b5c6d7e8";
const STALE: &str = "the change was saved, but the local cache could not be updated. \
                     Run: tyr vault sync";

fn accounts() -> [Account; 2] {
    [vectors::pbkdf2(), vectors::argon2id()]
}

fn empty() -> Reply {
    Reply::text(200, "text/plain", "")
}

fn value_of(cipher: &RawCipher) -> Value {
    serde_json::from_str(cipher.as_str()).unwrap()
}

/// Item A of the vectors with another ID, as a cipher object.
fn like_a(account: &Account, id: &str, trashed: bool) -> Value {
    let mut copy = vector_snapshot(account).items.remove(0);
    copy.id = tyr_vault_domain::ItemId::parse(id).unwrap();
    value_of(&raw_login(&copy, trashed))
}

/// Items A and B of the vectors, then the trashed, organization, note, blob and old-format ones.
fn ciphers(account: &Account) -> Vec<Value> {
    let view = vector_snapshot(account);
    let mut all: Vec<Value> = view
        .items
        .iter()
        .map(|item| value_of(&raw_login(item, false)))
        .collect();
    all.push(like_a(account, TRASHED, true));
    let mut org = like_a(account, ORG, false);
    org["organizationId"] = json!("0a000000-4f50-4a61-8b72-93a4b5c6d7e8");
    all.push(org);
    let mut note = like_a(account, NOTE, false);
    note["type"] = json!(2);
    all.push(note);
    let mut blob = like_a(account, BLOB, false);
    blob["data"] = json!(r#"{"format_version":1}"#);
    all.push(blob);
    let mut old = like_a(account, OLD_TYPE, false);
    old["notes"] = json!("0.AAAAAAAAAAAAAAAAAAAAAA==|AAAAAAAAAAAAAAAAAAAAAA==");
    all.push(old);
    all
}

fn sync_reply(account: &Account, ciphers: &[Value]) -> Reply {
    Reply::json(
        200,
        &json!({"profile": {"key": account.protected_key, "id": USER_ID},
                "folders": [], "ciphers": ciphers})
        .to_string(),
    )
}

struct World {
    agent: RealAgent,
    home: StateHome,
    mock: Mock,
    account: Account,
}

impl World {
    /// `writes` answers the requests under `/api/ciphers` in order, the last one for good.
    fn build(account: Account, writes: Vec<Reply>, sync: Option<Reply>, unlocked: bool) -> Self {
        let sync = sync.unwrap_or_else(|| sync_reply(&account, &ciphers(&account)));
        let writes = Mutex::new(writes);
        let mock = Mock::start(move |request: &Request| match request.path.as_str() {
            "/identity/connect/token" => Reply::json(
                200,
                &json!({"access_token": "SYNTHETIC-ACCESS", "refresh_token": "SYNTHETIC-REFRESH",
                        "expires_in": 7200, "token_type": "Bearer"})
                .to_string(),
            ),
            path if path.starts_with("/api/ciphers") => {
                let mut writes = writes.lock().unwrap();
                if writes.len() > 1 {
                    writes.remove(0)
                } else {
                    writes[0].clone()
                }
            }
            path if path.starts_with("/api/sync") => sync.clone(),
            _ => Reply::json(404, "{}"),
        });
        let home = StateHome::new();
        home.seed_vector_account_on(&account, &mock.http_url());
        let view = vector_snapshot(&account);
        home.ensure_dir();
        home.store()
            .save(&Snapshot {
                synced_at: view.synced_at,
                user_id: None,
                folders: view.folders,
                ciphers: ciphers(&account)
                    .iter()
                    .map(|cipher| RawCipher::new(cipher.to_string()))
                    .collect(),
            })
            .unwrap();
        let world = Self {
            agent: RealAgent::start(&home),
            home,
            mock,
            account,
        };
        if unlocked {
            let out = world.stdin(
                &["vault", "unlock", "--password-stdin"],
                &format!("{}\n", world.account.password),
            );
            assert_eq!(out.status.code(), Some(0));
        }
        world
    }

    fn new(writes: Vec<Reply>) -> Self {
        Self::build(vectors::pbkdf2(), writes, None, true)
    }

    fn locked(writes: Vec<Reply>) -> Self {
        Self::build(vectors::pbkdf2(), writes, None, false)
    }

    fn stdin(&self, args: &[&str], stdin: &str) -> Output {
        tyr_stdin(
            &self.agent.sock(),
            self.home.path(),
            args,
            &[],
            stdin.as_bytes(),
        )
    }

    fn run(&self, args: &[&str]) -> Output {
        let mut all = vec!["--no-prompt", "--json"];
        all.extend_from_slice(args);
        self.stdin(&all, "")
    }

    /// With no agent to reach: the command must not ask for one.
    fn run_agentless(&self, args: &[&str]) -> Output {
        let mut all = vec!["--no-prompt", "--json"];
        all.extend_from_slice(args);
        tyr_stdin(no_socket(), self.home.path(), &all, &[], b"")
    }

    fn writes(&self) -> Vec<Request> {
        self.requests("/api/ciphers")
    }

    fn requests(&self, path: &str) -> Vec<Request> {
        self.mock
            .requests()
            .into_iter()
            .filter(|request| request.path.starts_with(path))
            .collect()
    }

    fn cache_text(&self) -> String {
        fs::read_to_string(self.home.state_dir().join("vault.json")).unwrap()
    }

    fn cached_ids(&self) -> Vec<String> {
        let snapshot = SnapshotStore::load(&self.home.store()).unwrap().unwrap();
        snapshot
            .ciphers
            .iter()
            .map(|cipher| value_of(cipher)["id"].as_str().unwrap().to_owned())
            .collect()
    }

    fn name(&self) -> String {
        plain(&self.account, "name")
    }

    fn assert_refused(&self, out: &Output, code: &str, exit: i32) {
        assert_eq!(out.status.code(), Some(exit), "{:?}", stderr_lines(out));
        assert_error(out, code);
        assert!(self.mock.requests().is_empty(), "nothing was sent");
    }
}

fn assert_ok(out: &Output, def: &str, expected: &Value) {
    assert_eq!(out.status.code(), Some(0), "{:?}", stderr_lines(out));
    let document = json_of(&out.stdout);
    assert_valid(def, &document);
    assert_eq!(&document, expected);
}

#[test]
fn a_trash_by_name_or_id_sends_one_bodiless_put_and_the_item_moves_to_the_trash() {
    for account in accounts() {
        for by_name in [true, false] {
            let mut after = ciphers(&account);
            after[0]["deletedDate"] = json!("2026-02-01T00:00:00Z");
            let world = World::build(
                account.clone(),
                vec![empty()],
                Some(sync_reply(&account, &after)),
                true,
            );
            let name = world.name();
            let target = if by_name { name.as_str() } else { ITEM_A_ID };
            // OLD_TYPE shares the name but is not readable, so it is not a candidate.
            let out = world.run(&[
                "item",
                "delete",
                target,
                "--username",
                &plain(&account, "username"),
            ]);
            assert_ok(
                &out,
                "item_delete",
                &json!({"id": ITEM_A_ID, "permanent": false}),
            );
            assert_valid("item_delete", &example("item-delete"));
            let writes = world.writes();
            assert_eq!(writes.len(), 1);
            assert_eq!(writes[0].method, "PUT");
            assert_eq!(writes[0].path, format!("/api/ciphers/{ITEM_A_ID}/delete"));
            assert_eq!(writes[0].body, [] as [u8; 0]);
            assert_eq!(world.requests("/api/sync").len(), 1);
            for read in [["item", "get"], ["item", "totp"]] {
                let out = world.run(&[read[0], read[1], ITEM_A_ID]);
                assert_eq!(out.status.code(), Some(8), "{read:?}");
            }
            let listed = json_of(&world.run(&["item", "list"]).stdout);
            assert!(!listed.to_string().contains(ITEM_A_ID));
            let trash = json_of(&world.run(&["item", "list", "--trash"]).stdout);
            assert!(trash.to_string().contains(ITEM_A_ID));
        }
    }
}

#[test]
fn by_id_nothing_needs_the_agent_or_an_unlocked_vault() {
    let world = World::locked(vec![empty()]);
    // `--folder` by ID is compared with the cached object: still no agent. (The follow-up sync of
    // the mock brings no folders, so this goes first.)
    let out = world.run_agentless(&["item", "delete", ITEM_B_ID, "--folder", FOLDER_ID]);
    assert_eq!(out.status.code(), Some(8), "{:?}", stderr_lines(&out));
    let out = world.run_agentless(&[
        "item",
        "delete",
        ITEM_A_ID,
        "--folder",
        FOLDER_ID,
        "--permanent",
    ]);
    assert_eq!(out.status.code(), Some(0), "{:?}", stderr_lines(&out));
    let out = world.run_agentless(&["item", "delete", ITEM_B_ID]);
    assert_ok(
        &out,
        "item_delete",
        &json!({"id": ITEM_B_ID, "permanent": false}),
    );
    let out = tyr_stdin(
        no_socket(),
        world.home.path(),
        &["--no-prompt", "item", "delete", TRASHED, "--permanent"],
        &[],
        b"",
    );
    assert_eq!(out.stdout, format!("deleted {TRASHED}\n").into_bytes());
}

#[test]
fn by_name_the_agent_and_an_unlocked_vault_are_needed() {
    let world = World::locked(vec![empty()]);
    let name = world.name();
    for args in [
        vec!["item", "delete", name.as_str()],
        vec!["item", "delete", ITEM_A_ID, "--username", "someone"],
        vec!["item", "delete", ITEM_A_ID, "--uri", "https://example.test"],
        vec!["item", "delete", UNCACHED],
    ] {
        let out = world.run(&args);
        world.assert_refused(&out, "vault_locked", 4);
        let out = world.run_agentless(&args);
        world.assert_refused(&out, "agent_unavailable", 11);
    }
}

#[test]
fn an_item_already_in_the_trash_is_not_trashed_again() {
    let world = World::locked(vec![empty()]);
    let out = world.run_agentless(&["item", "delete", TRASHED]);
    world.assert_refused(&out, "item_trashed", 19);
    assert_eq!(error_of(&out), example("error-exit-19-item_trashed"));
}

#[test]
fn a_purge_removes_only_that_entry_from_the_vault_or_the_trash_without_a_sync() {
    for account in accounts() {
        let world = World::build(account, vec![empty()], None, true);
        let before = world.cached_ids();
        let name = world.name();
        let username = plain(&world.account, "username");
        for (args, gone) in [
            (
                vec![name.as_str(), "--username", username.as_str()],
                ITEM_A_ID,
            ),
            (vec![TRASHED], TRASHED),
        ] {
            let mut all = vec!["item", "delete", "--permanent"];
            all.extend(args);
            let out = world.run(&all);
            assert_ok(&out, "item_delete", &json!({"id": gone, "permanent": true}));
            assert!(!world.cached_ids().iter().any(|id| id == gone));
        }
        let kept: Vec<String> = before
            .into_iter()
            .filter(|id| id != ITEM_A_ID && id != TRASHED)
            .collect();
        assert_eq!(world.cached_ids(), kept);
        let writes = world.writes();
        assert_eq!(writes.len(), 2);
        assert_eq!(writes[0].method, "DELETE");
        assert_eq!(writes[0].path, format!("/api/ciphers/{ITEM_A_ID}"));
        assert!(world.requests("/api/sync").is_empty());
    }
}

#[test]
fn a_purge_by_url_is_a_usage_error_and_a_trashed_item_has_no_name() {
    let world = World::new(vec![empty()]);
    let name = world.name();
    for args in [
        vec!["item", "delete", "https://example.test", "--permanent"],
        vec![
            "item",
            "delete",
            name.as_str(),
            "--permanent",
            "--uri",
            "https://example.test",
        ],
        vec![
            "item",
            "delete",
            ITEM_A_ID,
            "--permanent",
            "--uri",
            "https://example.test",
        ],
    ] {
        let out = world.run(&args);
        world.assert_refused(&out, "usage", 2);
    }
}

#[test]
fn an_ambiguous_name_is_exit_9_with_nothing_sent() {
    let world = World::new(vec![empty()]);
    let mut twin = like_a(&world.account, TWIN, false);
    twin["folderId"] = Value::Null;
    let mut snapshot = SnapshotStore::load(&world.home.store()).unwrap().unwrap();
    snapshot.ciphers.push(RawCipher::new(twin.to_string()));
    world.home.store().save(&snapshot).unwrap();
    let name = world.name();
    for args in [
        vec!["item", "delete", name.as_str()],
        vec!["item", "delete", name.as_str(), "--permanent"],
    ] {
        let out = world.run(&args);
        world.assert_refused(&out, "ambiguous_match", 9);
        assert!(!String::from_utf8_lossy(&out.stderr).contains(&name));
    }
}

#[test]
fn refusals_by_id_come_first_need_no_unlock_and_send_nothing() {
    let world = World::locked(vec![empty()]);
    for (id, code) in [(ORG, "organization_item"), (NOTE, "not_a_login")] {
        for args in [
            vec!["item", "delete", id],
            vec!["item", "delete", id, "--permanent"],
            // The refusal precedes the flags, so nothing is decrypted.
            vec!["item", "delete", id, "--username", "someone"],
            vec!["item", "restore", id],
        ] {
            let out = world.run_agentless(&args);
            world.assert_refused(&out, code, 19);
            assert_eq!(error_of(&out), example(&format!("error-exit-19-{code}")));
        }
    }
}

/// A trash, a purge and a restore send no body, so a blob cipher is deleted and restored by ID
/// even when `tyr` cannot read it (`bitwarden-contracts.md` section 22.5).
#[test]
fn a_blob_tyr_cannot_read_is_deleted_and_restored_by_id_with_bodiless_requests() {
    for (args, method, suffix) in [
        (vec!["item", "delete", BLOB], "PUT", "/delete"),
        (vec!["item", "delete", BLOB, "--permanent"], "DELETE", ""),
    ] {
        let world = World::locked(vec![empty()]);
        let out = world.run_agentless(&args);
        assert_eq!(out.status.code(), Some(0), "{:?}", stderr_lines(&out));
        let sent = world.writes();
        assert_eq!(sent.len(), 1, "{args:?}");
        assert_eq!(sent[0].method, method);
        assert_eq!(sent[0].path, format!("/api/ciphers/{BLOB}{suffix}"));
        assert_eq!(sent[0].body, [] as [u8; 0], "{args:?}");
    }
}

/// A blob item `tyr` reads is deleted and restored by its own selection rules, like any login.
#[test]
fn a_readable_blob_item_is_deleted_by_name_and_restored_by_id() {
    let case = blob_case("blob_login_item_key_pbkdf2");
    let inputs = &case["inputs"];
    let id = "10000015-4f50-4a61-8b72-93a4b5c6d7e8";
    let data = json!({"format_version": 1, "wrapped_cek": inputs["wrapped_cek"],
                      "envelope": inputs["envelope"]});
    let world = World::new(vec![empty()]);
    let mut blob = like_a(&world.account, id, false);
    blob["data"] = data.to_string().into();
    blob["key"] = inputs["item_key"].clone();
    for field in ["name", "notes", "login"] {
        blob[field] = Value::Null;
    }
    let mut snapshot = SnapshotStore::load(&world.home.store()).unwrap().unwrap();
    snapshot.ciphers.push(RawCipher::new(blob.to_string()));
    world.home.store().save(&snapshot).unwrap();
    let name = case["expected"]["content"]["name"].as_str().unwrap();
    let out = world.run(&["item", "delete", name]);
    assert_eq!(out.status.code(), Some(0), "{:?}", stderr_lines(&out));
    assert_eq!(json_of(&out.stdout)["id"], id);
    let sent = world.writes();
    assert_eq!(sent.len(), 1);
    assert_eq!(sent[0].path, format!("/api/ciphers/{id}/delete"));
    assert_eq!(sent[0].body, [] as [u8; 0]);
}

#[test]
fn an_item_with_a_cipherstring_that_is_not_type_2_is_not_refused() {
    let world = World::locked(vec![empty()]);
    let out = world.run_agentless(&["item", "delete", OLD_TYPE]);
    assert_ok(
        &out,
        "item_delete",
        &json!({"id": OLD_TYPE, "permanent": false}),
    );
}

#[test]
fn the_flags_narrow_an_id_also_of_a_trashed_item() {
    let world = World::new(vec![empty()]);
    let username = plain(&world.account, "username");
    let uri = plain(&world.account, "uri");
    for args in [
        vec![TRASHED, "--permanent", "--username", "someone-else"],
        vec![ITEM_A_ID, "--uri", "https://other.invalid"],
        vec![ITEM_B_ID, "--username", username.as_str()],
    ] {
        let mut all = vec!["item", "delete"];
        all.extend(args);
        let out = world.run(&all);
        world.assert_refused(&out, "no_match", 8);
    }
    let out = world.run(&["item", "delete", ITEM_A_ID, "--uri", &uri]);
    assert_eq!(out.status.code(), Some(0), "{:?}", stderr_lines(&out));
    let out = world.run(&[
        "item",
        "delete",
        TRASHED,
        "--permanent",
        "--username",
        &username,
    ]);
    assert_eq!(out.status.code(), Some(0), "{:?}", stderr_lines(&out));
}

#[test]
fn an_id_the_cache_does_not_hold_is_no_match_with_the_sync_hint() {
    let world = World::new(vec![empty()]);
    for args in [
        vec!["item", "delete", UNCACHED],
        vec!["item", "delete", UNCACHED, "--permanent"],
        vec!["item", "restore", UNCACHED],
    ] {
        let out = world.run(&args);
        world.assert_refused(&out, "no_match", 8);
        assert!(
            error_of(&out)["error"]["message"]
                .as_str()
                .unwrap()
                .contains("tyr vault sync")
        );
    }
}

#[test]
fn a_restore_replaces_the_entry_with_the_answer_and_the_item_is_read_again() {
    for account in accounts() {
        let answer = like_a(&account, TRASHED, false).to_string();
        let world = World::build(account, vec![Reply::json(200, &answer)], None, false);
        let out = world.run_agentless(&["item", "restore", TRASHED]);
        assert_ok(&out, "item_restore", &json!({"id": TRASHED}));
        assert_valid("item_restore", &example("item-restore"));
        let writes = world.writes();
        assert_eq!(writes.len(), 1);
        assert_eq!(writes[0].method, "PUT");
        assert_eq!(writes[0].path, format!("/api/ciphers/{TRASHED}/restore"));
        assert_eq!(writes[0].body, [] as [u8; 0]);
        assert!(world.requests("/api/sync").is_empty());
        assert!(world.cache_text().contains(&answer));
        let out = world.stdin(
            &["vault", "unlock", "--password-stdin"],
            &format!("{}\n", world.account.password),
        );
        assert_eq!(out.status.code(), Some(0));
        let out = world.run(&["item", "get", TRASHED]);
        assert_eq!(out.status.code(), Some(0), "{:?}", stderr_lines(&out));
    }
}

#[test]
fn a_restore_of_what_is_not_in_the_trash_or_not_an_id_sends_nothing() {
    let world = World::locked(vec![empty()]);
    let out = world.run_agentless(&["item", "restore", ITEM_A_ID]);
    world.assert_refused(&out, "item_not_trashed", 19);
    assert_eq!(error_of(&out), example("error-exit-19-item_not_trashed"));
    let out = world.run_agentless(&["item", "restore", "a-name"]);
    world.assert_refused(&out, "usage", 2);
}

#[test]
fn a_rejected_write_syncs_once_and_an_unknown_outcome_syncs_nothing() {
    let commands = [
        vec!["item", "delete", ITEM_A_ID],
        vec!["item", "delete", TRASHED, "--permanent"],
        vec!["item", "restore", TRASHED],
    ];
    for args in &commands {
        // Gone on the server, or already purged: `400`, JSON.
        let world = World::locked(vec![Reply::json(400, r#"{"message":"gone"}"#)]);
        let out = world.run_agentless(args);
        assert_eq!(out.status.code(), Some(20), "{:?}", stderr_lines(&out));
        assert_error(&out, "write_rejected");
        assert_eq!(world.requests("/api/sync").len(), 1);

        let world = World::locked(vec![Reply::json(502, "{}")]);
        let before = world.cache_text();
        let out = world.run_agentless(args);
        assert_eq!(out.status.code(), Some(21));
        assert_error(&out, "outcome_unknown");
        assert_eq!(world.writes().len(), 1);
        assert!(world.requests("/api/sync").is_empty());
        assert_eq!(world.cache_text(), before);

        let world = World::locked(vec![Reply::json(429, "{}")]);
        let out = world.run_agentless(args);
        assert_eq!(out.status.code(), Some(7));

        // A `401` is refreshed once and the write repeated once.
        let world = World::locked(vec![Reply::text(401, "text/html", ""), empty()]);
        let out = world.run_agentless(args);
        assert_eq!(out.status.code(), Some(0), "{:?}", stderr_lines(&out));
        assert_eq!(world.writes().len(), 2);
    }
}

#[test]
fn an_accepted_write_whose_cache_update_fails_is_exit_0_with_the_warning() {
    for args in [
        vec!["item", "delete", ITEM_A_ID],
        // A purge answered with a body is followed by the sync instead of the removal.
        vec!["item", "delete", ITEM_A_ID, "--permanent"],
        vec!["item", "restore", TRASHED],
    ] {
        let world = World::build(
            vectors::pbkdf2(),
            vec![Reply::json(200, "{}")],
            Some(Reply::json(500, "{}")),
            false,
        );
        let before = world.cache_text();
        let out = world.run_agentless(&args);
        assert_eq!(out.status.code(), Some(0), "{:?}", stderr_lines(&out));
        let warning = json_of(stderr_lines(&out).last().unwrap().as_bytes());
        assert_eq!(warning["warning"]["message"], STALE);
        assert_eq!(world.cache_text(), before);
    }
}

#[test]
fn a_held_lock_is_state_busy_and_the_follow_up_sync_does_not_wait_for_it() {
    let world = World::locked(vec![empty()]);
    let guard = world.home.hold_lock();
    let out = tyr_stdin(
        no_socket(),
        world.home.path(),
        &["--no-prompt", "--json", "item", "delete", ITEM_A_ID],
        &SHORT_LOCK_WAIT,
        b"",
    );
    world.assert_refused(&out, "state_busy", 18);
    drop(guard);
    // End to end with a bound of 300 ms: the sync inside the command takes no second lock.
    let out = tyr_stdin(
        no_socket(),
        world.home.path(),
        &["--no-prompt", "--json", "item", "delete", ITEM_A_ID],
        &SHORT_LOCK_WAIT,
        b"",
    );
    assert_eq!(out.status.code(), Some(0), "{:?}", stderr_lines(&out));
    assert_eq!(world.requests("/api/sync").len(), 1);
}

#[test]
fn the_item_is_resolved_again_under_the_lock() {
    let world = World::locked(vec![empty()]);
    let guard = world.home.hold_lock();
    let state_home = world.home.path().to_owned();
    let run = move || {
        tyr_stdin(
            no_socket(),
            &state_home,
            &["--no-prompt", "--json", "item", "delete", ITEM_A_ID],
            &[("TYR_STATE_LOCK_WAIT_MS", "20000")],
            b"",
        )
    };
    // While the command waits, another one trashes the item.
    let store = world.home.store();
    let trashed = {
        let mut snapshot = SnapshotStore::load(&store).unwrap().unwrap();
        let mut first = value_of(&snapshot.ciphers[0]);
        first["deletedDate"] = json!("2026-02-01T00:00:00Z");
        snapshot.ciphers[0] = RawCipher::new(first.to_string());
        snapshot
    };
    let out = released_during(guard, move || {
        let handle = std::thread::spawn(run);
        std::thread::sleep(std::time::Duration::from_millis(200));
        let mut store = store;
        store.save(&trashed).unwrap();
        handle.join().unwrap()
    });
    world.assert_refused(&out, "item_trashed", 19);
}

#[cfg(target_os = "linux")]
#[test]
fn item_delete_and_restore_never_open_the_picker_and_never_match_fuzzily() {
    use crate::terminal::{MENU, PICKER_AND_FUZZY, config_home, tyr_on_terminal};

    let world = World::new(vec![empty()]);
    let mut twin = like_a(&world.account, TWIN, false);
    twin["folderId"] = Value::Null;
    let mut snapshot = SnapshotStore::load(&world.home.store()).unwrap().unwrap();
    snapshot.ciphers.push(RawCipher::new(twin.to_string()));
    world.home.store().save(&snapshot).unwrap();
    let name = world.name();
    let text: String = name.to_lowercase().chars().step_by(2).collect();
    let config = config_home(PICKER_AND_FUZZY);
    let run = |args: &[&str]| {
        tyr_on_terminal(&world.agent.sock(), world.home.path(), &config, args, b"\r")
    };
    // The control: the same terminal and configuration do open it for a read.
    let (_, screen) = run(&["item", "get", &name, "--field", "id"]);
    assert!(screen.contains(MENU));

    for (args, exit) in [
        (vec!["item", "delete", name.as_str()], 9),
        (vec!["item", "delete", text.as_str()], 8),
        (vec!["item", "delete", name.as_str(), "--permanent"], 9),
        (vec!["item", "delete", text.as_str(), "--permanent"], 8),
        // `item restore` takes an ID only.
        (vec!["item", "restore", name.as_str()], 2),
        (vec!["item", "restore", text.as_str()], 2),
    ] {
        let (out, screen) = run(&args);
        assert_eq!(
            out.status.code(),
            Some(exit),
            "{args:?}: {:?}",
            stderr_lines(&out)
        );
        assert!(!screen.contains(MENU), "{args:?}: {screen:?}");
    }
    assert!(world.writes().is_empty());
}
