//! `AgentBackend` against a scripted agent on a real socket: what each request carries, and what
//! a page is told of each answer. Synthetic values only (`TM-LEAK-7`).

use std::fs;
use std::io::{BufRead, BufReader, Write};
use std::ops::Deref;
use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
use std::os::unix::net::UnixListener;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU32, Ordering};
use std::thread::{self, JoinHandle};

use serde_json::{Value, json};
use tyr_gui::backend::{
    AccountStamp, AgentBackend, Answering, Backend, Code, Detail, ErrorCode, Failure, Item, ItemId,
    ItemSummary, Listing, Profile, ProfileName, SecretBytes, Session, SignIn, SignInFields, Synced,
};
use zeroize::Zeroizing;

const STAMP: &str = "ZXhhbXBsZS1zdGFtcA";
/// `example-password`, as it crosses.
const PASSWORD: &str = "ZXhhbXBsZS1wYXNzd29yZA==";

fn work() -> ProfileName {
    ProfileName::new("work").unwrap()
}

/// A private directory that goes away with the test, also with one that fails.
struct Scratch(PathBuf);

impl Deref for Scratch {
    type Target = Path;

    fn deref(&self) -> &Path {
        &self.0
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        // A directory that stays fails no test.
        // arch-lint: allow(no-silent-result-drop)
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn scratch() -> Scratch {
    static N: AtomicU32 = AtomicU32::new(0);
    let dir = std::env::temp_dir().join(format!(
        "tyr-gui-{}-{}",
        std::process::id(),
        N.fetch_add(1, Ordering::Relaxed)
    ));
    fs::DirBuilder::new().mode(0o700).create(&dir).unwrap();
    fs::set_permissions(&dir, fs::Permissions::from_mode(0o700)).unwrap();
    Scratch(dir)
}

/// An agent that takes one connection, greets it and answers its requests with `answers`, in
/// order. It gives back the requests it read.
fn agent(dir: &Path, answers: Vec<Value>) -> JoinHandle<Vec<Value>> {
    let listener = UnixListener::bind(dir.join("agent.sock")).unwrap();
    thread::spawn(move || {
        let (stream, _) = listener.accept().unwrap();
        let mut reader = BufReader::new(stream.try_clone().unwrap());
        let mut writer = stream;
        let mut exchange = |mut answer: Value| {
            let mut line = String::new();
            reader.read_line(&mut line).unwrap();
            let request: Value = serde_json::from_str(&line).unwrap();
            answer["id"] = request["id"].clone();
            writeln!(writer, "{answer}").unwrap();
            request
        };
        exchange(json!({"ok": {"protocol": 2, "build": "0.0.0", "capabilities": []}}));
        answers.into_iter().map(exchange).collect()
    })
}

fn backend(dir: &Path) -> AgentBackend {
    AgentBackend::new(dir.join("agent.sock"))
}

fn password() -> SecretBytes {
    SecretBytes::from_zeroizing(Zeroizing::new(b"example-password".to_vec()))
}

#[test]
fn the_session_is_the_status_and_the_account_of_the_profile_that_was_asked() {
    for (state, unlocked) in [("locked", false), ("unlocked", true)] {
        let dir = scratch();
        let agent = agent(
            &dir,
            vec![
                json!({"ok": {"logged_in": true, "stamp": STAMP, "state": state,
                    "idle_timeout_secs": 900, "last_sync": "2026-01-15T10:30:00Z",
                    "background_sync": {"state": "off", "last_success": null,
                        "last_failure": null},
                    "notifications": "off"}}),
                json!({"ok": {"logged_in": true, "server": "https://vault.example.test",
                    "email": "user@example.test", "stamp": STAMP}}),
            ],
        );
        let session = backend(&dir).session(Some(&work()));
        let requests = agent.join().unwrap();
        let expected = Session {
            logged_in: true,
            unlocked,
            stamp: Some(AccountStamp::new(STAMP)),
            server: Some("https://vault.example.test".to_owned()),
            email: Some("user@example.test".to_owned()),
            last_sync: Some("2026-01-15T10:30:00Z".to_owned()),
        };
        assert!(session == Ok(expected), "{state}");
        assert_eq!(requests[0]["type"], "status");
        assert_eq!(requests[1]["type"], "account");
        for request in &requests {
            assert_eq!(request["profile"], "work");
        }
    }
}

#[test]
fn the_profiles_are_asked_under_no_name_and_one_that_cannot_be_read_is_told_so() {
    let dir = scratch();
    let agent = agent(
        &dir,
        vec![json!({"ok": {"final": true, "profiles": [
            {"profile": "default", "logged_in": true, "server": "https://vault.example.test",
             "email": "user@example.test", "state": "unlocked", "sync_failure": null,
             "sync_stopped": false, "notifications": "connected"},
            {"profile": "old", "logged_in": false, "server": "https://vault.example.test",
             "email": "old@example.test", "state": "locked", "sync_failure": null,
             "sync_stopped": null, "notifications": null},
            {"profile": "work", "logged_in": null, "server": null, "email": null,
             "state": null, "sync_failure": null, "sync_stopped": null,
             "notifications": null, "error": "state_unreadable"}]}})],
    );
    let profiles = backend(&dir).profiles();
    let requests = agent.join().unwrap();
    assert_eq!(requests[0]["type"], "profiles");
    assert!(requests[0].get("profile").is_none_or(Value::is_null));
    let told = |name: &str, email: Option<&str>, logged_in, unlocked| Profile {
        name: ProfileName::new(name).unwrap(),
        email: email.map(str::to_owned),
        logged_in,
        unlocked,
        unusable: name == "work",
    };
    assert!(
        profiles
            == Ok(vec![
                told("default", Some("user@example.test"), true, true),
                told("old", Some("old@example.test"), false, false),
                told("work", None, false, false),
            ])
    );
}

#[test]
fn a_sign_in_carries_what_the_page_gave_and_a_field_left_out_crosses_as_null() {
    let dir = scratch();
    let agent = agent(
        &dir,
        vec![json!({"ok": {"outcome": "two_factor_required"}})],
    );
    let fields = SignInFields {
        server: None,
        email: Some("user@example.test".to_owned()),
        ca_file: None,
    };
    let answer = backend(&dir).sign_in(None, &fields, &password(), None);
    let requests = agent.join().unwrap();
    assert_eq!(answer, Ok(SignIn::CodeRequired));
    assert_eq!(requests[0]["type"], "sign-in");
    assert_eq!(requests[0]["server"], Value::Null);
    assert_eq!(requests[0]["ca_file"], Value::Null);
    assert_eq!(requests[0]["email"], "user@example.test");
    assert_eq!(requests[0]["password"], PASSWORD);
    assert_eq!(requests[0]["totp_code"], Value::Null);
}

#[test]
fn a_first_sync_that_failed_is_told_with_its_code_beside_a_log_in_that_stands() {
    let dir = scratch();
    let agent = agent(
        &dir,
        vec![
            json!({"ok": {"outcome": "signed_in", "stamp": STAMP, "sync": null,
            "sync_error": {"code": "server_unreachable", "message": "m",
                "detail": "certificate"}}}),
        ],
    );
    let answer = backend(&dir).sign_in(None, &SignInFields::default(), &password(), None);
    agent.join().unwrap();
    let failed = Failure::Refused {
        code: ErrorCode::ServerUnreachable,
        detail: Some(Detail::Certificate),
        answering: Answering::FirstSync,
    };
    assert_eq!(answer, Ok(SignIn::Done { sync: Err(failed) }));
}

#[test]
fn a_first_sync_that_worked_is_told_with_what_it_brought() {
    let dir = scratch();
    let agent = agent(
        &dir,
        vec![json!({"ok": {"outcome": "signed_in", "stamp": STAMP,
            "sync": {"items": 3, "folders": 1, "synced_at": "2026-01-15T10:30:00Z",
                "skipped": 0, "unreadable": 0}}})],
    );
    let answer = backend(&dir).sign_in(None, &SignInFields::default(), &password(), None);
    agent.join().unwrap();
    let synced = Synced {
        items: 3,
        folders: 1,
    };
    assert_eq!(answer, Ok(SignIn::Done { sync: Ok(synced) }));
}

#[test]
fn an_unlock_gives_back_the_stamp_and_a_refusal_keeps_its_code_and_its_detail() {
    let dir = scratch();
    let agent = agent(
        &dir,
        vec![json!({"error": {"code": "not_logged_in", "message": "m",
            "detail": "account_changed"}})],
    );
    let stamp = AccountStamp::new(STAMP);
    let answer = backend(&dir).unlock(None, &password(), Some(&stamp));
    let requests = agent.join().unwrap();
    let refused = Failure::Refused {
        code: ErrorCode::NotLoggedIn,
        detail: Some(Detail::AccountChanged),
        answering: Answering::Unlock,
    };
    assert_eq!(answer, Err(refused));
    assert_eq!(requests[0]["type"], "unlock");
    assert_eq!(requests[0]["stamp"], STAMP);
    assert_eq!(requests[0]["password"], PASSWORD);
}

/// `123456`, as it crosses.
const CODE: &str = "MTIzNDU2";

#[test]
fn a_sign_in_carries_the_code_of_the_second_factor_when_one_was_typed() {
    let dir = scratch();
    let agent = agent(
        &dir,
        // Signed in, with neither a sync nor why there is none: outside the contract.
        vec![json!({"ok": {"outcome": "signed_in", "stamp": STAMP, "sync": null}})],
    );
    let code = SecretBytes::from_zeroizing(Zeroizing::new(b"123456".to_vec()));
    let answer = backend(&dir).sign_in(
        Some(&work()),
        &SignInFields::default(),
        &password(),
        Some(&code),
    );
    let requests = agent.join().unwrap();
    assert_eq!(requests[0]["totp_code"], CODE);
    assert_eq!(requests[0]["profile"], "work");
    // The log-in stands, and the vault is told as not read.
    let no_sync = Err(Failure::NoAnswer);
    assert_eq!(answer, Ok(SignIn::Done { sync: no_sync }));
}

#[test]
fn a_refused_sign_in_is_told_as_the_answer_to_a_sign_in() {
    let dir = scratch();
    let agent = agent(
        &dir,
        vec![json!({"error": {"code": "unsupported", "message": "m"}})],
    );
    let answer = backend(&dir).sign_in(None, &SignInFields::default(), &password(), None);
    agent.join().unwrap();
    let refused = Failure::Refused {
        code: ErrorCode::Unsupported,
        detail: None,
        answering: Answering::SignIn,
    };
    assert_eq!(answer, Err(refused));
}

#[test]
fn an_unlock_a_lock_and_a_sign_out_that_worked_are_told_so_for_the_profile_asked() {
    type Ask = fn(&AgentBackend, Option<&ProfileName>) -> Result<(), Failure>;
    let asks: [(&str, Ask); 3] = [
        ("unlock", |backend, profile| {
            backend.unlock(profile, &password(), None)
        }),
        ("lock", |backend, profile| backend.lock(profile)),
        ("sign-out", |backend, profile| backend.sign_out(profile)),
    ];
    for (name, ask) in asks {
        let dir = scratch();
        let agent = agent(&dir, vec![json!({"ok": {}})]);
        assert_eq!(ask(&backend(&dir), Some(&work())), Ok(()), "{name}");
        let requests = agent.join().unwrap();
        assert_eq!(requests[0]["type"], name);
        assert_eq!(requests[0]["profile"], "work", "{name}");
        // One profile, never all of them.
        assert!(
            requests[0].get("all").is_none_or(|all| all == false),
            "{name}"
        );
    }
}

#[test]
fn a_sync_tells_what_it_brought_for_the_profile_asked() {
    let dir = scratch();
    let agent = agent(
        &dir,
        vec![
            json!({"ok": {"items": 3, "folders": 1, "synced_at": "2026-01-15T10:30:00Z",
            "skipped": 0, "unreadable": 0}}),
        ],
    );
    let answer = backend(&dir).sync(Some(&work()));
    let requests = agent.join().unwrap();
    assert_eq!(requests[0]["type"], "sync");
    assert_eq!(requests[0]["profile"], "work");
    let synced = Synced {
        items: 3,
        folders: 1,
    };
    assert_eq!(answer, Ok(synced));
}

#[test]
fn a_refused_sync_is_told_as_the_answer_to_a_sync() {
    let dir = scratch();
    let agent = agent(
        &dir,
        vec![
            json!({"error": {"code": "server_unreachable", "message": "m",
            "detail": "certificate"}}),
        ],
    );
    let answer = backend(&dir).sync(None);
    agent.join().unwrap();
    let refused = Failure::Refused {
        code: ErrorCode::ServerUnreachable,
        detail: Some(Detail::Certificate),
        answering: Answering::Sync,
    };
    assert_eq!(answer, Err(refused));
}

const ID: &str = "3f1c2a54-7b0e-4c1d-9a55-0d6b1e2f3a01";

fn nothing_skipped() -> Value {
    json!({"items": 0, "folders": 0, "uris": 0})
}

#[test]
fn a_listing_is_the_items_asked_for_with_no_filter_and_the_folders() {
    let dir = scratch();
    let agent = agent(
        &dir,
        vec![
            json!({"ok": {"final": true, "items": [
                {"id": ID, "name": "ZXhhbXBsZQ==", "username": "YWxpY2U=", "folder": "V29yaw=="},
                {"id": "another-id", "name": "b3RoZXI=", "username": null, "folder": null}],
                "skipped": {"items": 2, "folders": 1, "uris": 0}}}),
            json!({"ok": {"final": true, "folders": [{"id": "folder-id", "name": "V29yaw=="}],
                "skipped": 1}}),
        ],
    );
    let listing = backend(&dir).listing(Some(&work()), true);
    let requests = agent.join().unwrap();
    let expected = Listing {
        items: vec![
            ItemSummary {
                id: ItemId::new(ID),
                name: "example".to_owned(),
                username: Some("alice".to_owned()),
                folder: Some("Work".to_owned()),
            },
            ItemSummary {
                id: ItemId::new("another-id"),
                name: "other".to_owned(),
                username: None,
                folder: None,
            },
        ],
        folders: vec!["Work".to_owned()],
        unreadable: 3,
    };
    assert!(listing == Ok(expected));
    assert_eq!(requests[0]["type"], "item-list");
    assert_eq!(requests[0]["trash"], true);
    for filter in ["folder", "name", "uri"] {
        assert_eq!(requests[0][filter], Value::Null, "{filter}");
    }
    assert_eq!(requests[1]["type"], "folder-list");
    for request in &requests {
        assert_eq!(request["profile"], "work");
    }
}

#[test]
fn an_item_is_asked_for_by_its_id_in_the_view_that_decrypts_no_password() {
    let dir = scratch();
    let agent = agent(
        &dir,
        vec![
            json!({"ok": {"outcome": "item", "item": {"id": ID, "name": "ZXhhbXBsZQ==",
            "username": "YWxpY2U=", "has_password": true, "uris": ["aHR0cHM6Ly9leGFtcGxlLnRlc3QvbG9naW4="], "folder": null,
            "has_totp": true, "notes": "bWFkZS11cCBub3Rlcw=="}, "skipped": nothing_skipped()}}),
        ],
    );
    let item = backend(&dir).item(None, &ItemId::new(ID));
    let requests = agent.join().unwrap();
    let expected = Item {
        name: "example".to_owned(),
        username: Some("alice".to_owned()),
        has_password: true,
        has_totp: true,
        uris: vec!["https://example.test/login".to_owned()],
        folder: None,
        notes: Some(Zeroizing::new("made-up notes".to_owned())),
    };
    assert!(item == Ok(expected));
    assert_eq!(requests[0]["type"], "item-get");
    assert_eq!(requests[0]["view"], "human");
    assert_eq!(requests[0]["selector"]["id"], ID);
    // With an ID, nothing that was typed may select.
    for typed in ["item", "username", "folder", "uri"] {
        assert_eq!(requests[0]["selector"][typed], Value::Null, "{typed}");
    }
    assert_eq!(requests[0]["candidates"], false);
}

#[test]
fn a_password_is_asked_for_as_that_field_alone() {
    let dir = scratch();
    let agent = agent(
        &dir,
        vec![
            json!({"ok": {"outcome": "item", "value": "ZXhhbXBsZS12YWx1ZQ==",
            "skipped": nothing_skipped()}}),
        ],
    );
    let password = backend(&dir).password(None, &ItemId::new(ID));
    let requests = agent.join().unwrap();
    assert_eq!(password.unwrap().as_str(), "example-value");
    assert_eq!(requests[0]["type"], "item-get");
    assert_eq!(requests[0]["view"], "field");
    assert_eq!(requests[0]["field"], "password");
    assert_eq!(requests[0]["selector"]["id"], ID);
}

#[test]
fn a_value_that_is_no_text_is_a_damaged_item_and_is_not_shown_altered() {
    let dir = scratch();
    // The bytes FF 61 62.
    let agent = agent(
        &dir,
        vec![json!({"ok": {"outcome": "item", "value": "/2Fi", "skipped": nothing_skipped()}})],
    );
    let password = backend(&dir).password(None, &ItemId::new(ID));
    agent.join().unwrap();
    let damaged = Failure::detailed(ErrorCode::Internal, Detail::ItemUndecryptable);
    assert_eq!(password, Err(damaged));
}

#[test]
fn folders_that_cannot_be_decrypted_do_not_hide_the_items() {
    let dir = scratch();
    let agent = agent(
        &dir,
        vec![
            json!({"ok": {"final": true, "items": [
                {"id": ID, "name": "ZXhhbXBsZQ==", "username": null, "folder": null}],
                "skipped": {"items": 0, "folders": 1, "uris": 0}}}),
            json!({"error": {"code": "internal", "message": "m", "detail": "undecryptable"}}),
        ],
    );
    let listing = backend(&dir).listing(None, false);
    agent.join().unwrap();
    let expected = Listing {
        items: vec![ItemSummary {
            id: ItemId::new(ID),
            name: "example".to_owned(),
            username: None,
            folder: None,
        }],
        folders: Vec::new(),
        unreadable: 1,
    };
    assert!(listing == Ok(expected));
}

#[test]
fn folders_refused_for_another_reason_leave_no_list_to_show() {
    let refusals = [
        (json!({"code": "locked", "message": "m"}), ErrorCode::Locked),
        (
            json!({"code": "internal", "message": "m"}),
            ErrorCode::Internal,
        ),
    ];
    for (refusal, code) in refusals {
        let dir = scratch();
        let agent = agent(
            &dir,
            vec![
                json!({"ok": {"final": true, "items": [
                    {"id": ID, "name": "ZXhhbXBsZQ==", "username": null, "folder": null}],
                    "skipped": nothing_skipped()}}),
                json!({"error": refusal}),
            ],
        );
        let listing = backend(&dir).listing(None, false);
        agent.join().unwrap();
        let refused = Failure::Refused {
            code,
            detail: None,
            answering: Answering::Request,
        };
        assert!(listing == Err(refused), "{code:?}");
    }
}

#[test]
fn a_one_time_code_comes_with_how_long_it_holds() {
    let dir = scratch();
    let agent = agent(
        &dir,
        vec![
            json!({"ok": {"outcome": "code", "code": "MTIzNDU2", "period": 30,
            "remaining_secs": 17, "skipped": nothing_skipped()}}),
        ],
    );
    let code = backend(&dir).code(None, &ItemId::new(ID));
    let requests = agent.join().unwrap();
    let expected = Code {
        code: Zeroizing::new("123456".to_owned()),
        period: 30,
        remaining_secs: 17,
    };
    assert!(code == Ok(expected));
    assert_eq!(requests[0]["type"], "item-totp");
    assert_eq!(requests[0]["selector"]["id"], ID);
}

#[test]
fn candidates_in_place_of_the_item_asked_for_by_its_id_are_no_answer() {
    let dir = scratch();
    let agent = agent(
        &dir,
        vec![
            json!({"ok": {"final": true, "outcome": "candidates", "exact": 0,
            "candidates": [], "skipped": nothing_skipped()}}),
        ],
    );
    let item = backend(&dir).item(None, &ItemId::new(ID));
    agent.join().unwrap();
    assert!(item == Err(Failure::NoAnswer));
}

#[test]
fn with_no_agent_on_the_socket_the_failure_says_that_none_runs() {
    let dir = scratch();
    let answer = backend(&dir).lock(None);
    assert_eq!(answer, Err(Failure::NotRunning));
}
