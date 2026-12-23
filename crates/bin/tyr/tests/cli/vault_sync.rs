//! `tyr vault sync` through the real binary and a scripted mock of the server, with the vector
//! account's `/sync` body, run by a real agent in process. Synthetic values only (`TM-LEAK-7`).

use std::fs;
use std::ops::Deref;
use std::os::unix::fs::PermissionsExt;
use std::process::Output;
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use serde_json::{Value, json};
use tyr_store::StateDir;
use tyr_vault::SnapshotStore;
use tyr_vault_domain::{Folder, FolderId, RevisionDate, Snapshot, SyncTime};

use crate::auth_login::fixture;
use crate::auth_login::mock::{Mock, Reply, Request};
use crate::harness::{
    RealAgent, StateHome, assert_error, assert_valid, error_of, json_of, make_dir, released_during,
    stderr_lines, tyr_state, tyr_state_env,
};

const ACCESS: &str = "SYNTHETIC-ACCESS-TOKEN";
const REFRESH: &str = "SYNTHETIC-REFRESH-TOKEN";
const REFRESH_0: &str = "SYNTHETIC-REFRESH-TOKEN-0";
const RATE_MESSAGE: &str =
    "the server is limiting requests. Wait a minute, then run: tyr vault sync";

type Script = Arc<dyn Fn(usize) -> Reply + Send + Sync>;

/// What the mock answers: the refresh (by the index of the call) and `/api/sync` (the same).
struct Behaviour {
    refresh: Script,
    sync: Script,
}

fn refreshed(call: usize) -> Reply {
    Reply::json(
        200,
        &json!({
            "access_token": format!("{ACCESS}-{}", call + 1),
            "refresh_token": format!("{REFRESH}-{}", call + 1),
            "expires_in": 7200, "token_type": "Bearer", "scope": "api offline_access",
        })
        .to_string(),
    )
}

impl Behaviour {
    fn serving(body: String) -> Self {
        Self::syncing(move |_| Reply::json(200, &body))
    }

    fn syncing(sync: impl Fn(usize) -> Reply + Send + Sync + 'static) -> Self {
        Self {
            refresh: Arc::new(refreshed),
            sync: Arc::new(sync),
        }
    }

    fn refusing(refresh: impl Fn(usize) -> Reply + Send + Sync + 'static) -> Self {
        Self {
            refresh: Arc::new(refresh),
            sync: Arc::new(|_| Reply::json(200, &fixture::body())),
        }
    }

    fn start(self) -> Mock {
        let counts = Mutex::new((0_usize, 0_usize));
        Mock::start(move |request: &Request| {
            let mut counts = counts.lock().unwrap();
            if request.path == "/identity/connect/token" {
                counts.0 += 1;
                (self.refresh)(counts.0 - 1)
            } else if request.path.starts_with("/api/sync") {
                counts.1 += 1;
                (self.sync)(counts.1 - 1)
            } else {
                Reply::json(404, "{}")
            }
        })
    }
}

fn ok() -> Mock {
    Behaviour::serving(fixture::body()).start()
}

const SHORT: Duration = Duration::from_millis(300);

/// A state and the agent over it. The agent stops before the state is removed.
struct Home {
    agent: RealAgent,
    state: StateHome,
}

impl Home {
    fn over(state: StateHome) -> Self {
        Self::waiting(state, tyr_store::LOCK_WAIT)
    }

    /// With `wait` as the agent's bound of the state lock.
    fn waiting(state: StateHome, wait: Duration) -> Self {
        Self {
            agent: RealAgent::start_waiting(&state, wait),
            state,
        }
    }
}

impl Deref for Home {
    type Target = StateHome;

    fn deref(&self) -> &StateHome {
        &self.state
    }
}

/// A logged-in state on `mock`, with the fixture's protected key.
fn seeded(mock: &Mock) -> StateHome {
    let home = StateHome::new();
    home.seed_logged_in_for(&mock.http_url(), &fixture::profile_key(), REFRESH_0);
    home
}

fn logged_in(mock: &Mock) -> Home {
    Home::over(seeded(mock))
}

fn sync(home: &Home, args: &[&str]) -> Output {
    let mut all = vec!["vault", "sync"];
    all.extend_from_slice(args);
    tyr_state(&home.agent.sock(), home.path(), &all)
}

fn paths(mock: &Mock) -> Vec<String> {
    mock.requests().into_iter().map(|r| r.path).collect()
}

fn refreshes(mock: &Mock) -> usize {
    paths(mock)
        .iter()
        .filter(|path| *path == "/identity/connect/token")
        .count()
}

fn syncs(mock: &Mock) -> usize {
    paths(mock)
        .iter()
        .filter(|path| path.starts_with("/api/sync"))
        .count()
}

fn cache(home: &StateHome) -> Option<Vec<u8>> {
    fs::read(home.state_dir().join("vault.json")).ok()
}

/// Write a cache an earlier sync could have written.
fn plant_cache(home: &StateHome) -> Vec<u8> {
    let snapshot = Snapshot {
        synced_at: SyncTime::parse("2025-12-31T23:59:59Z").unwrap(),
        folders: vec![Folder {
            id: FolderId::parse(fixture::FOLDER_ID).unwrap(),
            name: fixture::folder_name().parse().unwrap(),
            revision_date: RevisionDate::parse("2025-12-31T00:00:00Z").unwrap(),
        }],
        user_id: None,
        ciphers: Vec::new(),
    };
    StateDir::at(home.state_dir()).save(&snapshot).unwrap();
    cache(home).unwrap()
}

fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs()
}

#[test]
fn the_json_document_is_valid_and_counts_what_was_written() {
    let mock = ok();
    let home = logged_in(&mock);
    let before = now();
    let out = sync(&home, &["--json"]);
    let after = now();
    assert_eq!(out.status.code(), Some(0), "{:?}", stderr_lines(&out));
    let document = json_of(&out.stdout);
    assert_valid("vault_sync", &document);
    assert_eq!(document["items"], fixture::KEPT_ITEMS);
    assert_eq!(document["folders"], fixture::KEPT_FOLDERS);
    let synced_at = SyncTime::parse(document["synced_at"].as_str().unwrap())
        .unwrap()
        .unix_secs();
    assert!((before..=after).contains(&synced_at), "{synced_at}");
    assert_eq!(out.stderr, [] as [u8; 0]);
}

#[test]
fn a_cache_of_an_unknown_version_is_replaced_by_the_sync() {
    let mock = ok();
    let home = logged_in(&mock);
    plant_cache(&home);
    fs::write(home.state_dir().join("vault.json"), r#"{"version":4}"#).unwrap();
    assert_eq!(sync(&home, &[]).status.code(), Some(0));
    let document: Value = serde_json::from_slice(&cache(&home).unwrap()).unwrap();
    assert_eq!(document["version"], 3);
}

#[test]
fn the_human_form_is_one_line() {
    let mock = ok();
    let home = logged_in(&mock);
    let out = sync(&home, &[]);
    assert_eq!(out.status.code(), Some(0));
    assert_eq!(
        String::from_utf8(out.stdout).unwrap(),
        "synced 2 items, 1 folder\n"
    );
}

#[test]
fn the_server_sees_the_refresh_then_the_sync_with_the_new_token_and_the_session_rotates() {
    let mock = ok();
    let home = logged_in(&mock);
    assert_eq!(sync(&home, &[]).status.code(), Some(0));
    let requests = mock.requests();
    assert_eq!(requests.len(), 2);
    assert_eq!(requests[0].path, "/identity/connect/token");
    assert_eq!(
        requests[0].form_value("grant_type").as_deref(),
        Some("refresh_token")
    );
    assert_eq!(
        requests[0].form_value("refresh_token").as_deref(),
        Some(REFRESH_0)
    );
    assert_eq!(requests[1].method, "GET");
    assert_eq!(requests[1].path, "/api/sync?excludeDomains=true");
    assert_eq!(
        requests[1].header("authorization"),
        Some(format!("Bearer {ACCESS}-1").as_str())
    );
    assert_eq!(home.stored_refresh_token(), format!("{REFRESH}-1"));
    // Every run begins with one refresh, with the token the last one stored.
    assert_eq!(sync(&home, &[]).status.code(), Some(0));
    let requests = mock.requests();
    assert_eq!(requests.len(), 4);
    assert_eq!(
        requests[2].form_value("refresh_token"),
        Some(format!("{REFRESH}-1"))
    );
}

#[test]
fn the_cache_holds_only_the_closed_key_set_and_no_plaintext_token_or_skipped_cipher() {
    let mock = ok();
    let home = logged_in(&mock);
    assert_eq!(sync(&home, &[]).status.code(), Some(0));
    let path = home.state_dir().join("vault.json");
    assert_eq!(
        fs::metadata(&path).unwrap().permissions().mode() & 0o777,
        0o600
    );
    let text = fs::read_to_string(&path).unwrap();
    let document: Value = serde_json::from_str(&text).unwrap();
    let keys = |value: &Value| {
        let mut keys: Vec<String> = value.as_object().unwrap().keys().cloned().collect();
        keys.sort();
        keys
    };
    assert_eq!(
        keys(&document),
        ["ciphers", "folders", "synced_at", "user_id", "version"]
    );
    assert_eq!(document["version"], 3);
    assert_eq!(document["user_id"], fixture::USER_ID);
    assert_eq!(
        keys(&document["folders"][0]),
        ["id", "name", "revision_date"]
    );
    // Every cipher of the body is kept as the exact text the server sent, the skipped types, the
    // organization and the trashed ones included (`TM-DISK-1`, `TM-DISK-3`).
    let ciphers = document["ciphers"].as_array().unwrap();
    assert_eq!(ciphers.len(), fixture::CIPHERS);
    for sent in fixture::document()["ciphers"].as_array().unwrap() {
        assert!(text.contains(&sent.to_string()), "{sent}");
    }
    // The server's ciphertext, as the same text.
    for cipher in fixture::kept_cipherstrings() {
        assert!(text.contains(&cipher), "{cipher}");
    }
    // Nothing decrypted (`TM-DISK-2`), no token (`TM-DISK-4`), nothing of the payload outside the
    // folders, the user id and the ciphers.
    let mut forbidden = fixture::plaintexts();
    forbidden.extend(
        [
            ACCESS,
            REFRESH,
            "refresh_token",
            "access_token",
            "profile",
            "email",
            "collections",
            "policies",
            "privateKey",
        ]
        .map(str::to_owned),
    );
    for text_part in forbidden {
        assert!(!text.contains(&text_part), "{text_part}");
    }
    // Only the three files of the state.
    let mut names: Vec<String> = fs::read_dir(home.state_dir())
        .unwrap()
        .map(|entry| entry.unwrap().file_name().into_string().unwrap())
        .collect();
    names.sort();
    assert_eq!(
        names,
        ["account.json", "lock", "session.json", "vault.json"]
    );
}

#[test]
fn a_401_is_retried_once_after_a_second_refresh() {
    let body = fixture::body();
    let mock = Behaviour::syncing(move |call| {
        if call == 0 {
            Reply::json(401, "{}")
        } else {
            Reply::json(200, &body)
        }
    })
    .start();
    let home = logged_in(&mock);
    let out = sync(&home, &["--json"]);
    assert_eq!(out.status.code(), Some(0), "{:?}", stderr_lines(&out));
    assert_eq!((refreshes(&mock), syncs(&mock)), (2, 2));
    let sync_requests: Vec<Request> = mock
        .requests()
        .into_iter()
        .filter(|r| r.path.starts_with("/api/sync"))
        .collect();
    assert_eq!(
        sync_requests[0].header("authorization"),
        Some(format!("Bearer {ACCESS}-1").as_str())
    );
    assert_eq!(
        sync_requests[1].header("authorization"),
        Some(format!("Bearer {ACCESS}-2").as_str())
    );
    assert_eq!(home.stored_refresh_token(), format!("{REFRESH}-2"));
}

#[test]
fn a_second_401_is_sync_failed_after_exactly_two_requests_and_the_cache_is_kept() {
    let mock = Behaviour::syncing(|_| Reply::json(401, "{}")).start();
    let home = logged_in(&mock);
    let planted = plant_cache(&home);
    let out = sync(&home, &["--json"]);
    assert_eq!(out.status.code(), Some(7));
    assert_error(&out, "sync_failed");
    assert_eq!((refreshes(&mock), syncs(&mock)), (2, 2));
    assert_eq!(cache(&home), Some(planted));
}

/// A failing run keeps the previous cache byte for byte.
fn assert_fails(home: &Home, code: &str, exit: i32) -> Output {
    let planted = plant_cache(home);
    let out = sync(home, &["--json"]);
    assert_eq!(
        out.status.code(),
        Some(exit),
        "{code}: {:?}",
        stderr_lines(&out)
    );
    assert_error(&out, code);
    assert_eq!(cache(home), Some(planted), "{code}");
    out
}

#[test]
fn a_rejected_refresh_token_is_exit_6_and_everything_is_kept() {
    let mock = Behaviour::refusing(|_| Reply::json(400, r#"{"error":"invalid_grant"}"#)).start();
    let home = logged_in(&mock);
    assert_fails(&home, "session_expired", 6);
    assert_eq!(syncs(&mock), 0);
    assert_eq!(home.stored_refresh_token(), REFRESH_0);
}

#[test]
fn a_different_missing_or_unusable_account_key_is_exit_6_and_nothing_is_written() {
    let other = "2.AAAAAAAAAAAAAAAAAAAAAA==|AAAAAAAAAAAAAAAAAAAAAA==|AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=";
    for key in [Some(other), None, Some("not a cipherstring")] {
        let mock = Behaviour::serving(fixture::body_with_profile_key(key)).start();
        let home = logged_in(&mock);
        assert_fails(&home, "session_expired", 6);
        // The refresh was made and rotated the session, which is kept (`cli-surface.md` 9).
        assert_eq!(home.stored_refresh_token(), format!("{REFRESH}-1"));
    }
}

#[test]
fn a_server_that_cannot_be_reached_is_exit_7() {
    let port = {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        listener.local_addr().unwrap().port()
    };
    let home = StateHome::new();
    home.seed_logged_in_for(
        &format!("http://127.0.0.1:{port}"),
        &fixture::profile_key(),
        REFRESH_0,
    );
    let home = Home::over(home);
    let planted = plant_cache(&home);
    let out = sync(&home, &["--json"]);
    assert_eq!(out.status.code(), Some(7));
    assert_error(&out, "server_unreachable");
    assert_eq!(
        error_of(&out)["error"]["message"],
        "cannot reach the server. Check the network, then run: tyr vault sync"
    );
    assert_eq!(cache(&home), Some(planted));
}

#[test]
fn a_429_on_the_sync_or_on_the_refresh_is_rate_limited_with_the_sync_message() {
    let on_sync = Behaviour::syncing(|_| Reply::json(429, "{}")).start();
    let on_refresh = Behaviour::refusing(|_| Reply::json(429, "{}")).start();
    for mock in [on_sync, on_refresh] {
        let home = logged_in(&mock);
        let out = assert_fails(&home, "rate_limited", 7);
        assert_eq!(error_of(&out)["error"]["message"], RATE_MESSAGE);
        let human = sync(&home, &[]);
        assert_eq!(
            String::from_utf8(human.stderr).unwrap(),
            format!("tyr: {RATE_MESSAGE}\n")
        );
    }
}

#[test]
fn an_answer_that_is_not_understood_is_sync_failed() {
    let broken: [Reply; 6] = [
        Reply::json(500, "{}"),
        Reply::json(404, "{}"),
        Reply::json(403, "{}"),
        Reply::text(200, "text/html", "<html>an error page</html>"),
        Reply::json(200, r#"{"folders":[],"profile":{}}"#),
        Reply::redirect(302, "http://127.0.0.1:9/api/sync"),
    ];
    for reply in broken {
        let mock = Behaviour::syncing(move |_| reply.clone()).start();
        let home = logged_in(&mock);
        assert_fails(&home, "sync_failed", 7);
    }
    // The refresh answer itself is not understood.
    for reply in [
        Reply::json(500, "{}"),
        Reply::text(200, "text/html", "<html>x</html>"),
        Reply::json(200, "{}"),
    ] {
        let mock = Behaviour::refusing(move |_| reply.clone()).start();
        let home = logged_in(&mock);
        assert_fails(&home, "sync_failed", 7);
        assert_eq!(syncs(&mock), 0);
    }
}

#[test]
fn a_cache_that_cannot_be_written_is_sync_failed_and_the_old_one_is_kept() {
    let mock = ok();
    let home = logged_in(&mock);
    // The target is a non-empty directory: the rename fails with an I/O error.
    home.ensure_dir();
    make_dir(&home.state_dir().join("vault.json"));
    fs::write(home.state_dir().join("vault.json").join("keep"), b"x").unwrap();
    let out = sync(&home, &["--json"]);
    assert_eq!(out.status.code(), Some(7));
    assert_error(&out, "sync_failed");
    assert!(home.state_dir().join("vault.json").join("keep").exists());
    let leftovers = fs::read_dir(home.state_dir())
        .unwrap()
        .filter(|entry| {
            entry
                .as_ref()
                .unwrap()
                .file_name()
                .to_string_lossy()
                .contains(".tmp.")
        })
        .count();
    assert_eq!(leftovers, 0);
}

#[test]
fn not_logged_in_is_exit_3_before_any_network_use() {
    let mock = ok();
    let home = Home::over(StateHome::new());
    let out = sync(&home, &["--json"]);
    assert_eq!(out.status.code(), Some(3));
    assert_error(&out, "not_logged_in");
    // An account without a session is logged out as well.
    home.seed_account();
    let out = sync(&home, &["--json"]);
    assert_eq!(out.status.code(), Some(3));
    assert_error(&out, "not_logged_in");
    assert!(mock.requests().is_empty());
    assert_eq!(mock.connections(), 0);
}

#[test]
fn an_unsafe_state_is_exit_22() {
    let mock = ok();
    let home = logged_in(&mock);
    fs::set_permissions(home.state_dir(), fs::Permissions::from_mode(0o755)).unwrap();
    let out = sync(&home, &["--json"]);
    assert_eq!(out.status.code(), Some(22));
    assert_error(&out, "state_unsafe");
    assert!(
        error_of(&out)["error"]["message"]
            .as_str()
            .unwrap()
            .contains("unsafe ownership or permissions")
    );
    assert!(mock.requests().is_empty());
    fs::set_permissions(home.state_dir(), fs::Permissions::from_mode(0o700)).unwrap();
}

#[test]
fn an_entry_that_cannot_be_held_is_left_out_with_a_count_only_warning() {
    let mut body = fixture::document();
    let mut cipher = fixture::login_item("10000000-0000-4000-8000-0000000000aa");
    cipher["name"] = json!("not a cipherstring");
    body["ciphers"].as_array_mut().unwrap().push(cipher);
    let mock = Behaviour::serving(body.to_string()).start();
    let home = logged_in(&mock);

    let out = sync(&home, &["--json"]);
    assert_eq!(out.status.code(), Some(0));
    let document = json_of(&out.stdout);
    assert_valid("vault_sync", &document);
    assert_eq!(document["items"], fixture::KEPT_ITEMS);
    assert_eq!(
        stderr_lines(&out),
        [r#"{"warning":{"message":"1 entry could not be read and was left out"}}"#]
    );

    let out = sync(&home, &[]);
    assert_eq!(out.status.code(), Some(0));
    assert_eq!(
        String::from_utf8(out.stdout).unwrap(),
        "synced 2 items, 1 folder\n"
    );
    assert_eq!(
        String::from_utf8(out.stderr).unwrap(),
        "tyr: warning: 1 entry could not be read and was left out\n"
    );

    // Several entries, in the plural; the counts still exclude them.
    for index in 0..2 {
        let mut cipher =
            fixture::login_item(&format!("10000000-0000-4000-8000-00000000011{index}"));
        cipher["login"]["password"] = json!("x");
        body["ciphers"].as_array_mut().unwrap().push(cipher);
    }
    let mock = Behaviour::serving(body.to_string()).start();
    let home = logged_in(&mock);
    let out = sync(&home, &[]);
    assert_eq!(
        String::from_utf8(out.stderr).unwrap(),
        "tyr: warning: 3 entries could not be read and were left out\n"
    );
}

#[test]
fn neither_token_nor_cipherstring_reaches_stdout_or_stderr_even_at_trace() {
    let secrets: Vec<String> = {
        let mut all = fixture::kept_cipherstrings();
        all.push(fixture::profile_key());
        all.extend(fixture::plaintexts());
        all.extend([ACCESS, REFRESH].map(str::to_owned));
        all
    };
    for args in [&["vault", "sync"][..], &["vault", "sync", "--json"][..]] {
        let mock = ok();
        let home = logged_in(&mock);
        let out = tyr_state_env(
            &home.agent.sock(),
            home.path(),
            args,
            &[("TYR_LOG", "trace")],
        );
        assert_eq!(out.status.code(), Some(0));
        let all = [out.stdout.as_slice(), out.stderr.as_slice()].concat();
        let text = String::from_utf8_lossy(&all);
        for secret in &secrets {
            assert!(!text.contains(secret.as_str()), "{args:?}: {secret}");
        }
        assert!(!text.contains("REFRESH-TOKEN-0"));
    }
    // The same for a failure.
    let mock = Behaviour::syncing(|_| Reply::json(500, "SYNTHETIC-ACCESS-TOKEN-body")).start();
    let home = logged_in(&mock);
    let out = tyr_state_env(
        &home.agent.sock(),
        home.path(),
        &["vault", "sync", "--json"],
        &[("TYR_LOG", "trace")],
    );
    assert_eq!(out.status.code(), Some(7));
    let all = [out.stdout.as_slice(), out.stderr.as_slice()].concat();
    let text = String::from_utf8_lossy(&all);
    for secret in &secrets {
        assert!(!text.contains(secret.as_str()), "{secret}");
    }
}

#[test]
fn it_takes_no_flag_of_its_own() {
    let mock = ok();
    let home = logged_in(&mock);
    let out = sync(&home, &["--nope"]);
    assert_eq!(out.status.code(), Some(2));
    assert!(mock.requests().is_empty());
}

fn blob_cipher(id: &str) -> Value {
    let mut cipher = fixture::login_item(id);
    cipher["name"] = json!(null);
    cipher["notes"] = json!(null);
    cipher["login"] = json!(null);
    cipher["data"] = json!(r#"{"format_version":1,"wrapped_cek":"2.x","envelope":"AA=="}"#);
    cipher
}

#[test]
fn blob_ciphers_are_kept_counted_on_their_own_and_warned_about_with_the_count_only() {
    for (blobs, message) in [
        (
            1,
            "1 item is stored in a format tyr cannot read yet and was left out",
        ),
        (
            2,
            "2 items are stored in a format tyr cannot read yet and were left out",
        ),
    ] {
        let mut body = fixture::document();
        for index in 0..blobs {
            let id = format!("50000000-0000-4000-8000-00000000000{index}");
            body["ciphers"]
                .as_array_mut()
                .unwrap()
                .push(blob_cipher(&id));
        }
        let mock = Behaviour::serving(body.to_string()).start();
        let home = logged_in(&mock);
        let out = sync(&home, &["--json"]);
        assert_eq!(out.status.code(), Some(0), "{:?}", stderr_lines(&out));
        let document = json_of(&out.stdout);
        assert_valid("vault_sync", &document);
        // Not a read item, and not a damaged entry.
        assert_eq!(document["items"], fixture::KEPT_ITEMS);
        let warnings = stderr_lines(&out);
        assert_eq!(warnings.len(), 1, "{warnings:?}");
        let warning: Value = serde_json::from_str(&warnings[0]).unwrap();
        assert_eq!(warning["warning"]["message"], message);
        // The cache holds every one of them, as sent.
        let kept = fs::read_to_string(home.state_dir().join("vault.json")).unwrap();
        assert!(kept.contains(&blob_cipher("50000000-0000-4000-8000-000000000000").to_string()));
        // The human form says the same, with the usual prefix.
        let human = sync(&home, &[]);
        let lines = stderr_lines(&human);
        assert_eq!(lines, [format!("tyr: warning: {message}")]);
    }
}

#[test]
fn a_damaged_entry_and_a_blob_are_two_separate_warnings() {
    let mut body = fixture::document();
    let mut damaged = fixture::login_item("50000000-0000-4000-8000-0000000000d0");
    damaged["name"] = json!("not a cipherstring");
    body["ciphers"].as_array_mut().unwrap().push(damaged);
    body["ciphers"]
        .as_array_mut()
        .unwrap()
        .push(blob_cipher("50000000-0000-4000-8000-0000000000b0"));
    let mock = Behaviour::serving(body.to_string()).start();
    let home = logged_in(&mock);
    let out = sync(&home, &[]);
    assert_eq!(out.status.code(), Some(0), "{:?}", stderr_lines(&out));
    assert_eq!(
        stderr_lines(&out),
        [
            "tyr: warning: 1 entry could not be read and was left out",
            "tyr: warning: 1 item is stored in a format tyr cannot read yet and was left out",
        ]
    );
}

#[test]
fn a_trashed_cipher_is_kept_and_neither_counted_nor_warned_about() {
    let mut body = fixture::document();
    let mut trashed = fixture::login_item("50000000-0000-4000-8000-0000000000c0");
    trashed["deletedDate"] = json!("2026-01-14T00:00:00Z");
    // Even one the view could not read does not fail the sync.
    let mut odd = trashed.clone();
    odd["id"] = json!("50000000-0000-4000-8000-0000000000c1");
    odd["name"] = json!(5);
    body["ciphers"].as_array_mut().unwrap().push(trashed);
    body["ciphers"].as_array_mut().unwrap().push(odd);
    let mock = Behaviour::serving(body.to_string()).start();
    let home = logged_in(&mock);
    let out = sync(&home, &["--json"]);
    assert_eq!(out.status.code(), Some(0), "{:?}", stderr_lines(&out));
    assert_eq!(json_of(&out.stdout)["items"], fixture::KEPT_ITEMS);
    assert_eq!(out.stderr, [] as [u8; 0]);
}

#[test]
fn a_sync_against_a_held_lock_is_state_busy_and_sends_nothing() {
    let mock = ok();
    let home = Home::waiting(seeded(&mock), SHORT);
    let planted = plant_cache(&home);
    let guard = home.hold_lock();
    let out = sync(&home, &["--json"]);
    assert_eq!(out.status.code(), Some(18), "{:?}", stderr_lines(&out));
    assert_error(&out, "state_busy");
    assert!(paths(&mock).is_empty(), "nothing was sent");
    assert_eq!(cache(&home), Some(planted));
    assert_eq!(home.stored_refresh_token(), REFRESH_0);
    drop(guard);
}

#[test]
fn a_sync_waits_for_the_lock_and_runs_when_it_is_released() {
    let mock = ok();
    let home = logged_in(&mock);
    let guard = home.hold_lock();
    let (path, sock) = (home.path().to_owned(), home.agent.sock());
    let out = released_during(guard, move || {
        tyr_state(&sock, &path, &["vault", "sync", "--json"])
    });
    assert_eq!(out.status.code(), Some(0), "{:?}", stderr_lines(&out));
    assert_eq!(syncs(&mock), 1);
    assert!(cache(&home).is_some());
}

#[test]
fn a_lock_file_nobody_holds_blocks_nothing_and_a_reader_is_not_blocked_by_a_holder() {
    let mock = ok();
    let home = Home::waiting(seeded(&mock), SHORT);
    drop(home.hold_lock());
    assert!(home.state_dir().join("lock").exists());
    assert_eq!(sync(&home, &["--json"]).status.code(), Some(0));
    let guard = home.hold_lock();
    for args in [
        &["vault", "status", "--json"][..],
        &["auth", "status", "--json"],
    ] {
        let out = tyr_state(&home.agent.sock(), home.path(), args);
        assert_eq!(out.status.code(), Some(0), "{args:?}");
    }
    drop(guard);
}

#[test]
fn a_sync_that_waited_behind_a_logout_is_not_logged_in_and_sends_nothing() {
    let mock = ok();
    let home = logged_in(&mock);
    let guard = home.hold_lock();
    let (path, sock) = (home.path().to_owned(), home.agent.sock());
    let waiting = std::thread::spawn(move || tyr_state(&sock, &path, &["vault", "sync", "--json"]));
    std::thread::sleep(Duration::from_millis(400));
    assert!(!waiting.is_finished(), "it did not wait for the lock");
    // The holder is the logout: it deletes the session, then lets go.
    fs::remove_file(home.state_dir().join("session.json")).unwrap();
    drop(guard);
    let out = waiting.join().unwrap();
    assert_error(&out, "not_logged_in");
    assert_eq!(out.status.code(), Some(3));
    assert_eq!(paths(&mock), [] as [String; 0]);
}

/// Two `sync` requests at once make one `/sync` (P4 of #192, W4).
#[test]
fn a_sync_joins_the_running_one() {
    let body = fixture::body();
    let mock = Behaviour::syncing(move |_| {
        std::thread::sleep(Duration::from_millis(700));
        Reply::json(200, &body)
    })
    .start();
    let home = logged_in(&mock);
    let (path, sock) = (home.path().to_owned(), home.agent.sock());
    let first = std::thread::spawn(move || tyr_state(&sock, &path, &["vault", "sync", "--json"]));
    std::thread::sleep(Duration::from_millis(200));
    let second = sync(&home, &["--json"]);
    let first = first.join().unwrap();
    assert_eq!(first.status.code(), Some(0), "{:?}", stderr_lines(&first));
    assert_eq!(second.status.code(), Some(0), "{:?}", stderr_lines(&second));
    assert_eq!(first.stdout, second.stdout);
    assert_eq!((refreshes(&mock), syncs(&mock)), (1, 1));
}

/// `local-state.md` section 10.1, until #196: the sign-out waits for the sync that holds the lock
/// and then deletes what it wrote.
#[test]
fn a_sign_out_during_a_sync_waits_and_leaves_no_cache_and_no_session() {
    let body = fixture::body();
    let mock = Behaviour::syncing(move |_| {
        std::thread::sleep(Duration::from_millis(700));
        Reply::json(200, &body)
    })
    .start();
    let home = logged_in(&mock);
    let (path, sock) = (home.path().to_owned(), home.agent.sock());
    let syncing = std::thread::spawn(move || tyr_state(&sock, &path, &["vault", "sync"]));
    std::thread::sleep(Duration::from_millis(300));
    let out = tyr_state(&home.agent.sock(), home.path(), &["auth", "logout"]);
    assert_eq!(out.status.code(), Some(0), "{:?}", stderr_lines(&out));
    assert_eq!(syncing.join().unwrap().status.code(), Some(0));
    assert_eq!(cache(&home), None);
    assert!(!home.state_dir().join("session.json").exists());
}

#[test]
fn a_sign_out_that_gives_up_on_a_running_sync_deletes_nothing() {
    let body = fixture::body();
    let mock = Behaviour::syncing(move |_| {
        std::thread::sleep(Duration::from_millis(1500));
        Reply::json(200, &body)
    })
    .start();
    let home = Home::waiting(seeded(&mock), SHORT);
    let (path, sock) = (home.path().to_owned(), home.agent.sock());
    let syncing = std::thread::spawn(move || tyr_state(&sock, &path, &["vault", "sync"]));
    std::thread::sleep(Duration::from_millis(400));
    let out = tyr_state(
        &home.agent.sock(),
        home.path(),
        &["auth", "logout", "--json"],
    );
    assert_eq!(out.status.code(), Some(18), "{:?}", stderr_lines(&out));
    assert_error(&out, "state_busy");
    assert_eq!(syncing.join().unwrap().status.code(), Some(0));
    assert!(home.state_dir().join("session.json").exists());
    assert!(cache(&home).is_some());
}
