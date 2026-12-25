//! `tyr folder create` through the real binary, the real agent in process (it really encrypts
//! and decrypts) and a scripted mock of the server. The accounts are the two of `vectors.json`.
//! Every test passes `--no-prompt` or `--password-stdin`, so `/dev/tty` is never opened.
//! Synthetic values only (`TM-LEAK-7`).

use std::fs;
use std::process::Output;
use std::sync::{Arc, Mutex};

use serde_json::{Value, json};

use crate::auth_login::mock::{Mock, Reply, Request};
use crate::auth_login::vectors::{self, Account};
use crate::harness::{
    FakePinentry, LONG_LOCK_WAIT, RealAgent, SHORT_LOCK_WAIT, StateHome, assert_error,
    assert_valid, error_of, example, json_of, make_dir, no_socket, stderr_lines, tyr_state,
    tyr_stdin, vector_snapshot,
};

pub const NEW_ID: &str = "f0000002-4f50-4a61-8b72-93a4b5c6d7e8";
pub const TYPED: &str = "Synthetic Typed Folder 7c21";

/// What the mock answers to `/api/sync`.
struct Script {
    sync: Reply,
}

/// An answer that echoes the name that was sent, as the server does.
pub fn echo(request: &Request) -> Reply {
    let name = json_of(&request.body)["name"].as_str().unwrap().to_owned();
    // A create answers with a new ID; a rename answers with the ID of its path.
    let id = request
        .path
        .strip_prefix("/api/folders/")
        .map_or_else(|| NEW_ID.to_owned(), str::to_owned);
    Reply::json(
        200,
        &json!({"id": id, "name": name, "object": "folder",
                "revisionDate": "2026-02-01T00:00:00Z"})
        .to_string(),
    )
}

pub enum Post {
    Echo,
    Fixed(Reply),
    /// Echo the name, but first damage the cache file at the path set later: the cache update
    /// that follows an accepted write then fails.
    DamageCache(Arc<Mutex<Option<std::path::PathBuf>>>),
}

pub struct World {
    pub agent: RealAgent,
    pub home: StateHome,
    pub mock: Mock,
    pub account: Account,
}

impl World {
    pub fn new(account: Account, posts: Vec<Post>) -> Self {
        Self::build(account, posts, None, true, true)
    }

    pub fn build(
        account: Account,
        posts: Vec<Post>,
        sync: Option<Reply>,
        unlocked: bool,
        cached: bool,
    ) -> Self {
        Self::build_on(account, posts, sync, unlocked, cached, RealAgent::start)
    }

    /// [`Self::build`] with the agent that `start` starts.
    fn build_on(
        account: Account,
        posts: Vec<Post>,
        sync: Option<Reply>,
        unlocked: bool,
        cached: bool,
        start: fn(&StateHome) -> RealAgent,
    ) -> Self {
        let sync = sync.unwrap_or_else(|| {
            Reply::json(
                200,
                &json!({"profile": {"key": account.protected_key, "id": NEW_ID},
                        "folders": [], "ciphers": []})
                .to_string(),
            )
        });
        let script = Arc::new(Script { sync });
        let posts = Arc::new(Mutex::new(posts));
        let handler_script = Arc::clone(&script);
        let refreshes = Mutex::new(0_usize);
        let mock = Mock::start(move |request: &Request| match request.path.as_str() {
            "/identity/connect/token" => {
                let count = {
                    let mut held = refreshes.lock().unwrap();
                    *held += 1;
                    *held
                };
                Reply::json(
                    200,
                    &json!({"access_token": format!("SYNTHETIC-ACCESS-{count}"),
                            "refresh_token": format!("SYNTHETIC-REFRESH-{count}"),
                            "expires_in": 7200, "token_type": "Bearer"})
                    .to_string(),
                )
            }
            path if path.starts_with("/api/folders") => {
                let mut posts = posts.lock().unwrap();
                let next = if posts.len() > 1 {
                    posts.remove(0)
                } else {
                    match &posts[0] {
                        Post::Echo => Post::Echo,
                        Post::Fixed(reply) => Post::Fixed(reply.clone()),
                        Post::DamageCache(path) => Post::DamageCache(Arc::clone(path)),
                    }
                };
                match next {
                    Post::Echo => echo(request),
                    Post::Fixed(reply) => reply,
                    Post::DamageCache(path) => {
                        let path = path.lock().unwrap().clone().unwrap();
                        // A directory where the cache file goes: the rename that replaces it fails.
                        fs::remove_file(&path).unwrap();
                        fs::create_dir(&path).unwrap();
                        echo(request)
                    }
                }
            }
            p if p.starts_with("/api/sync") => handler_script.sync.clone(),
            _ => Reply::json(404, "{}"),
        });
        let home = StateHome::new();
        home.seed_vector_account_on(&account, &mock.http_url());
        if cached {
            home.seed_snapshot(&vector_snapshot(&account));
        }
        let world = Self {
            agent: start(&home),
            home,
            mock,
            account,
        };
        if unlocked {
            let out = world.run_with(
                &["vault", "unlock", "--password-stdin"],
                &format!("{}\n", world.account.password),
                &[],
            );
            assert_eq!(out.status.code(), Some(0));
        }
        world
    }

    pub fn run_with(&self, args: &[&str], stdin: &str, env: &[(&str, &str)]) -> Output {
        tyr_stdin(
            &self.agent.sock(),
            self.home.path(),
            args,
            env,
            stdin.as_bytes(),
        )
    }

    pub fn create(&self, name: &str) -> Output {
        self.run_with(
            &["--no-prompt", "--json", "folder", "create", name],
            "",
            &[],
        )
    }

    pub fn requests(&self, path: &str) -> Vec<Request> {
        self.mock
            .requests()
            .into_iter()
            .filter(|request| request.path.starts_with(path))
            .collect()
    }

    pub fn cache_text(&self) -> String {
        fs::read_to_string(self.home.state_dir().join("vault.json")).unwrap()
    }

    pub fn cache(&self) -> Value {
        serde_json::from_str(&self.cache_text()).unwrap()
    }

    pub fn list(&self) -> Value {
        let out = self.run_with(&["--no-prompt", "folder", "list", "--json"], "", &[]);
        assert_eq!(out.status.code(), Some(0));
        json_of(&out.stdout)
    }

    pub fn state(&self) -> String {
        let out = self.run_with(&["vault", "status", "--json"], "", &[]);
        json_of(&out.stdout)["state"].as_str().unwrap().to_owned()
    }
}

fn accounts() -> [Account; 2] {
    [vectors::pbkdf2(), vectors::argon2id()]
}

pub fn fixed(reply: Reply) -> Vec<Post> {
    vec![Post::Fixed(reply)]
}

pub fn html(status: u16) -> Reply {
    Reply::text(status, "text/html", "<html></html>")
}

#[test]
fn a_create_encrypts_in_the_agent_sends_one_request_and_the_folder_is_listed_at_once() {
    for account in accounts() {
        let world = World::new(account, vec![Post::Echo]);
        let before = world.cache();
        let out = world.create(TYPED);
        assert_eq!(
            out.status.code(),
            Some(0),
            "{}: {:?}",
            world.account.suffix,
            stderr_lines(&out)
        );
        assert_eq!(out.stderr, [] as [u8; 0]);
        let document = json_of(&out.stdout);
        assert_valid("folder_create", &document);
        assert_eq!(document, json!({"id": NEW_ID}));
        assert_valid("folder_create", &example("folder-create"));
        // The server saw the refresh and one POST, and the sync was never asked.
        let posts = world.requests("/api/folders");
        assert_eq!(posts.len(), 1);
        assert_eq!(posts[0].method, "POST");
        assert_eq!(
            posts[0].header("authorization"),
            Some("Bearer SYNTHETIC-ACCESS-1")
        );
        assert!(world.requests("/api/sync").is_empty());
        // The body is `{"name": <type 2 cipherstring>}` and never holds the typed name.
        let body = json_of(&posts[0].body);
        assert_eq!(body.as_object().unwrap().len(), 1);
        let name = body["name"].as_str().unwrap();
        assert!(name.starts_with("2."), "{name}");
        assert!(!String::from_utf8_lossy(&posts[0].body).contains(TYPED));
        // The cache: the folder is added, every other entry is the same text, nothing else moved.
        let after = world.cache();
        assert_eq!(after["synced_at"], before["synced_at"]);
        assert_eq!(after["user_id"], before["user_id"]);
        assert_eq!(after["ciphers"], before["ciphers"]);
        assert_eq!(after["folders"].as_array().unwrap().len(), 2);
        assert_eq!(after["folders"][0], before["folders"][0]);
        assert_eq!(after["folders"][1]["id"], NEW_ID);
        // The agent really encrypted it: the list shows the typed name.
        let listed = world.list();
        assert!(
            listed
                .as_array()
                .unwrap()
                .iter()
                .any(|f| f["id"] == NEW_ID && f["name"] == TYPED),
            "{listed}"
        );
    }
}

#[test]
fn the_human_line_names_the_id_and_never_the_name() {
    let world = World::new(vectors::pbkdf2(), vec![Post::Echo]);
    let out = world.run_with(&["--no-prompt", "folder", "create", TYPED], "", &[]);
    assert_eq!(out.status.code(), Some(0));
    assert_eq!(
        String::from_utf8(out.stdout).unwrap(),
        format!("created {NEW_ID}\n")
    );
}

#[test]
fn a_name_a_folder_has_is_folder_exists_with_nothing_sent_and_nothing_changed() {
    let account = vectors::pbkdf2();
    let held = account.folder_plain.clone();
    for typed in [held.clone(), held.to_uppercase(), held.to_lowercase()] {
        let world = World::new(account.clone(), vec![Post::Echo]);
        let before = world.cache_text();
        let out = world.create(&typed);
        assert_error(&out, "folder_exists");
        assert_eq!(out.status.code(), Some(19));
        assert_eq!(error_of(&out), example("error-exit-19-folder_exists"));
        assert!(world.mock.requests().is_empty(), "nothing was sent");
        assert_eq!(world.cache_text(), before);
    }
    // No trimming and no substring.
    let world = World::new(account, vec![Post::Echo]);
    for typed in [format!("{held} "), held[..held.len() - 1].to_owned()] {
        assert_eq!(world.create(&typed).status.code(), Some(0), "{typed:?}");
    }
}

#[test]
fn an_empty_name_is_a_usage_error_before_any_state_or_agent() {
    let out = tyr_stdin(
        no_socket(),
        std::path::Path::new("/nonexistent/state-home"),
        &["folder", "create", ""],
        &[],
        b"",
    );
    assert_eq!(out.status.code(), Some(2));
    assert_error_json(&out, "usage");
}

/// The human form of an error: one line on stderr, with the prefix and no echo of the input.
fn assert_error_json(out: &Output, _code: &str) {
    let text = String::from_utf8_lossy(&out.stderr).into_owned();
    assert_eq!(text.lines().count(), 1, "{text}");
    assert!(text.starts_with("tyr: "));
}

#[test]
fn the_check_order_stops_at_each_step() {
    // Not logged in: the agent says so, exit 3.
    let home = StateHome::new();
    let agent = RealAgent::start(&home);
    let out = tyr_stdin(
        &agent.sock(),
        home.path(),
        &["--json", "folder", "create", "x"],
        &[],
        b"",
    );
    assert_error(&out, "not_logged_in");
    // No cache: exit 14, from the agent.
    let world = World::build(vectors::pbkdf2(), vec![Post::Echo], None, true, false);
    let out = world.create("x");
    assert_error(&out, "not_synced");
    assert_eq!(out.status.code(), Some(14));
    // No agent: exit 11. A locked vault with no prompt: exit 4, nothing sent.
    let world = World::build(vectors::pbkdf2(), vec![Post::Echo], None, false, true);
    let out = world.create("x");
    assert_error(&out, "vault_locked");
    assert_eq!(out.status.code(), Some(4));
    assert!(world.mock.requests().is_empty());
    let out = tyr_stdin(
        no_socket(),
        world.home.path(),
        &["--no-prompt", "--json", "folder", "create", "x"],
        &[],
        b"",
    );
    assert_error(&out, "agent_unavailable");
    assert!(world.mock.requests().is_empty());
}

#[test]
fn a_401_refreshes_once_and_repeats_once_and_a_second_401_is_session_expired() {
    let world = World::new(vectors::pbkdf2(), vec![Post::Fixed(html(401)), Post::Echo]);
    let out = world.create(TYPED);
    assert_eq!(out.status.code(), Some(0), "{:?}", stderr_lines(&out));
    let posts = world.requests("/api/folders");
    assert_eq!(posts.len(), 2);
    assert_eq!(
        posts[0].header("authorization"),
        Some("Bearer SYNTHETIC-ACCESS-1")
    );
    assert_eq!(
        posts[1].header("authorization"),
        Some("Bearer SYNTHETIC-ACCESS-2")
    );

    let world = World::new(vectors::pbkdf2(), fixed(html(401)));
    let before = world.cache_text();
    let out = world.create(TYPED);
    assert_error(&out, "session_expired");
    assert_eq!(out.status.code(), Some(6));
    assert_eq!(world.requests("/api/folders").len(), 2);
    assert_eq!(world.cache_text(), before);
}

#[test]
fn a_json_400_is_write_rejected_after_one_sync_and_the_cache_is_the_synced_one() {
    let world = World::new(
        vectors::pbkdf2(),
        fixed(Reply::json(400, r#"{"message":"Invalid folder"}"#)),
    );
    let out = world.create(TYPED);
    assert_error(&out, "write_rejected");
    assert_eq!(out.status.code(), Some(20));
    assert_eq!(error_of(&out), example("error-exit-20-write_rejected"));
    assert_eq!(
        world.requests("/api/folders").len(),
        1,
        "nothing is retried"
    );
    assert_eq!(world.requests("/api/sync").len(), 1);
    // The ordinary sync replaced the cache: the sync body has no folders.
    assert_eq!(world.cache()["folders"], json!([]));
}

#[test]
fn a_rejection_whose_sync_fails_says_so_and_keeps_the_cache() {
    let world = World::build(
        vectors::pbkdf2(),
        fixed(Reply::json(422, "{}")),
        Some(Reply::json(500, "{}")),
        true,
        true,
    );
    let before = world.cache_text();
    let out = world.create(TYPED);
    assert_error(&out, "write_rejected");
    let message = error_of(&out)["error"]["message"]
        .as_str()
        .unwrap()
        .to_owned();
    assert_eq!(
        message,
        "the server rejected the change. Run: tyr vault sync, then run the command again."
    );
    assert_eq!(world.cache_text(), before);
}

#[test]
fn a_html_400_is_an_internal_error_nothing_applied_no_sync() {
    let world = World::new(vectors::pbkdf2(), fixed(html(400)));
    let out = world.create(TYPED);
    assert_error(&out, "internal");
    assert_eq!(out.status.code(), Some(1));
    assert!(world.requests("/api/sync").is_empty());
}

#[test]
fn a_429_and_an_unreachable_server_changed_nothing_and_are_exit_7() {
    let world = World::new(vectors::pbkdf2(), fixed(Reply::json(429, "{}")));
    let out = world.create(TYPED);
    assert_error(&out, "rate_limited");
    assert_eq!(out.status.code(), Some(7));
    assert_eq!(
        error_of(&out)["error"]["message"],
        "the server is limiting requests; nothing was changed. Wait a minute, then run the command again."
    );
    assert_eq!(world.requests("/api/folders").len(), 1);

    // Nothing listens: the refresh already fails, so nothing was sent.
    let account = vectors::pbkdf2();
    let home = StateHome::new();
    let port = {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        listener.local_addr().unwrap().port()
    };
    home.seed_vector_account_on(&account, &format!("http://127.0.0.1:{port}"));
    home.seed_snapshot(&vector_snapshot(&account));
    let agent = RealAgent::start(&home);
    let unlocked = tyr_stdin(
        &agent.sock(),
        home.path(),
        &["vault", "unlock", "--password-stdin"],
        &[],
        format!("{}\n", account.password).as_bytes(),
    );
    assert_eq!(unlocked.status.code(), Some(0));
    let out = tyr_stdin(
        &agent.sock(),
        home.path(),
        &["--no-prompt", "--json", "folder", "create", TYPED],
        &[],
        b"",
    );
    assert_error(&out, "server_unreachable");
    assert_eq!(out.status.code(), Some(7));
}

#[test]
fn an_unknown_outcome_is_exit_21_never_retried_syncs_nothing_and_leaves_the_cache() {
    for reply in [
        Reply::json(500, "{}"),
        html(502),
        Reply::redirect(302, "/elsewhere"),
    ] {
        let status = reply.status;
        let world = World::new(vectors::pbkdf2(), fixed(reply));
        let before = world.cache_text();
        let out = world.create(TYPED);
        assert_error(&out, "outcome_unknown");
        assert_eq!(out.status.code(), Some(21), "{status}");
        assert_eq!(error_of(&out), example("error-exit-21-outcome_unknown"));
        assert_eq!(world.requests("/api/folders").len(), 1, "{status}");
        assert!(world.requests("/api/sync").is_empty(), "{status}");
        assert_eq!(world.cache_text(), before);
    }
}

#[test]
fn an_unparseable_2xx_is_a_success_with_a_null_id_that_runs_the_follow_up_sync() {
    let world = World::new(vectors::pbkdf2(), fixed(Reply::json(200, "{}")));
    let out = world.create(TYPED);
    assert_eq!(out.status.code(), Some(0), "{:?}", stderr_lines(&out));
    let document = json_of(&out.stdout);
    assert_valid("folder_create", &document);
    assert_eq!(document, json!({"id": null}));
    assert_eq!(out.stderr, [] as [u8; 0], "no warning when the sync worked");
    assert_eq!(
        world.requests("/api/folders").len(),
        1,
        "a create is never repeated"
    );
    assert_eq!(world.requests("/api/sync").len(), 1);

    // The warning only when that sync fails.
    let world = World::build(
        vectors::pbkdf2(),
        fixed(Reply::json(200, "not json")),
        Some(Reply::json(500, "{}")),
        true,
        true,
    );
    let out = world.create(TYPED);
    assert_eq!(out.status.code(), Some(0));
    assert_eq!(json_of(&out.stdout), json!({"id": null}));
    let warning: Value = json_of(stderr_lines(&out).last().unwrap().as_bytes());
    assert_eq!(
        warning["warning"]["message"],
        "the change was saved, but the local cache could not be updated. Run: tyr vault sync"
    );
}

/// The agent skips the notification of its own write, so a write whose result the cache may not
/// show asks for one sync itself: an unknown outcome, and an accepted one whose sync failed. The
/// channel is never had here: the mock answers its upgrade with `404`.
#[test]
fn a_write_the_cache_may_not_show_is_followed_by_one_sync_when_the_channel_is_on() {
    for (reply, syncs) in [
        (Reply::json(500, "{}"), 1),
        // The follow-up sync of the write fails, and then the one of the hint.
        (Reply::json(200, "not json"), 2),
    ] {
        let sync = (syncs == 2).then(|| Reply::json(500, "{}"));
        let world = World::build_on(
            vectors::pbkdf2(),
            fixed(reply),
            sync,
            true,
            true,
            RealAgent::start_listening,
        );
        world.create(TYPED);
        let started = std::time::Instant::now();
        while world.requests("/api/sync").len() < syncs {
            assert!(started.elapsed().as_secs() < 10, "no sync after the write");
            std::thread::sleep(std::time::Duration::from_millis(20));
        }
    }
}

#[test]
fn a_cache_that_cannot_be_updated_after_an_accepted_write_is_exit_0_with_the_warning() {
    let path = Arc::new(Mutex::new(None));
    let world = World::new(
        vectors::pbkdf2(),
        vec![Post::DamageCache(Arc::clone(&path))],
    );
    let cache = world.home.state_dir().join("vault.json");
    *path.lock().unwrap() = Some(cache.clone());
    let out = world.create(TYPED);
    assert_eq!(out.status.code(), Some(0), "{:?}", stderr_lines(&out));
    assert_eq!(json_of(&out.stdout), json!({"id": NEW_ID}));
    let warning: Value = json_of(stderr_lines(&out).last().unwrap().as_bytes());
    assert_eq!(
        warning["warning"]["message"],
        "the change was saved, but the local cache could not be updated. Run: tyr vault sync"
    );
    // The update failed; the next sync is the way back.
    assert!(cache.is_dir());
}

/// Move the account the world seeded to the profile `work`, then start the agent.
fn start_as_work(home: &StateHome) -> RealAgent {
    let state = home.state_dir();
    let work = state.join("profiles").join("work");
    make_dir(&state.join("profiles"));
    make_dir(&work);
    for file in ["account.json", "session.json", "vault.json"] {
        fs::rename(state.join(file), work.join(file)).unwrap();
    }
    RealAgent::start(home)
}

/// A world whose accepted write is followed by a failed sync, so the cache is stale.
fn stale_world(unlocked: bool, start: fn(&StateHome) -> RealAgent) -> World {
    World::build_on(
        vectors::pbkdf2(),
        vec![Post::Fixed(Reply::json(200, "not json"))],
        Some(Reply::json(500, "{}")),
        unlocked,
        true,
        start,
    )
}

/// What a stale write writes on stderr, in human form and under `--json`.
fn assert_stale_warning(world: &World, selector: &[&str], env: &[(&str, &str)], hint: &str) {
    let message =
        format!("the change was saved, but the local cache could not be updated. Run: {hint}");
    let create = ["--no-prompt", "folder", "create", TYPED];
    for (json, expected) in [
        (&[][..], format!("tyr: warning: {message}\n")),
        (
            &["--json"],
            format!("{{\"warning\":{{\"message\":\"{message}\"}}}}\n"),
        ),
    ] {
        let out = world.run_with(&[selector, json, &create].concat(), "", env);
        assert_eq!(out.status.code(), Some(0), "{:?}", stderr_lines(&out));
        assert_eq!(String::from_utf8(out.stderr).unwrap(), expected);
    }
}

#[test]
fn with_no_selector_the_stale_warning_is_unchanged() {
    let world = stale_world(true, RealAgent::start);
    assert_stale_warning(&world, &[], &[], "tyr vault sync");
}

#[test]
fn the_hint_of_the_stale_warning_names_the_selected_profile() {
    let world = stale_world(false, start_as_work);
    let unlocked = world.run_with(
        &["--profile", "work", "vault", "unlock", "--password-stdin"],
        &format!("{}\n", world.account.password),
        &[],
    );
    assert_eq!(
        unlocked.status.code(),
        Some(0),
        "{:?}",
        stderr_lines(&unlocked)
    );
    let hint = "tyr --profile work vault sync";
    assert_stale_warning(&world, &["--profile", "work"], &[], hint);
    assert_stale_warning(&world, &[], &[("TYR_PROFILE", "work")], hint);
}

#[test]
fn the_typed_name_and_the_bodies_never_reach_the_output_or_the_log() {
    let world = World::new(vectors::pbkdf2(), vec![Post::Echo]);
    let out = world.run_with(
        &["--no-prompt", "--json", "folder", "create", TYPED],
        "",
        &[("TYR_LOG", "trace")],
    );
    assert_eq!(out.status.code(), Some(0));
    let sent = json_of(&world.requests("/api/folders")[0].body)["name"]
        .as_str()
        .unwrap()
        .to_owned();
    let everything = format!(
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(!everything.contains(TYPED));
    assert!(!everything.contains(&sent), "no body is logged");
    assert!(!everything.contains("SYNTHETIC-ACCESS"));
    // And in an error.
    let exists = world.run_with(
        &[
            "--no-prompt",
            "folder",
            "create",
            &world.account.folder_plain,
        ],
        "",
        &[("TYR_LOG", "trace")],
    );
    let text = String::from_utf8_lossy(&exists.stderr).into_owned();
    assert!(!text.contains(&world.account.folder_plain), "{text}");
}

#[test]
fn a_folder_delete_style_follow_up_sync_does_not_wait_on_the_writes_own_lock() {
    // A rejected create runs the ordinary sync inside the command; a bound of 300 ms would make
    // a second take of the lock exit 18.
    let world = World::new(vectors::pbkdf2(), fixed(Reply::json(400, "{}")));
    let out = world.run_with(
        &["--no-prompt", "--json", "folder", "create", TYPED],
        "",
        &SHORT_LOCK_WAIT,
    );
    assert_error(&out, "write_rejected");
    assert_eq!(world.requests("/api/sync").len(), 1);
}

#[test]
fn logout_after_a_write_leaves_no_cache_and_the_state_is_free() {
    let world = World::new(vectors::pbkdf2(), vec![Post::Echo]);
    assert_eq!(world.create(TYPED).status.code(), Some(0));
    let out = world.run_with(&["auth", "logout"], "", &[]);
    assert_eq!(out.status.code(), Some(0));
    assert!(!world.home.state_dir().join("vault.json").exists());
    assert!(!world.home.state_dir().join("session.json").exists());
    assert_eq!(world.state(), "locked");
}

/// `folder create` on a locked vault, asking through the fake pinentry, on another thread.
fn create_prompting(
    world: &World,
    config: &str,
    env: &'static [(&'static str, &'static str)],
) -> std::thread::JoinHandle<Output> {
    let sock = world.agent.sock();
    let home = world.home.path().to_owned();
    let config = config.to_owned();
    std::thread::spawn(move || {
        let mut all: Vec<(&str, &str)> = vec![("XDG_CONFIG_HOME", &config)];
        all.extend_from_slice(env);
        tyr_stdin(
            &sock,
            &home,
            &["--json", "folder", "create", TYPED],
            &all,
            b"",
        )
    })
}

#[test]
fn a_locked_vault_prompts_unlocks_and_completes_without_a_lock_held_during_the_prompt() {
    let account = vectors::pbkdf2();
    let world = World::build(account.clone(), vec![Post::Echo], None, false, true);
    let pinentry = FakePinentry::new();
    let fifo = pinentry.answer_when_written(1);
    let run = create_prompting(&world, &pinentry.config_home(), &LONG_LOCK_WAIT);
    pinentry.wait_for_prompt(1);
    // The prompt is open and no turn is taken: a `vault sync` run now is not delayed.
    let started = std::time::Instant::now();
    let sync = world.run_with(&["vault", "sync", "--json"], "", &SHORT_LOCK_WAIT);
    assert_eq!(sync.status.code(), Some(0), "{:?}", stderr_lines(&sync));
    assert!(started.elapsed() < std::time::Duration::from_secs(10));
    let mut pipe = fs::OpenOptions::new().write(true).open(&fifo).unwrap();
    std::io::Write::write_all(&mut pipe, format!("{}\n", account.password).as_bytes()).unwrap();
    drop(pipe);
    let out = run.join().unwrap();
    assert_eq!(out.status.code(), Some(0), "{:?}", stderr_lines(&out));
    assert_eq!(json_of(&out.stdout), json!({"id": NEW_ID}));
    assert_eq!(world.requests("/api/folders").len(), 1);
    assert_eq!(world.state(), "unlocked");
}

#[test]
fn a_prompt_that_spans_a_logout_and_a_login_to_another_account_sends_nothing() {
    let account = vectors::pbkdf2();
    let world = World::build(account.clone(), vec![Post::Echo], None, false, true);
    let pinentry = FakePinentry::new();
    let fifo = pinentry.answer_when_written(1);
    let run = create_prompting(&world, &pinentry.config_home(), &LONG_LOCK_WAIT);
    pinentry.wait_for_prompt(1);
    // The sign-out goes through the agent, which is what ends the account stamp.
    let logout = tyr_state(&world.agent.sock(), world.home.path(), &["auth", "logout"]);
    assert_eq!(logout.status.code(), Some(0));
    world
        .home
        .seed_vector_account_on(&vectors::argon2id(), &world.mock.http_url());
    let mut pipe = fs::OpenOptions::new().write(true).open(&fifo).unwrap();
    std::io::Write::write_all(&mut pipe, format!("{}\n", account.password).as_bytes()).unwrap();
    drop(pipe);
    let out = run.join().unwrap();
    assert_error(&out, "not_logged_in");
    assert_eq!(out.status.code(), Some(3));
    assert!(
        error_of(&out)["error"]["message"]
            .as_str()
            .unwrap()
            .contains("the account changed while the prompt was open")
    );
    assert!(
        world.requests("/api/folders").is_empty(),
        "nothing was sent"
    );
    assert_eq!(world.state(), "locked", "nothing reached the agent");
}
