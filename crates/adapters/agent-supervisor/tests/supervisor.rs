//! The supervisor in process, with scripted workers and a paused clock (`ipc-contract.md` section
//! 11). Synthetic values only (`TM-LEAK-7`).

use std::collections::BTreeMap;
use std::fs;
use std::io;
use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use serde_json::{Value, json};
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::{UnixListener, UnixStream};
use tokio::sync::{mpsc, oneshot};
use tokio::task::{AbortHandle, JoinSet};
use tokio::time::Instant;
use tyr_agent_supervisor::{
    BUILD, Config, Exit, Launcher, Options, Process, Settings, Started, Supervisor, SyncSettings,
    WorkerSpec,
};
use tyr_state_dir::StateRoot;

/// How the scripted workers of one profile behave.
#[derive(Clone, Default)]
struct Script {
    /// Another build than the supervisor's.
    build: Option<&'static str>,
    /// Answers `hello` and nothing else.
    silent: bool,
    /// Cannot be started.
    broken: bool,
}

#[derive(Default)]
struct Shared {
    scripts: Mutex<BTreeMap<String, Script>>,
    /// Every request line but `hello`, as received, with its profile.
    lines: Mutex<Vec<(String, Vec<u8>)>>,
    processes: Mutex<BTreeMap<String, Arc<Scripted>>>,
}

/// One scripted worker.
struct Scripted {
    exit: Mutex<Option<oneshot::Sender<Exit>>>,
    task: AbortHandle,
    signalled: Mutex<Vec<i32>>,
}

impl Scripted {
    fn end(&self, exit: Exit) {
        self.task.abort();
        let sender = self.exit.lock().unwrap().take();
        if let Some(sender) = sender {
            sender.send(exit).ok();
        }
    }

    fn signalled(&self) -> Vec<i32> {
        self.signalled.lock().unwrap().clone()
    }
}

impl Process for Scripted {
    fn id(&self) -> u32 {
        1
    }

    fn kill(&self) {
        self.signalled.lock().unwrap().push(9);
        self.end(Exit::Signal(9));
    }

    fn terminate(&self) {
        self.signalled.lock().unwrap().push(15);
        self.end(Exit::Signal(15));
    }
}

/// What the tests are told.
#[derive(Debug)]
enum Event {
    Started(String, Instant),
    /// A request line arrived.
    Asked(String),
    /// A private connection ended.
    Closed(String),
}

struct Scripts {
    shared: Arc<Shared>,
    events: mpsc::UnboundedSender<Event>,
}

impl Scripts {
    fn run(&self, spec: WorkerSpec) -> io::Result<Started> {
        let name = spec.profile;
        let script = self.shared.scripts.lock().unwrap().get(&name).cloned();
        let script = script.unwrap_or_default();
        self.events
            .send(Event::Started(name.clone(), Instant::now()))
            .ok();
        if script.broken {
            return Err(io::Error::other("scripted"));
        }
        spec.listener.set_nonblocking(true)?;
        let listener = UnixListener::from_std(spec.listener)?;
        let task = tokio::spawn(accept(
            listener,
            name.clone(),
            script,
            Arc::clone(&self.shared),
            self.events.clone(),
        ));
        let (sender, exit) = oneshot::channel();
        let process = Arc::new(Scripted {
            exit: Mutex::new(Some(sender)),
            task: task.abort_handle(),
            signalled: Mutex::default(),
        });
        self.shared
            .processes
            .lock()
            .unwrap()
            .insert(name, Arc::clone(&process));
        Ok(Started { process, exit })
    }
}

impl Launcher for Scripts {
    fn start(&self, spec: WorkerSpec) -> impl Future<Output = io::Result<Started>> + Send {
        std::future::ready(self.run(spec))
    }
}

async fn accept(
    listener: UnixListener,
    name: String,
    script: Script,
    shared: Arc<Shared>,
    events: mpsc::UnboundedSender<Event>,
) {
    let mut connections = JoinSet::new();
    while let Ok((stream, _)) = listener.accept().await {
        connections.spawn(serve(
            stream,
            name.clone(),
            script.clone(),
            Arc::clone(&shared),
            events.clone(),
        ));
    }
}

/// `sync` is never answered, `item-list` answers two chunks, the rest answers `{}`.
async fn serve(
    stream: UnixStream,
    name: String,
    script: Script,
    shared: Arc<Shared>,
    events: mpsc::UnboundedSender<Event>,
) {
    let (read, mut write) = stream.into_split();
    let mut lines = BufReader::new(read).split(b'\n');
    while let Ok(Some(line)) = lines.next_segment().await {
        let request: Value = serde_json::from_slice(&line).unwrap();
        let id = request["id"].clone();
        let kind = request["type"].as_str().unwrap().to_owned();
        let answer = if kind == "hello" {
            let build = script.build.unwrap_or(BUILD);
            format!(r#"{{"id":{id},"ok":{{"protocol":2,"build":"{build}","capabilities":[]}}}}"#)
        } else {
            shared.lines.lock().unwrap().push((name.clone(), line));
            events.send(Event::Asked(name.clone())).ok();
            match kind.as_str() {
                _ if script.silent => continue,
                "sync" => continue,
                "item-list" => format!(
                    "{{\"id\":{id},\"ok\":{{\"final\":false, \"x\":1}}}}\n\
                     {{\"id\":{id},\"ok\":{{\"final\":true}}}}"
                ),
                _ => format!(r#"{{"id":{id},"ok":{{}}}}"#),
            }
        };
        write
            .write_all(format!("{answer}\n").as_bytes())
            .await
            .unwrap();
    }
    events.send(Event::Closed(name)).ok();
}

struct Home {
    dir: PathBuf,
    shared: Arc<Shared>,
    events: mpsc::UnboundedReceiver<Event>,
    stop: Option<oneshot::Sender<()>>,
    done: tokio::task::JoinHandle<()>,
}

fn mkdir(path: &Path) {
    fs::DirBuilder::new().mode(0o700).create(path).unwrap();
    fs::set_permissions(path, fs::Permissions::from_mode(0o700)).unwrap();
}

fn scratch() -> PathBuf {
    static N: AtomicU32 = AtomicU32::new(0);
    let dir = std::env::temp_dir().join(format!(
        "tyr-sv-{}-{}",
        std::process::id(),
        N.fetch_add(1, Ordering::Relaxed)
    ));
    mkdir(&dir);
    dir
}

const fn settings() -> Settings {
    let second = Duration::from_secs(1);
    Settings {
        idle_timeout: Duration::from_mins(15),
        sync: SyncSettings {
            interval: second,
            retry_min: second,
            retry_max: second,
        },
        periodic_sync: false,
        notifications: None,
    }
}

impl Home {
    /// A supervisor over the profiles `names`, their workers started.
    async fn start(scripts: &[(&str, Script)]) -> Self {
        Self::start_with(scripts, |_| {}).await
    }

    async fn start_with(scripts: &[(&str, Script)], prepare: impl FnOnce(&Path)) -> Self {
        let dir = scratch();
        let state = dir.join("state");
        mkdir(&state);
        mkdir(&state.join("profiles"));
        let shared = Arc::new(Shared::default());
        for (name, script) in scripts {
            let profile = state.join("profiles").join(name);
            mkdir(&profile);
            fs::write(profile.join("account.json"), b"").unwrap();
            shared
                .scripts
                .lock()
                .unwrap()
                .insert((*name).to_owned(), script.clone());
        }
        prepare(&state);
        let (events, received) = mpsc::unbounded_channel();
        let launcher = Scripts {
            shared: Arc::clone(&shared),
            events,
        };
        let options = Options {
            socket: dir.join("a.sock"),
            state: Ok(StateRoot::at(state)),
            config: Config {
                base: settings(),
                profiles: BTreeMap::new(),
            },
        };
        let supervisor = Supervisor::start(options, launcher).await.unwrap();
        let (stop, stopped) = oneshot::channel::<()>();
        let done = tokio::spawn(supervisor.serve(async {
            stopped.await.ok();
        }));
        let mut home = Self {
            dir,
            shared,
            events: received,
            stop: Some(stop),
            done,
        };
        let mut waiting = scripts.len();
        while waiting > 0 {
            if matches!(home.event().await, Event::Started(..)) {
                waiting -= 1;
            }
        }
        home
    }

    async fn event(&mut self) -> Event {
        self.events.recv().await.unwrap()
    }

    /// The time of the next start of `name`.
    async fn started(&mut self, name: &str) -> Instant {
        loop {
            if let Event::Started(started, at) = self.event().await
                && started == name
            {
                return at;
            }
        }
    }

    async fn asked(&mut self, name: &str) {
        while !matches!(self.event().await, Event::Asked(asked) if asked == name) {}
    }

    async fn closed(&mut self, name: &str) {
        while !matches!(self.event().await, Event::Closed(closed) if closed == name) {}
    }

    fn process(&self, name: &str) -> Arc<Scripted> {
        Arc::clone(&self.shared.processes.lock().unwrap()[name])
    }

    async fn connect(&self) -> Client {
        let stream = UnixStream::connect(self.dir.join("a.sock")).await.unwrap();
        Client {
            stream: BufReader::new(stream),
        }
    }

    async fn client(&self) -> Client {
        let mut client = self.connect().await;
        let hello = client
            .ask(&json!({"id": 0, "type": "hello", "protocol": 2}))
            .await;
        assert_eq!(hello["ok"]["build"], BUILD, "{hello}");
        client
    }

    async fn stop(mut self) {
        self.stop.take().unwrap().send(()).unwrap();
        self.done.await.unwrap();
        assert!(!self.dir.join("a.sock").exists());
        assert!(!self.dir.join("a.sock.d").exists());
        fs::remove_dir_all(self.dir).unwrap();
    }
}

struct Client {
    stream: BufReader<UnixStream>,
}

impl Client {
    async fn send(&mut self, line: &str) {
        self.stream
            .write_all(format!("{line}\n").as_bytes())
            .await
            .unwrap();
    }

    /// The next line without its newline; `None` when the connection closed.
    async fn line(&mut self) -> Option<String> {
        let mut line = String::new();
        let count = self.stream.read_line(&mut line).await.unwrap_or(0);
        (count > 0).then(|| line.trim_end_matches('\n').to_owned())
    }

    async fn ask(&mut self, request: &Value) -> Value {
        self.send(&request.to_string()).await;
        serde_json::from_str(&self.line().await.unwrap()).unwrap()
    }
}

fn request(kind: &str, profile: &str) -> Value {
    json!({"id": 7, "type": kind, "profile": profile})
}

fn code(answer: &Value) -> &str {
    answer["error"]["code"].as_str().unwrap_or("")
}

#[tokio::test(start_paused = true)]
async fn a_line_is_forwarded_as_it_is_and_the_answer_comes_back_as_it_is() {
    let home = Home::start(&[("work", Script::default())]).await;
    let mut client = home.client().await;
    let line =
        r#"{ "profile":"work",  "id" : 7,"type":"unlock","password":"not base64!", "new":[1] }"#;
    client.send(line).await;
    assert_eq!(client.line().await.unwrap(), r#"{"id":7,"ok":{}}"#);
    assert_eq!(
        home.shared.lines.lock().unwrap()[0].1,
        line.as_bytes(),
        "byte for byte"
    );
    client
        .send(r#"{"id":8,"type":"item-list","profile":"work"}"#)
        .await;
    assert_eq!(
        client.line().await.unwrap(),
        r#"{"id":8,"ok":{"final":false, "x":1}}"#
    );
    assert_eq!(
        client.line().await.unwrap(),
        r#"{"id":8,"ok":{"final":true}}"#
    );
    home.stop().await;
}

#[tokio::test(start_paused = true)]
async fn one_connection_reaches_two_profiles() {
    let home = Home::start(&[("default", Script::default()), ("work", Script::default())]).await;
    let mut client = home.client().await;
    client.ask(&json!({"id": 1, "type": "status"})).await;
    client.ask(&request("status", "work")).await;
    let names: Vec<String> = home
        .shared
        .lines
        .lock()
        .unwrap()
        .iter()
        .map(|(name, _)| name.clone())
        .collect();
    assert_eq!(names, ["default", "work"]);
    home.stop().await;
}

#[tokio::test(start_paused = true)]
async fn the_supervisor_answers_by_itself_what_the_envelope_shows() {
    let home = Home::start(&[("work", Script::default())]).await;
    let mut client = home.connect().await;
    let early = client.ask(&request("status", "work")).await;
    assert_eq!(code(&early), "invalid_request");
    let mut client = home.client().await;
    client.send("nonsense").await;
    let answer: Value = serde_json::from_str(&client.line().await.unwrap()).unwrap();
    assert_eq!(code(&answer), "invalid_request");
    assert_eq!(answer["id"], Value::Null);
    for bad in [
        json!({"id": true, "type": "status"}),
        json!({"id": 1, "type": 2}),
        json!({"id": 1, "type": "status", "profile": "No"}),
        json!({"id": 1, "type": "lock", "profile": "work", "all": true}),
    ] {
        assert_eq!(code(&client.ask(&bad).await), "invalid_request", "{bad}");
    }

    let status = client.ask(&request("status", "other")).await;
    assert_eq!(
        status["ok"],
        json!({"logged_in": false, "stamp": null, "state": "locked", "idle_timeout_secs": 900,
            "last_sync": null, "background_sync": {"state": "off", "last_success": null,
            "last_failure": null}, "notifications": "off"})
    );
    let account = client.ask(&request("account", "other")).await;
    assert_eq!(
        account["ok"],
        json!({"logged_in": false, "server": null, "email": null, "stamp": null})
    );
    for kind in [
        "unlock",
        "sign-out",
        "sync",
        "item-list",
        "item-get",
        "item-totp",
        "folder-list",
        "item-create",
        "item-edit",
        "item-delete",
        "item-restore",
        "item-repair",
        "folder-create",
        "folder-rename",
        "folder-delete",
    ] {
        let answer = client.ask(&request(kind, "other")).await;
        assert_eq!(code(&answer), "not_logged_in", "{kind}");
    }
    assert_eq!(
        client.ask(&request("lock", "default")).await["ok"],
        json!({})
    );
    let lock = client.ask(&request("lock", "other")).await;
    assert_eq!(code(&lock), "not_logged_in");
    let unknown = client.ask(&request("launch", "other")).await;
    assert_eq!(code(&unknown), "unsupported");
    // #269's.
    for later in [
        request("sign-in", "other"),
        json!({"id": 1, "type": "profiles"}),
        json!({"id": 1, "type": "sign-out", "all": true}),
    ] {
        assert_eq!(code(&client.ask(&later).await), "internal", "{later}");
    }
    assert!(home.shared.lines.lock().unwrap().is_empty());

    // Exactly the limit with no newline: too long, and nothing is left unread when the
    // supervisor closes, which would fail the write on macOS.
    client
        .stream
        .write_all(&vec![b'a'; 1_048_576])
        .await
        .unwrap();
    let answer: Value = serde_json::from_str(&client.line().await.unwrap()).unwrap();
    assert_eq!(code(&answer), "too_large");
    assert_eq!(client.line().await, None);
    home.stop().await;
}

#[tokio::test(start_paused = true)]
async fn a_hello_of_another_protocol_closes_the_connection() {
    let home = Home::start(&[]).await;
    let mut client = home.connect().await;
    let hello = client
        .ask(&json!({"id": 0, "type": "hello", "protocol": 1}))
        .await;
    assert_eq!(hello["ok"]["protocol"], 2);
    assert_eq!(client.line().await, None);
    home.stop().await;
}

#[tokio::test(start_paused = true)]
async fn a_lock_waits_behind_no_slow_request() {
    let mut home = Home::start(&[("work", Script::default())]).await;
    let mut slow = home.client().await;
    slow.send(&request("sync", "work").to_string()).await;
    home.asked("work").await;
    let mut quick = home.client().await;
    let start = Instant::now();
    assert_eq!(quick.ask(&request("lock", "work")).await["ok"], json!({}));
    assert_eq!(start.elapsed(), Duration::ZERO);
    assert_eq!(home.process("work").signalled(), [] as [i32; 0]);
    home.stop().await;
}

#[tokio::test(start_paused = true)]
async fn a_silent_worker_is_killed_after_a_second_and_the_others_are_locked_at_once() {
    let silent = Script {
        silent: true,
        ..Script::default()
    };
    let mut home = Home::start(&[("work", silent), ("default", Script::default())]).await;
    let mut client = home.client().await;
    for lock in [
        request("lock", "work"),
        json!({"id": 7, "type": "lock", "all": true}),
    ] {
        let start = Instant::now();
        assert_eq!(client.ask(&lock).await["ok"], json!({}));
        assert_eq!(start.elapsed(), Duration::from_secs(1), "{lock}");
        home.started("work").await;
    }
    assert_eq!(home.process("default").signalled(), [] as [i32; 0]);
    let locked = home
        .shared
        .lines
        .lock()
        .unwrap()
        .iter()
        .any(|(name, line)| name == "default" && line == br#"{"id":1,"type":"lock","all":true}"#);
    assert!(locked);
    home.stop().await;
}

#[tokio::test(start_paused = true)]
async fn a_worker_of_another_build_is_refused_and_the_others_serve() {
    let old = Script {
        build: Some("0.0.0-old"),
        ..Script::default()
    };
    let mut home = Home::start(&[("work", old), ("default", Script::default())]).await;
    let mut client = home.client().await;
    for _ in 0..2 {
        let answer = client.ask(&request("status", "work")).await;
        assert_eq!(code(&answer), "agent_version_mismatch");
    }
    assert_eq!(client.ask(&request("lock", "work")).await["ok"], json!({}));
    assert_eq!(home.process("work").signalled(), [15]);
    client.ask(&request("status", "default")).await;
    tokio::time::sleep(Duration::from_secs(600)).await;
    while let Ok(event) = home.events.try_recv() {
        assert!(
            !matches!(event, Event::Started(ref name, _) if name == "work"),
            "started again"
        );
    }
    home.stop().await;
}

#[tokio::test(start_paused = true)]
async fn a_death_closes_the_client_whose_request_was_in_flight_and_no_other() {
    let mut home =
        Home::start(&[("work", Script::default()), ("default", Script::default())]).await;
    let mut waiting = home.client().await;
    let mut other = home.client().await;
    other.ask(&request("status", "work")).await;
    waiting.send(&request("sync", "work").to_string()).await;
    home.asked("work").await;
    home.asked("work").await;
    home.process("work").end(Exit::Code(1));
    assert_eq!(waiting.line().await, None);
    home.started("work").await;
    // The idle link is made again.
    assert_eq!(other.ask(&request("status", "work")).await["ok"], json!({}));
    home.stop().await;
}

#[tokio::test(start_paused = true)]
async fn a_client_that_hangs_up_closes_its_private_connection() {
    let mut home = Home::start(&[("work", Script::default())]).await;
    let mut client = home.client().await;
    client.send(&request("sync", "work").to_string()).await;
    home.asked("work").await;
    drop(client);
    home.closed("work").await;
    home.stop().await;
}

#[tokio::test(start_paused = true)]
async fn a_dead_worker_is_started_again_with_backoff() {
    let mut home = Home::start(&[("work", Script::default())]).await;
    let mut delays = Vec::new();
    for _ in 0..9 {
        let died = Instant::now();
        home.process("work").end(Exit::Code(1));
        delays.push(home.started("work").await.duration_since(died).as_secs());
    }
    assert_eq!(delays, [0, 1, 2, 4, 8, 16, 32, 60, 60]);
    tokio::time::sleep(Duration::from_secs(61)).await;
    let died = Instant::now();
    home.process("work").end(Exit::Code(1));
    assert_eq!(home.started("work").await, died, "a late death resets");
    home.stop().await;
}

#[tokio::test(start_paused = true)]
async fn a_waiting_worker_is_started_by_a_request_and_not_by_a_lock() {
    let mut home = Home::start(&[("work", Script::default())]).await;
    for _ in 0..6 {
        home.process("work").end(Exit::Code(1));
        home.started("work").await;
    }
    home.process("work").end(Exit::Code(1));
    // Let the supervisor see the death.
    tokio::time::sleep(Duration::from_millis(1)).await;
    let mut client = home.client().await;
    let start = Instant::now();
    assert_eq!(client.ask(&request("lock", "work")).await["ok"], json!({}));
    assert!(home.events.try_recv().is_err(), "nothing is started");
    assert_eq!(
        client.ask(&request("status", "work")).await["ok"],
        json!({})
    );
    assert_eq!(start.elapsed(), Duration::ZERO);
    home.stop().await;
}

#[tokio::test(start_paused = true)]
async fn a_worker_that_cannot_start_answers_internal() {
    let broken = Script {
        broken: true,
        ..Script::default()
    };
    let home = Home::start(&[("work", broken)]).await;
    let mut client = home.client().await;
    for _ in 0..3 {
        assert_eq!(
            code(&client.ask(&request("status", "work")).await),
            "internal"
        );
    }
    assert_eq!(client.ask(&request("lock", "work")).await["ok"], json!({}));
    home.stop().await;
}

#[tokio::test(start_paused = true)]
async fn a_defect_above_the_profiles_is_answered_until_it_is_repaired() {
    let mut profiles = PathBuf::new();
    let mut home = Home::start_with(&[], |state| {
        profiles = state.join("profiles");
        let work = profiles.join("work");
        mkdir(&work);
        fs::write(work.join("account.json"), b"").unwrap();
        fs::set_permissions(&profiles, fs::Permissions::from_mode(0o755)).unwrap();
    })
    .await;
    let mut client = home.client().await;
    for name in ["work", "default"] {
        let answer = client.ask(&request("status", name)).await;
        assert_eq!(code(&answer), "state_unsafe", "{name}");
    }
    assert_eq!(
        client.ask(&request("lock", "default")).await["ok"],
        json!({})
    );
    fs::set_permissions(&profiles, fs::Permissions::from_mode(0o700)).unwrap();
    assert_eq!(
        client.ask(&request("status", "work")).await["ok"],
        json!({})
    );
    home.started("work").await;
    home.stop().await;
}

#[tokio::test(start_paused = true)]
async fn a_failed_migration_holds_back_default_only() {
    let mut old = PathBuf::new();
    let mut home = Home::start_with(&[("work", Script::default())], |state| {
        old = state.join("account.json");
        fs::write(&old, b"").unwrap();
        // A file where the directory of `default` belongs.
        fs::write(state.join("profiles/default"), b"").unwrap();
    })
    .await;
    let mut client = home.client().await;
    let answer = client.ask(&request("status", "default")).await;
    assert_eq!(code(&answer), "state_unsafe", "{answer}");
    client.ask(&request("status", "work")).await;
    fs::remove_file(old.with_file_name("profiles").join("default")).unwrap();
    assert_eq!(
        client.ask(&request("status", "default")).await["ok"],
        json!({})
    );
    home.started("default").await;
    assert!(!old.exists());
    home.stop().await;
}

#[tokio::test(start_paused = true)]
async fn a_second_supervisor_on_the_state_directory_is_refused() {
    let home = Home::start(&[]).await;
    let other = scratch();
    let (events, _received) = mpsc::unbounded_channel();
    let second = Supervisor::start(
        Options {
            socket: other.join("b.sock"),
            state: Ok(StateRoot::at(home.dir.join("state"))),
            config: Config {
                base: settings(),
                profiles: BTreeMap::new(),
            },
        },
        Scripts {
            shared: Arc::default(),
            events,
        },
    )
    .await;
    assert!(matches!(
        second.map(|_| ()),
        Err(tyr_agent_supervisor::StartError::StateHeld)
    ));
    fs::remove_dir_all(other).unwrap();
    home.stop().await;
}

#[tokio::test(start_paused = true)]
async fn the_private_files_have_their_modes() {
    let home = Home::start(&[("work", Script::default())]).await;
    let private = home.dir.join("a.sock.d");
    let mode = |path: &Path| fs::metadata(path).unwrap().permissions().mode() & 0o7777;
    assert_eq!(mode(&private), 0o700);
    assert_eq!(mode(&private.join("0")), 0o600);
    assert_eq!(mode(&private.join("kdf")), 0o600);
    assert_eq!(mode(&home.dir.join("a.sock")), 0o600);
    let mut client = home.client().await;
    client.stream.get_mut().shutdown().await.unwrap();
    let mut rest = Vec::new();
    client.stream.read_to_end(&mut rest).await.unwrap();
    home.stop().await;
}
