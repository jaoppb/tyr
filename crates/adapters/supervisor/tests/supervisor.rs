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
use tokio::sync::{Semaphore, mpsc, oneshot};
use tokio::task::{AbortHandle, JoinSet};
use tokio::time::Instant;
use tyr_state_dir::StateRoot;
use tyr_supervisor::{
    BUILD, Config, Exit, Launcher, Options, Process, Settings, Started, Supervisor, SyncSettings,
    WorkerSpec,
};

/// How the scripted workers of one profile behave.
#[derive(Clone, Default)]
#[allow(
    clippy::struct_excessive_bools,
    reason = "independent switches of a scripted worker"
)]
struct Script {
    /// Another build than the supervisor's.
    build: Option<&'static str>,
    /// Answers `hello` and nothing else.
    silent: bool,
    /// Cannot be started.
    broken: bool,
    /// Answers no `lock`, and everything else.
    deaf_to_lock: bool,
    /// What a `sign-out` answers, in place of one session ended.
    sign_out: Option<&'static str>,
    /// A `sign-in` writes `account.json`, or answers `already_logged_in` when it is there.
    signs_in: bool,
    /// A `sign-in` waits for the gate first.
    gated: bool,
}

struct Shared {
    /// The state directory, where a scripted `sign-in` writes.
    state: PathBuf,
    /// Lets one gated `sign-in` through for each permit.
    gate: Semaphore,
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

/// A `sign-out` that is never answered.
const SILENT: &str = "silent";

/// `error` of a scripted answer.
fn error(code: &str) -> String {
    format!(r#""error":{{"code":"{code}","message":"m"}}"#)
}

/// The `ok` or `error` of the requests that reach every profile and of `sign-in`.
async fn scripted(
    kind: &str,
    request: &Value,
    name: &str,
    script: &Script,
    shared: &Shared,
) -> String {
    let profile = shared.state.join("profiles").join(name);
    let exists = profile.join("account.json").exists();
    match kind {
        "profiles" => format!(
            r#""ok":{{"final":true,"profiles":[{{"profile":"{name}","logged_in":true,"server":null,"email":null,"state":"locked","sync_failure":null,"sync_stopped":false,"notifications":"off"}}]}}"#
        ),
        "sign-out" => script
            .sign_out
            .map_or_else(|| r#""ok":{"signed_out":1}"#.to_owned(), str::to_owned),
        "lock" if request["all"] != true && !exists => error("not_logged_in"),
        "sign-in" => {
            if script.gated {
                shared.gate.acquire().await.unwrap().forget();
            }
            if !script.signs_in {
                error("wrong_password")
            } else if profile.join("account.json").exists() {
                error("already_logged_in")
            } else {
                if !profile.exists() {
                    mkdir(&profile);
                }
                fs::write(profile.join("account.json"), b"").unwrap();
                r#""ok":{}"#.to_owned()
            }
        }
        _ => r#""ok":{}"#.to_owned(),
    }
}

/// `sync` is never answered, `item-list` answers two chunks, the rest answers as [`scripted`].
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
                "lock" if script.deaf_to_lock => continue,
                "sign-out" if script.sign_out == Some(SILENT) => continue,
                "item-list" => format!(
                    "{{\"id\":{id},\"ok\":{{\"final\":false, \"x\":1}}}}\n\
                     {{\"id\":{id},\"ok\":{{\"final\":true}}}}"
                ),
                _ => {
                    let outcome = scripted(&kind, &request, &name, &script, &shared).await;
                    format!(r#"{{"id":{id},{outcome}}}"#)
                }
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

    /// [`Home::start`] with more profiles on disk than the `most` that get a worker.
    async fn start_capped(scripts: &[(&str, Script)], most: usize) -> Self {
        Self::build(scripts, |_| {}, most).await
    }

    async fn start_with(scripts: &[(&str, Script)], prepare: impl FnOnce(&Path)) -> Self {
        Self::build(scripts, prepare, scripts.len()).await
    }

    async fn build(
        scripts: &[(&str, Script)],
        prepare: impl FnOnce(&Path),
        workers: usize,
    ) -> Self {
        let dir = scratch();
        let state = dir.join("state");
        mkdir(&state);
        mkdir(&state.join("profiles"));
        let shared = Arc::new(Shared {
            state: state.clone(),
            gate: Semaphore::new(0),
            scripts: Mutex::default(),
            lines: Mutex::default(),
            processes: Mutex::default(),
        });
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
            inherited: None,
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
        let mut waiting = workers;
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

/// The list cannot be complete and no token may be called gone, so both answer the defect.
#[tokio::test(start_paused = true)]
async fn a_defect_above_the_profiles_is_the_answer_of_the_list_and_of_sign_out_all() {
    let mut profiles_dir = PathBuf::new();
    let home = Home::start_with(&[], |state| {
        profiles_dir = state.join("profiles");
        fs::set_permissions(&profiles_dir, fs::Permissions::from_mode(0o755)).unwrap();
    })
    .await;
    let mut client = home.client().await;
    for line in [profiles(), sign_out_all()] {
        let answer = client.ask(&line).await;
        assert_eq!(code(&answer), "state_unsafe", "{answer}");
    }
    fs::set_permissions(&profiles_dir, fs::Permissions::from_mode(0o700)).unwrap();
    assert_eq!(client.ask(&profiles()).await["ok"]["final"], true);
    home.stop().await;
}

/// The cap holds for what is on disk too: `default` first, then by name, at most 8.
#[tokio::test(start_paused = true)]
async fn more_than_eight_on_disk_leaves_the_last_names_out() {
    let names = [
        "b1", "b2", "b3", "b4", "b5", "b6", "b7", "b8", "b9", "default",
    ];
    let scripts = names.map(|name| (name, Script::default()));
    let mut home = Home::start_capped(&scripts, 8).await;
    assert!(home.account_exists("b8"));
    let mut client = home.client().await;
    let answer = client.ask(&profiles()).await;
    let listed: Vec<&str> = answer["ok"]["profiles"]
        .as_array()
        .unwrap()
        .iter()
        .map(|row| row["profile"].as_str().unwrap())
        .collect();
    assert_eq!(
        listed,
        ["b1", "b2", "b3", "b4", "b5", "b6", "b7", "default"]
    );
    let out = client.ask(&request("sync", "b8")).await;
    assert_eq!(code(&out), "not_logged_in", "{out}");
    assert!(!home.starts().iter().any(|name| name == "b8"));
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
            inherited: None,
        },
        Scripts {
            shared: Arc::clone(&home.shared),
            events,
        },
    )
    .await;
    assert!(matches!(
        second.map(|_| ()),
        Err(tyr_supervisor::StartError::StateHeld)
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

/// The script of a worker that signs in.
fn signs_in() -> Script {
    Script {
        signs_in: true,
        ..Script::default()
    }
}

fn sign_out_all() -> Value {
    json!({"id": 7, "type": "sign-out", "all": true})
}

fn profiles() -> Value {
    json!({"id": 7, "type": "profiles"})
}

impl Home {
    /// Give the scripted workers of a name their script.
    fn script(&self, name: &str, script: Script) {
        self.shared
            .scripts
            .lock()
            .unwrap()
            .insert(name.to_owned(), script);
    }

    fn account_exists(&self, name: &str) -> bool {
        self.shared
            .state
            .join("profiles")
            .join(name)
            .join("account.json")
            .exists()
    }

    /// Every start seen so far and not yet read.
    fn starts(&mut self) -> Vec<String> {
        let mut names = Vec::new();
        while let Ok(event) = self.events.try_recv() {
            if let Event::Started(name, _) = event {
                names.push(name);
            }
        }
        names
    }
}

#[tokio::test(start_paused = true)]
async fn profiles_gathers_the_rows_of_every_worker_by_name() {
    let home = Home::start(&[
        ("work", Script::default()),
        ("default", Script::default()),
        ("home", Script::default()),
    ])
    .await;
    let mut client = home.client().await;
    let answer = client.ask(&profiles()).await;
    let names: Vec<&str> = answer["ok"]["profiles"]
        .as_array()
        .unwrap()
        .iter()
        .map(|row| row["profile"].as_str().unwrap())
        .collect();
    assert_eq!(names, ["default", "home", "work"], "{answer}");
    assert_eq!(answer["ok"]["final"], true);
    home.stop().await;
}

#[tokio::test(start_paused = true)]
async fn a_silent_worker_fails_profiles_after_a_second_and_is_not_killed() {
    let silent = Script {
        silent: true,
        ..Script::default()
    };
    let home = Home::start(&[("work", silent), ("default", Script::default())]).await;
    let mut client = home.client().await;
    let start = Instant::now();
    assert_eq!(code(&client.ask(&profiles()).await), "internal");
    assert_eq!(start.elapsed(), Duration::from_secs(1));
    assert_eq!(home.process("work").signalled(), [] as [i32; 0]);
    home.stop().await;
}

#[tokio::test(start_paused = true)]
async fn a_failed_migration_is_the_row_and_the_sign_out_failure_of_default() {
    let home = Home::start_with(&[("work", Script::default())], |state| {
        fs::write(state.join("account.json"), b"").unwrap();
        fs::write(state.join("profiles/default"), b"").unwrap();
    })
    .await;
    let mut client = home.client().await;
    let answer = client.ask(&profiles()).await;
    assert_eq!(
        answer["ok"]["profiles"][0]["error"], "state_unsafe",
        "{answer}"
    );
    assert_eq!(answer["ok"]["profiles"][1]["profile"], "work");
    assert_eq!(code(&client.ask(&sign_out_all()).await), "state_unsafe");
    let lines = home.shared.lines.lock().unwrap().clone();
    assert!(
        lines
            .iter()
            .any(|(name, line)| name == "work" && line.windows(8).any(|w| w == b"sign-out")),
        "the others are signed out"
    );
    home.stop().await;
}

#[tokio::test(start_paused = true)]
async fn sign_out_all_drops_every_key_first_and_counts_the_sessions() {
    let none = Script {
        sign_out: Some(r#""error":{"code":"not_logged_in","message":"m"}"#),
        ..Script::default()
    };
    let home = Home::start(&[
        ("default", Script::default()),
        ("home", none.clone()),
        ("work", Script::default()),
    ])
    .await;
    let mut client = home.client().await;
    let answer = client.ask(&sign_out_all()).await;
    assert_eq!(answer["ok"]["signed_out"], 2, "{answer}");
    let kinds: Vec<String> = home
        .shared
        .lines
        .lock()
        .unwrap()
        .iter()
        .map(|(_, line)| {
            let line: Value = serde_json::from_slice(line).unwrap();
            line["type"].as_str().unwrap().to_owned()
        })
        .collect();
    assert_eq!(
        kinds,
        ["lock", "lock", "lock", "sign-out", "sign-out", "sign-out"]
    );
    for name in ["default", "work"] {
        home.script(name, none.clone());
        home.process(name).end(Exit::Code(1));
    }
    tokio::time::sleep(Duration::from_millis(1)).await;
    let answer = client.ask(&sign_out_all()).await;
    assert_eq!(code(&answer), "not_logged_in", "{answer}");
    home.stop().await;
}

#[tokio::test(start_paused = true)]
async fn sign_out_all_answers_a_state_error_before_any_other_and_the_first_by_name() {
    let fails = |answer| Script {
        sign_out: Some(answer),
        ..Script::default()
    };
    for (scripts, expected) in [
        (
            [
                fails(r#""error":{"code":"internal","message":"a"}"#),
                fails(r#""error":{"code":"state_unreadable","message":"b"}"#),
                fails(r#""error":{"code":"state_unsafe","message":"c"}"#),
            ],
            "state_unreadable",
        ),
        (
            [
                Script::default(),
                fails(r#""error":{"code":"state_busy","message":"a"}"#),
                fails(r#""error":{"code":"internal","message":"b"}"#),
            ],
            "state_busy",
        ),
    ] {
        let [a, b, c] = scripts;
        let home = Home::start(&[("a", a), ("b", b), ("c", c)]).await;
        let mut client = home.client().await;
        assert_eq!(code(&client.ask(&sign_out_all()).await), expected);
        home.stop().await;
    }
}

#[tokio::test(start_paused = true)]
async fn a_worker_killed_by_the_lock_is_started_again_and_signed_out() {
    let deaf = Script {
        deaf_to_lock: true,
        ..Script::default()
    };
    let mut home = Home::start(&[("work", deaf)]).await;
    let mut client = home.client().await;
    let first = home.process("work");
    let start = Instant::now();
    let answer = client.ask(&sign_out_all()).await;
    assert_eq!(answer["ok"]["signed_out"], 1, "{answer}");
    assert_eq!(start.elapsed(), Duration::from_secs(1));
    assert_eq!(first.signalled(), [9]);
    assert_eq!(home.starts(), ["work"]);
    home.stop().await;
}

#[tokio::test(start_paused = true)]
async fn a_worker_silent_for_25_seconds_fails_the_sign_out_of_its_profile() {
    let silent = Script {
        sign_out: Some(SILENT),
        ..Script::default()
    };
    let home = Home::start(&[("work", silent)]).await;
    let mut client = home.client().await;
    let start = Instant::now();
    assert_eq!(code(&client.ask(&sign_out_all()).await), "internal");
    assert_eq!(start.elapsed(), Duration::from_secs(25));
    home.stop().await;
}

fn sign_in(name: &str) -> Value {
    request("sign-in", name)
}

#[tokio::test(start_paused = true)]
async fn a_reservation_with_no_account_is_dropped_and_its_worker_stopped() {
    let mut home = Home::start(&[]).await;
    let mut client = home.client().await;
    for _ in 0..2 {
        let answer = client.ask(&sign_in("work")).await;
        assert_eq!(code(&answer), "wrong_password", "{answer}");
        assert_eq!(home.starts(), ["work"]);
        assert_eq!(home.process("work").signalled(), [15]);
        assert!(!home.account_exists("work"));
        assert_eq!(
            code(&client.ask(&request("unlock", "work")).await),
            "not_logged_in"
        );
    }
    home.stop().await;
}

#[tokio::test(start_paused = true)]
async fn a_sign_in_that_writes_the_account_keeps_the_worker() {
    let mut home = Home::start(&[]).await;
    home.script("work", signs_in());
    let mut client = home.client().await;
    assert_eq!(client.ask(&sign_in("work")).await["ok"], json!({}));
    assert_eq!(
        code(&client.ask(&sign_in("work")).await),
        "already_logged_in"
    );
    assert_eq!(home.starts(), ["work"]);
    assert_eq!(home.process("work").signalled(), [] as [i32; 0]);
    home.stop().await;
}

#[tokio::test(start_paused = true)]
async fn two_sign_ins_of_one_new_name_share_the_worker() {
    let mut home = Home::start(&[]).await;
    home.script(
        "work",
        Script {
            gated: true,
            ..signs_in()
        },
    );
    let mut first = home.client().await;
    let mut second = home.client().await;
    first.send(&sign_in("work").to_string()).await;
    home.asked("work").await;
    second.send(&sign_in("work").to_string()).await;
    home.asked("work").await;
    home.shared.gate.add_permits(2);
    let answers = [first.line().await.unwrap(), second.line().await.unwrap()];
    let lost = answers
        .iter()
        .filter(|answer| answer.contains("already_logged_in"))
        .count();
    assert_eq!(lost, 1, "{answers:?}");
    assert_eq!(home.starts(), [] as [&str; 0], "one worker");
    assert_eq!(home.process("work").signalled(), [] as [i32; 0]);
    home.stop().await;
}

#[tokio::test(start_paused = true)]
async fn a_ninth_profile_is_refused_at_once() {
    let names = ["a", "b", "c", "d", "e", "f", "g", "h"];
    let scripts: Vec<(&str, Script)> = names.iter().map(|n| (*n, Script::default())).collect();
    let mut home = Home::start(&scripts).await;
    let mut client = home.client().await;
    let answer = client.ask(&sign_in("work")).await;
    assert_eq!(code(&answer), "usage", "{answer}");
    assert_eq!(answer["error"]["detail"], "too_many_profiles");
    assert_eq!(home.starts(), [] as [&str; 0]);
    home.stop().await;
}

#[tokio::test(start_paused = true)]
async fn a_reserved_place_counts_and_comes_back_when_its_sign_in_fails() {
    let names = ["a", "b", "c", "d", "e", "f", "g"];
    let scripts: Vec<(&str, Script)> = names.iter().map(|n| (*n, Script::default())).collect();
    let mut home = Home::start(&scripts).await;
    home.script(
        "eighth",
        Script {
            gated: true,
            ..Script::default()
        },
    );
    home.script("ninth", signs_in());
    let mut first = home.client().await;
    let mut second = home.client().await;
    first.send(&sign_in("eighth").to_string()).await;
    home.asked("eighth").await;
    assert_eq!(code(&second.ask(&sign_in("ninth")).await), "usage");
    home.shared.gate.add_permits(1);
    assert!(first.line().await.unwrap().contains("wrong_password"));
    assert_eq!(second.ask(&sign_in("ninth")).await["ok"], json!({}));
    home.stop().await;
}

#[tokio::test(start_paused = true)]
async fn a_client_that_hangs_up_leaves_the_sign_in_of_a_new_name_running() {
    let mut home = Home::start(&[]).await;
    home.script(
        "work",
        Script {
            gated: true,
            ..signs_in()
        },
    );
    let mut client = home.client().await;
    client.send(&sign_in("work").to_string()).await;
    home.asked("work").await;
    drop(client);
    tokio::time::sleep(Duration::from_secs(5)).await;
    assert_eq!(home.process("work").signalled(), [] as [i32; 0]);
    home.shared.gate.add_permits(1);
    tokio::time::sleep(Duration::from_secs(5)).await;
    assert!(home.account_exists("work"));
    assert_eq!(home.process("work").signalled(), [] as [i32; 0]);
    home.stop().await;
}

#[tokio::test(start_paused = true)]
async fn a_lock_of_a_name_that_is_only_reserved_waits_for_nothing() {
    let mut home = Home::start(&[]).await;
    home.script(
        "work",
        Script {
            gated: true,
            ..signs_in()
        },
    );
    let mut first = home.client().await;
    first.send(&sign_in("work").to_string()).await;
    home.asked("work").await;
    let mut second = home.client().await;
    let start = Instant::now();
    assert_eq!(
        code(&second.ask(&request("lock", "work")).await),
        "not_logged_in"
    );
    assert_eq!(start.elapsed(), Duration::ZERO);
    home.shared.gate.add_permits(1);
    first.line().await.unwrap();
    assert_eq!(second.ask(&request("lock", "work")).await["ok"], json!({}));
    home.stop().await;
}

/// Run a supervisor with no profile on `dir`, over the socket a service manager passed.
async fn over_a_passed_socket(
    dir: &Path,
    listener: std::os::unix::net::UnixListener,
) -> Result<Supervisor<Scripts>, tyr_supervisor::StartError> {
    let state = dir.join("state");
    mkdir(&state);
    let (events, _received) = mpsc::unbounded_channel();
    Supervisor::start(
        Options {
            socket: dir.join("a.sock"),
            state: Ok(StateRoot::at(state.clone())),
            config: Config {
                base: settings(),
                profiles: BTreeMap::new(),
            },
            inherited: Some(listener),
        },
        Scripts {
            shared: Arc::new(Shared {
                state,
                gate: Semaphore::new(0),
                scripts: Mutex::default(),
                lines: Mutex::default(),
                processes: Mutex::default(),
            }),
            events,
        },
    )
    .await
}

/// As a service manager binds it: at the path itself, mode `0600`.
fn passed_socket(dir: &Path, mode: u32) -> std::os::unix::net::UnixListener {
    let path = dir.join("a.sock");
    let listener = std::os::unix::net::UnixListener::bind(&path).unwrap();
    fs::set_permissions(&path, fs::Permissions::from_mode(mode)).unwrap();
    listener
}

#[tokio::test]
async fn a_passed_socket_is_served_and_left_in_place_at_the_end() {
    let dir = scratch();
    let listener = passed_socket(&dir, 0o600);
    let supervisor = over_a_passed_socket(&dir, listener).await.unwrap();
    let done = tokio::spawn(supervisor.serve(std::future::pending()));

    let stream = UnixStream::connect(dir.join("a.sock")).await.unwrap();
    let mut client = Client {
        stream: BufReader::new(stream),
    };
    let hello = client
        .ask(&json!({"id": 0, "type": "hello", "protocol": 2}))
        .await;
    assert_eq!(hello["ok"]["capabilities"], json!(["stop"]));
    let answer = client.ask(&json!({"id": 1, "type": "stop"})).await;
    assert_eq!(answer["ok"], json!({}));

    // `stop` alone ends it, with no signal.
    tokio::time::timeout(Duration::from_secs(5), done)
        .await
        .unwrap()
        .unwrap();
    assert!(dir.join("a.sock").exists(), "the manager owns the file");
    assert!(!dir.join("a.sock.d").exists());
    fs::remove_dir_all(dir).unwrap();
}

#[tokio::test]
async fn a_passed_socket_that_fails_the_checks_stops_the_start_and_touches_nothing() {
    let dir = scratch();
    let listener = passed_socket(&dir, 0o660);
    let error = over_a_passed_socket(&dir, listener)
        .await
        .map(|_| ())
        .unwrap_err();
    assert!(
        matches!(error, tyr_supervisor::StartError::Inherited(_)),
        "{error}"
    );
    assert!(dir.join("a.sock").exists());
    assert!(!dir.join("a.sock.d").exists());
    assert_eq!(
        fs::read_dir(dir.join("state")).unwrap().count(),
        0,
        "no lock"
    );
    fs::remove_dir_all(dir).unwrap();
}
