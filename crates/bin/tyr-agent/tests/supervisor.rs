//! The built `tyr-agent` with the built `tyr-agent-worker` beside it
//! (`ipc-contract.md` section 11). Synthetic values only (`TM-LEAK-7`).

use std::fs;
use std::io::{BufRead, BufReader, Write};
use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, ExitStatus, Stdio};
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use base64ct::{Base64, Encoding};
use rustix::process::{Pid, Signal, kill_process, test_kill_process};
use serde_json::{Value, json};
use tyr_identity::LocalState;
use tyr_identity_domain::{
    Account, DeviceId, Email, KdfParams, ProtectedUserKey, RefreshToken, ServerUrl,
    Session as Stored,
};
use tyr_store::StateDir;

#[path = "../../../keyring/app/tests/support/mod.rs"]
mod vectors;

const SUPERVISOR: &str = env!("CARGO_BIN_EXE_tyr-agent");

/// The worker built beside the supervisor: cargo builds it with the tests of the workspace, or
/// with `-p tyr-agent-worker` beside this package.
fn worker_program() -> PathBuf {
    let path = Path::new(SUPERVISOR).with_file_name("tyr-agent-worker");
    assert!(path.is_file(), "build tyr-agent-worker first");
    path
}

fn mkdir(path: &Path) {
    fs::DirBuilder::new().mode(0o700).create(path).unwrap();
    chmod(path, 0o700);
}

fn chmod(path: &Path, mode: u32) {
    fs::set_permissions(path, fs::Permissions::from_mode(mode)).unwrap();
}

/// A scratch directory with a short path, so that the sockets fit `sun_path` on macOS too.
struct Scratch(PathBuf);

impl Scratch {
    fn new() -> Self {
        static N: AtomicU32 = AtomicU32::new(0);
        let dir = std::env::temp_dir().join(format!(
            "tyr-s-{}-{}",
            std::process::id(),
            N.fetch_add(1, Ordering::Relaxed)
        ));
        mkdir(&dir);
        Self(dir)
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        // A leftover in the temporary directory is not the test's failure.
        // arch-lint: allow(no-silent-result-drop)
        fs::remove_dir_all(&self.0).ok();
    }
}

/// The state and configuration of one supervisor: no sync and no channel.
struct Home {
    scratch: Scratch,
}

impl Home {
    fn new() -> Self {
        worker_program();
        let scratch = Scratch::new();
        for dir in ["state", "state/tyr", "config", "config/tyr"] {
            mkdir(&scratch.0.join(dir));
        }
        let config = scratch.0.join("config/tyr/config.toml");
        fs::write(
            &config,
            "[agent.sync]\nenabled = false\n[agent.notifications]\nenabled = false\n",
        )
        .unwrap();
        chmod(&config, 0o600);
        Self { scratch }
    }

    fn path(&self, name: &str) -> PathBuf {
        self.scratch.0.join(name)
    }

    /// The account of the vectors in `profiles/<profile>/`, with a session.
    fn seed(&self, profile: &str) {
        let vector = vectors::pbkdf2();
        let mut state = StateDir::at(self.path("state/tyr")).in_profiles(profile);
        state.create().unwrap();
        state
            .save_account(&Account {
                server: ServerUrl::parse("https://vault.example.test").unwrap(),
                email: Email::parse(&vector.email).unwrap(),
                device_id: DeviceId::parse("0a1b2c3d-0000-4000-8000-0123456789ab").unwrap(),
                ca_file: None,
            })
            .unwrap();
        let vectors::Kdf::Pbkdf2 { iterations } = vector.kdf else {
            panic!("not pbkdf2")
        };
        state
            .save_session(&Stored {
                refresh_token: RefreshToken::new("SYNTHETIC-REFRESH-TOKEN-0".to_owned()),
                kdf: KdfParams::Pbkdf2 { iterations },
                protected_key: vector.protected_key.parse::<ProtectedUserKey>().unwrap(),
            })
            .unwrap();
    }

    fn command(&self, program: &Path, socket: &Path) -> Command {
        let mut command = Command::new(program);
        command
            .env("TYR_AGENT_SOCK", socket)
            .env("XDG_STATE_HOME", self.path("state"))
            .env("XDG_CONFIG_HOME", self.path("config"))
            .env_remove("HOME")
            .env_remove("TYR_LOG")
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::piped());
        command
    }

    fn start(&self) -> Supervisor {
        self.start_at(Path::new(SUPERVISOR), &self.path("a.sock"))
    }

    fn start_at(&self, program: &Path, socket: &Path) -> Supervisor {
        let supervisor = self.spawn(program, socket);
        supervisor.wait_for("listening");
        supervisor
    }

    fn spawn(&self, program: &Path, socket: &Path) -> Supervisor {
        Self::watch(self.command(program, socket), socket)
    }

    /// Start `command` and gather the lines of its stderr.
    fn watch(mut command: Command, socket: &Path) -> Supervisor {
        let mut child = command.spawn().unwrap();
        let mut stderr = BufReader::new(child.stderr.take().unwrap());
        let log = Arc::new(Mutex::new(String::new()));
        let lines = Arc::clone(&log);
        let reader = std::thread::spawn(move || {
            let mut line = String::new();
            while stderr.read_line(&mut line).unwrap() > 0 {
                lines.lock().unwrap().push_str(&line);
                line.clear();
            }
        });
        Supervisor {
            child,
            socket: socket.to_owned(),
            log,
            reader: Some(reader),
        }
    }
}

struct Supervisor {
    child: Child,
    socket: PathBuf,
    log: Arc<Mutex<String>>,
    reader: Option<JoinHandle<()>>,
}

impl Supervisor {
    fn log(&self) -> String {
        self.log.lock().unwrap().clone()
    }

    fn wait_for(&self, text: &str) {
        eventually(|| self.log().contains(text), || self.log());
    }

    /// The process ids of the workers started for `profile`, in order.
    fn workers(&self, profile: &str) -> Vec<Pid> {
        let started = format!("worker started profile={profile} pid=");
        self.log()
            .lines()
            .filter_map(|line| line.split_once(&started))
            .map(|(_, pid)| Pid::from_raw(pid.trim().parse().unwrap()).unwrap())
            .collect()
    }

    /// The latest worker of `profile`, serving.
    fn worker(&self, profile: &str) -> Pid {
        let serving = format!("serving, locked profile={profile}");
        eventually(
            || !self.workers(profile).is_empty() && self.log().contains(&serving),
            || self.log(),
        );
        *self.workers(profile).last().unwrap()
    }

    fn connect(&self) -> Client {
        Client::open(&self.socket)
    }

    fn signal(&self, signal: Signal) {
        let pid = Pid::from_raw(self.child.id().cast_signed()).unwrap();
        kill_process(pid, signal).unwrap();
    }

    /// Wait for the exit, without reading what the workers still write.
    fn exit(&mut self) -> ExitStatus {
        let mut status = None;
        eventually(
            || {
                status = self.child.try_wait().unwrap();
                status.is_some()
            },
            String::new,
        );
        status.unwrap()
    }

    /// Wait for the last line of the supervisor and of every worker.
    fn drain(&mut self) -> String {
        if let Some(reader) = self.reader.take() {
            reader.join().unwrap();
        }
        self.log()
    }
}

impl Drop for Supervisor {
    fn drop(&mut self) {
        // The test is over; a supervisor that already left is not interesting. Its workers end
        // with it.
        // arch-lint: allow(no-silent-result-drop)
        self.child.kill().ok();
        // arch-lint: allow(no-silent-result-drop)
        self.child.wait().ok();
    }
}

fn eventually(mut done: impl FnMut() -> bool, context: impl Fn() -> String) {
    let start = Instant::now();
    while !done() {
        assert!(start.elapsed() < Duration::from_secs(60), "{}", context());
        std::thread::sleep(Duration::from_millis(10));
    }
}

/// Gone, or on Linux a zombie that its new parent has not reaped yet.
fn gone(pid: Pid) -> bool {
    test_kill_process(pid).is_err()
        || fs::read_to_string(format!("/proc/{}/stat", pid.as_raw_nonzero()))
            .is_ok_and(|stat| stat.contains(") Z "))
}

/// One greeted connection.
struct Client {
    reader: BufReader<UnixStream>,
}

impl Client {
    fn open(socket: &Path) -> Self {
        let stream = UnixStream::connect(socket).unwrap();
        stream
            .set_read_timeout(Some(Duration::from_secs(60)))
            .unwrap();
        let mut client = Self {
            reader: BufReader::new(stream),
        };
        let hello = client.ask(&json!({"id": 0, "type": "hello", "protocol": 2}));
        assert_eq!(hello["ok"]["protocol"], 2, "{hello}");
        client
    }

    fn ask(&mut self, request: &Value) -> Value {
        let line = format!("{request}\n");
        self.reader.get_mut().write_all(line.as_bytes()).unwrap();
        let mut answer = String::new();
        assert!(self.reader.read_line(&mut answer).unwrap() > 0, "closed");
        serde_json::from_str(&answer).unwrap()
    }

    fn status(&mut self, profile: &str) -> Value {
        self.ask(&json!({"id": 1, "type": "status", "profile": profile}))
    }

    fn unlock(&mut self, profile: &str) {
        let stamp = self.status(profile)["ok"]["stamp"].clone();
        let password = Base64::encode_string(vectors::pbkdf2().password.as_bytes());
        let answer = self.ask(&json!({"id": 2, "type": "unlock", "profile": profile,
            "password": password, "stamp": stamp}));
        assert_eq!(answer["ok"], json!({}), "{answer}");
    }
}

fn mode(path: &Path) -> u32 {
    fs::symlink_metadata(path).unwrap().permissions().mode() & 0o7777
}

#[test]
fn it_starts_a_worker_for_each_profile_and_sigterm_ends_them_all() {
    let home = Home::new();
    home.seed("default");
    home.seed("work");
    // A stale socket of a supervisor that was killed.
    mkdir(&home.path("a.sock.d"));
    fs::write(home.path("a.sock.d/0"), b"stale").unwrap();
    let mut supervisor = home.start();

    let workers = [supervisor.worker("default"), supervisor.worker("work")];
    assert_eq!(mode(&home.path("a.sock.d")), 0o700);
    for name in ["a.sock", "a.sock.d/0", "a.sock.d/1", "a.sock.d/kdf"] {
        assert_eq!(mode(&home.path(name)), 0o600, "{name}");
    }
    let mut client = supervisor.connect();
    for profile in ["default", "work"] {
        let status = client.status(profile);
        assert_eq!(status["ok"]["logged_in"], true, "{status}");
        assert_eq!(status["ok"]["state"], "locked", "{status}");
    }
    client.unlock("work");

    supervisor.signal(Signal::TERM);
    assert!(supervisor.exit().success(), "{}", supervisor.log());
    eventually(|| workers.into_iter().all(gone), || supervisor.log());
    assert!(!home.path("a.sock").exists());
    assert!(!home.path("a.sock.d").exists());

    let log = supervisor.drain();
    assert!(
        log.contains("hardening: core_dumps=off inspection=denied"),
        "{log}"
    );
    // Every line about a profile says which.
    for line in log.lines() {
        let general = ["listening", "inspection=denied", "stopped"];
        let of_supervisor = general.iter().any(|word| line.contains(word));
        assert!(of_supervisor || line.contains("profile="), "{line}");
    }
}

#[test]
fn a_hung_worker_is_killed_by_a_lock_and_a_new_one_serves_locked() {
    let home = Home::new();
    home.seed("work");
    let supervisor = home.start();
    let hung = supervisor.worker("work");
    let mut client = supervisor.connect();
    client.unlock("work");
    kill_process(hung, Signal::STOP).unwrap();

    let start = Instant::now();
    let answer = client.ask(&json!({"id": 3, "type": "lock", "profile": "work"}));
    assert_eq!(answer["ok"], json!({}), "{answer}");
    assert!(
        start.elapsed() < Duration::from_secs(2),
        "{:?}",
        start.elapsed()
    );

    eventually(|| gone(hung), || supervisor.log());
    eventually(
        || supervisor.workers("work").len() == 2,
        || supervisor.log(),
    );
    let status = supervisor.connect().status("work");
    assert_eq!(status["ok"]["state"], "locked", "{status}");
    assert!(
        supervisor
            .log()
            .contains("worker exited profile=work exit=signal 9")
    );
}

/// The lifeline, on Linux and macOS alike. No worker is stopped here: the `SIGHUP` that a group
/// orphaned with a stopped member gets could end a worker whose lifeline is broken.
#[test]
fn no_worker_outlives_a_killed_supervisor() {
    let home = Home::new();
    home.seed("default");
    home.seed("work");
    let mut supervisor = home.start();
    let workers = [supervisor.worker("default"), supervisor.worker("work")];

    supervisor.signal(Signal::KILL);
    supervisor.exit();

    eventually(|| workers.into_iter().all(gone), || supervisor.log());
}

#[test]
fn two_supervisors_whose_sockets_share_a_directory_leave_each_other_alone() {
    let first = Home::new();
    let second = Home::new();
    first.seed("work");
    second.seed("work");
    let a = first.start();
    let shared = first.path("b.sock");
    let mut b = second.start_at(Path::new(SUPERVISOR), &shared);
    a.worker("work");
    b.worker("work");
    for private in ["a.sock.d/0", "b.sock.d/0"] {
        assert!(first.path(private).exists(), "{private}");
    }

    b.signal(Signal::KILL);
    b.exit();
    assert!(first.path("a.sock.d/0").exists());
    assert_eq!(a.connect().status("work")["ok"]["logged_in"], true);

    // Its restart removes its own stale files only.
    let b = second.start_at(Path::new(SUPERVISOR), &shared);
    b.worker("work");
    assert_eq!(b.connect().status("work")["ok"]["logged_in"], true);
    assert_eq!(a.connect().status("work")["ok"]["logged_in"], true);
}

#[test]
fn a_second_supervisor_on_the_state_directory_or_on_the_socket_refuses() {
    let home = Home::new();
    let other = Home::new();
    home.seed("work");
    let supervisor = home.start();
    supervisor.worker("work");

    for (home_of_second, socket, said) in [
        (&home, home.path("b.sock"), "is using the state directory"),
        (&other, home.path("a.sock"), "already listening"),
    ] {
        let mut second = home_of_second.spawn(Path::new(SUPERVISOR), &socket);
        assert_eq!(second.exit().code(), Some(1));
        let log = second.drain();
        assert!(log.contains(said), "{log}");
    }
    assert_eq!(supervisor.connect().status("work")["ok"]["logged_in"], true);
}

#[test]
fn a_socket_path_whose_private_sockets_do_not_fit_stops_the_start() {
    let home = Home::new();
    // Two bytes under the limit of `sun_path`: the public socket fits, `.d/0` does not.
    let longest = if cfg!(target_os = "linux") { 105 } else { 101 };
    let used = home.path("").as_os_str().len();
    let socket = home.path(&"s".repeat(longest - used));
    assert_eq!(socket.as_os_str().len(), longest);

    let mut supervisor = home.spawn(Path::new(SUPERVISOR), &socket);

    assert_eq!(supervisor.exit().code(), Some(1));
    let log = supervisor.drain();
    assert!(log.contains("the socket path is too long"), "{log}");
    assert!(!socket.exists());
}

/// A copy of the agent in `bin`, with a copy of the worker beside it when `with_worker`.
fn install(home: &Home, with_worker: bool) -> (PathBuf, PathBuf) {
    let bin = home.path("bin");
    mkdir(&bin);
    let supervisor = bin.join("tyr-agent");
    let worker = bin.join("tyr-agent-worker");
    fs::copy(SUPERVISOR, &supervisor).unwrap();
    if with_worker {
        fs::copy(worker_program(), &worker).unwrap();
    }
    (supervisor, worker)
}

#[test]
fn a_missing_or_unsafe_worker_stops_the_start_and_nothing_is_moved() {
    for unsafe_part in ["worker", "directory", "missing"] {
        let home = Home::new();
        // The state as `v0.4.0` left it.
        let old = home.path("state/tyr/account.json");
        fs::write(&old, b"{}").unwrap();
        let (program, worker) = install(&home, unsafe_part != "missing");
        match unsafe_part {
            "worker" => chmod(&worker, 0o770),
            "directory" => chmod(&home.path("bin"), 0o770),
            _ => {}
        }
        let socket = home.path("a.sock");
        let mut supervisor = home.spawn(&program, &socket);

        assert_eq!(supervisor.exit().code(), Some(1), "{unsafe_part}");
        let log = supervisor.drain();
        assert!(log.contains("tyr-agent-worker"), "{log}");
        assert!(!log.contains(home.path("").to_str().unwrap()), "{log}");
        assert!(!socket.exists(), "nothing is served");
        assert!(old.exists(), "nothing is moved");
        assert!(!home.path("state/tyr/profiles").exists());
        chmod(&home.path("bin"), 0o700);
    }
}

#[test]
fn a_worker_program_that_turns_unsafe_is_never_started_again() {
    let home = Home::new();
    home.seed("work");
    let (program, worker) = install(&home, true);
    let supervisor = home.start_at(&program, &home.path("a.sock"));
    let first = supervisor.worker("work");
    chmod(&worker, 0o770);
    kill_process(first, Signal::KILL).unwrap();
    supervisor.wait_for("the worker cannot be started");
    let mut client = supervisor.connect();
    for _ in 0..3 {
        let answer = client.status("work");
        assert_eq!(answer["error"]["code"], "internal", "{answer}");
    }
    let log = supervisor.log();
    assert_eq!(log.matches("cannot be started").count(), 1, "{log}");
    assert_eq!(supervisor.workers("work"), [first], "{log}");
}

#[cfg(target_os = "linux")]
mod linux {
    use super::*;
    use std::os::unix::fs::MetadataExt;
    use std::os::unix::process::CommandExt;

    /// A process group of its own for a supervisor whose worker is stopped when it dies. A group
    /// that is left orphaned with a stopped member gets `SIGHUP`, which would end the worker for
    /// another reason. The `sleep`, a child of the test in that group, keeps it from being
    /// orphaned.
    struct Anchor(Child);

    impl Anchor {
        fn of(supervisor: &Supervisor) -> Self {
            let group = supervisor.child.id().cast_signed();
            let child = Command::new("sleep")
                .arg("600")
                .process_group(group)
                .spawn()
                .unwrap();
            Self(child)
        }
    }

    impl Drop for Anchor {
        fn drop(&mut self) {
            // arch-lint: allow(no-silent-result-drop)
            self.0.kill().ok();
            // arch-lint: allow(no-silent-result-drop)
            self.0.wait().ok();
        }
    }

    /// The parent-death signal covers a worker that reads nothing. macOS has none: its recorded
    /// limit (D9) is not tested.
    #[test]
    fn a_stopped_worker_is_killed_when_the_supervisor_is() {
        let home = Home::new();
        home.seed("work");
        let socket = home.path("a.sock");
        let mut command = home.command(Path::new(SUPERVISOR), &socket);
        command.process_group(0);
        let mut supervisor = Home::watch(command, &socket);
        supervisor.wait_for("listening");
        let _anchor = Anchor::of(&supervisor);
        let hung = supervisor.worker("work");
        kill_process(hung, Signal::STOP).unwrap();

        supervisor.signal(Signal::KILL);
        supervisor.exit();

        eventually(|| gone(hung), || supervisor.log());
    }

    #[test]
    fn the_supervisor_is_hardened() {
        let home = Home::new();
        let supervisor = home.start();
        let proc = format!("/proc/{}", supervisor.child.id());
        let limits = fs::read_to_string(format!("{proc}/limits")).unwrap();
        let core = limits
            .lines()
            .find(|line| line.starts_with("Max core file size"))
            .unwrap();
        let values: Vec<_> = core.split_whitespace().skip(4).take(2).collect();
        assert_eq!(values, ["0", "0"], "{core}");
        // Root owns everything under `/proc/<pid>` anyway.
        if fs::metadata("/proc/self").unwrap().uid() != 0 {
            assert_eq!(fs::metadata(format!("{proc}/mem")).unwrap().uid(), 0);
        }
    }

    /// The parent-death signal follows the thread that forked: one that ends would take its
    /// workers with it. The blocking threads of the runtime end after 10 seconds.
    #[test]
    fn a_worker_is_the_same_process_after_the_idle_threads_ended() {
        let home = Home::new();
        home.seed("work");
        let supervisor = home.start();
        let worker = supervisor.worker("work");
        let start = Instant::now();
        while start.elapsed() < Duration::from_secs(12) {
            supervisor.connect().status("work");
            std::thread::sleep(Duration::from_millis(500));
        }
        assert!(!gone(worker));
        assert_eq!(supervisor.workers("work"), [worker], "{}", supervisor.log());
    }
}

/// Twice as many busy processes as there are cores, until dropped. Each ends by itself when the
/// test process is gone. They are stopped while a round is set up, so that the two key derivations
/// of each do not take a quarter of a minute, and run while the locks are asked.
struct Load(Vec<Child>);

impl Load {
    fn start() -> Self {
        let cores = std::thread::available_parallelism().unwrap().get();
        let spin = "while kill -0 $PPID 2>/dev/null; do i=0; \
                    while [ $i -lt 100000 ]; do i=$((i+1)); done; done";
        let busy = (0..2 * cores)
            .map(|_| Command::new("sh").args(["-c", spin]).spawn().unwrap())
            .collect();
        let load = Self(busy);
        load.signal(Signal::STOP);
        load
    }

    fn signal(&self, signal: Signal) {
        for child in &self.0 {
            let pid = Pid::from_raw(i32::try_from(child.id()).unwrap()).unwrap();
            kill_process(pid, signal).unwrap();
        }
    }

    /// Run `work` on the loaded machine.
    fn during<T>(&self, work: impl FnOnce() -> T) -> T {
        self.signal(Signal::CONT);
        // Long enough for the scheduler to have them all running.
        std::thread::sleep(Duration::from_millis(500));
        let done = work();
        self.signal(Signal::STOP);
        done
    }
}

impl Drop for Load {
    fn drop(&mut self) {
        for child in &mut self.0 {
            child.kill().unwrap();
            child.wait().unwrap();
        }
    }
}

/// Unlock `profile`, whose worker may still be waiting out the backoff of its last death: a
/// request starts it.
fn unlock_again(client: &mut Client, profile: &str) {
    eventually(
        || client.status(profile)["ok"]["logged_in"] == true,
        || format!("no worker of {profile} answers"),
    );
    client.unlock(profile);
}

/// `lock` of one profile, which must answer `ok` within the 2 seconds the CLI waits.
fn lock_in_time(client: &mut Client, profile: &str) -> Duration {
    let start = Instant::now();
    let answer = client.ask(&json!({"id": 3, "type": "lock", "profile": profile}));
    let took = start.elapsed();
    assert_eq!(answer["ok"], json!({}), "{answer}");
    assert!(took < Duration::from_secs(2), "{profile}: {took:?}");
    took
}

/// `profiles` of healthy workers, which answers within its second or with `internal`
/// (`ipc-contract.md` section 6.6): the time and whether the list came.
fn list_in_time(client: &mut Client) -> (Duration, bool) {
    let start = Instant::now();
    let answer = client.ask(&json!({"id": 4, "type": "profiles"}));
    let took = start.elapsed();
    let listed = answer["ok"]["profiles"].as_array().map(Vec::len) == Some(2);
    assert!(listed || answer["error"]["code"] == "internal", "{answer}");
    assert!(took < Duration::from_secs(2), "{took:?}");
    (took, listed)
}

/// What the rounds of [`lock_under_load`] came to.
struct Loaded {
    /// The healthy workers a `lock` killed.
    killed: usize,
    /// The lists of healthy workers that did not come within their bound.
    unlisted: usize,
}

/// `rounds` of `profiles` and of a `lock`, under load: the list with both workers healthy, the
/// `lock` of a healthy unlocked worker and of one stopped with `SIGSTOP`. Asserts in every round
/// that both locks answered in time, that the stopped worker is gone and that neither holds a key.
fn lock_under_load(rounds: usize) -> Loaded {
    let home = Home::new();
    home.seed("work");
    home.seed("home");
    let supervisor = home.start();
    supervisor.worker("work");
    supervisor.worker("home");
    let mut client = supervisor.connect();
    let load = Load::start();
    let exits = |profile: &str| {
        supervisor
            .log()
            .matches(&format!("worker exited profile={profile} "))
            .count()
    };
    let mut killed = 0;
    let mut slowest = Duration::ZERO;
    let mut unlisted = 0;
    let mut slowest_list = Duration::ZERO;
    for round in 0..rounds {
        unlock_again(&mut client, "home");
        unlock_again(&mut client, "work");
        let hung = *supervisor.workers("home").last().unwrap();
        let healthy = supervisor.workers("work").len();
        let (took, listed) = load.during(|| list_in_time(&mut client));
        slowest_list = slowest_list.max(took);
        unlisted += usize::from(!listed);
        kill_process(hung, Signal::STOP).unwrap();

        load.during(|| {
            slowest = slowest.max(lock_in_time(&mut client, "work"));
            lock_in_time(&mut client, "home");
        });

        eventually(
            || gone(hung) && exits("home") == round + 1,
            || supervisor.log(),
        );
        let was_killed = supervisor
            .log()
            .matches("did not lock in time and was killed profile=work")
            .count()
            > killed;
        if was_killed {
            killed += 1;
            // Its end is seen before it is asked again.
            eventually(|| exits("work") == killed, || supervisor.log());
            assert!(supervisor.workers("work").len() >= healthy);
        }
        for profile in ["work", "home"] {
            eventually(
                || client.status(profile)["ok"]["state"] == "locked",
                || supervisor.log(),
            );
        }
    }
    println!(
        "lock under load: {killed} of {rounds} healthy workers killed, the slowest healthy lock \
         took {slowest:?}; {unlisted} of {rounds} lists did not come, the slowest answer to \
         `profiles` took {slowest_list:?}; load average {}",
        fs::read_to_string("/proc/loadavg").unwrap_or_else(|_| "not read".to_owned())
    );
    Loaded { killed, unlisted }
}

#[test]
fn lock_under_load_kills_no_more_than_half_of_the_healthy_workers() {
    let rounds = 20;
    let Loaded { killed, unlisted } = lock_under_load(rounds);
    assert!(killed * 2 <= rounds, "{killed} of {rounds}");
    assert!(unlisted * 2 <= rounds, "{unlisted} of {rounds}");
}

#[test]
#[ignore = "the strict form, run by `just lock-load`"]
fn lock_under_load_strict() {
    let rounds = 100;
    let Loaded { killed, unlisted } = lock_under_load(rounds);
    assert!(killed * 20 <= rounds, "{killed} of {rounds}");
    assert!(unlisted * 20 <= rounds, "{unlisted} of {rounds}");
}
