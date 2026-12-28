//! The real `tyr-agent` and its workers harden themselves at start (`TM-MEM-6`, `TM-MEM-7`,
//! `TM-MEM-9`, `TM-MEM-10`): a worker holds the one key slot of its profile, the supervisor holds
//! none. The refuse-to-start messages are unit tests in `main.rs`: no hook makes the real calls
//! fail. Synthetic values only (`TM-LEAK-7`).

use std::fs;
use std::io::{BufRead, BufReader};
use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicU32, Ordering};

use tyr_identity::LocalState;
use tyr_identity_domain::{Account, DeviceId, Email, ServerUrl};
use tyr_store::StateDir;

fn scratch() -> PathBuf {
    static N: AtomicU32 = AtomicU32::new(0);
    let dir = std::env::temp_dir().join(format!(
        "tyr-agent-hard-{}-{}",
        std::process::id(),
        N.fetch_add(1, Ordering::Relaxed)
    ));
    fs::DirBuilder::new().mode(0o700).create(&dir).unwrap();
    fs::set_permissions(&dir, fs::Permissions::from_mode(0o700)).unwrap();
    dir
}

/// An `account.json` in `profiles/<name>/`, so that the agent starts a worker for it.
fn seed(dir: &Path, name: &str) {
    let mut state = StateDir::at(dir.join("state").join("tyr")).in_profiles(name);
    state.create().unwrap();
    state
        .save_account(&Account {
            server: ServerUrl::parse("https://vault.example.test").unwrap(),
            email: Email::parse("synthetic@example.test").unwrap(),
            device_id: DeviceId::parse("0a1b2c3d-0000-4000-8000-0123456789ab").unwrap(),
            ca_file: None,
        })
        .unwrap();
}

/// A running agent whose stderr has been read until every worker serves.
struct Agent {
    child: Child,
    log: Vec<String>,
    dir: PathBuf,
    // Keeps the pipe open so that the agent never dies on a closed stderr.
    _stderr: BufReader<std::process::ChildStderr>,
}

impl Agent {
    fn start() -> Self {
        Self::launch(Command::new(env!("CARGO_BIN_EXE_tyr-agent")), &["default"])
    }

    /// The agent with `RLIMIT_MEMLOCK` lowered to `kib` KiB, through the shell's `ulimit`.
    fn start_limited(kib: u64, profiles: &[&str]) -> Self {
        let mut command = Command::new("sh");
        command.args([
            "-c",
            &format!("ulimit -l {kib} && exec \"$0\""),
            env!("CARGO_BIN_EXE_tyr-agent"),
        ]);
        Self::launch(command, profiles)
    }

    fn launch(mut command: Command, profiles: &[&str]) -> Self {
        let dir = scratch();
        for profile in profiles {
            seed(&dir, profile);
        }
        let mut child = command
            .env("TYR_AGENT_SOCK", dir.join("agent.sock"))
            .env("XDG_STATE_HOME", dir.join("state"))
            .env("XDG_CONFIG_HOME", dir.join("config"))
            .env_remove("TYR_LOG")
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        let mut stderr = BufReader::new(child.stderr.take().unwrap());
        let mut log: Vec<String> = Vec::new();
        let serving = |log: &[String]| log.iter().filter(|l| l.contains("serving, locked")).count();
        let listening = |log: &[String]| log.iter().any(|l| l.contains("listening"));
        while serving(&log) < profiles.len() || !listening(&log) {
            let mut line = String::new();
            assert!(
                stderr.read_line(&mut line).unwrap() > 0,
                "the agent exited before its workers served: {log:?}"
            );
            log.push(line);
        }
        Self {
            child,
            log,
            dir,
            _stderr: stderr,
        }
    }

    fn pid(&self) -> u32 {
        self.child.id()
    }

    /// The `hardening:` line of the worker of `profile`, the one that speaks of the key pages.
    fn hardening(&self, profile: &str) -> &str {
        let name = format!("profile={profile}");
        self.log
            .iter()
            .find(|l| l.contains("hardening:") && l.contains("mlock=") && l.contains(&name))
            .unwrap_or_else(|| panic!("no hardening line: {:?}", self.log))
    }

    /// The process id of the worker of `profile`.
    fn worker(&self, profile: &str) -> u32 {
        let started = format!("worker started profile={profile} pid=");
        self.log
            .iter()
            .find_map(|line| line.split_once(&started))
            .map_or_else(
                || panic!("no worker: {:?}", self.log),
                |(_, pid)| pid.trim().parse().unwrap(),
            )
    }

    #[cfg(target_os = "linux")]
    fn socket(&self) -> PathBuf {
        self.dir.join("agent.sock")
    }
}

impl Drop for Agent {
    fn drop(&mut self) {
        // The test is over; a failure to stop an agent that already left is not interesting.
        // arch-lint: allow(no-silent-result-drop)
        self.child.kill().ok();
        // arch-lint: allow(no-silent-result-drop)
        self.child.wait().ok();
        // arch-lint: allow(no-silent-result-drop)
        fs::remove_dir_all(&self.dir).ok();
    }
}

#[cfg(target_os = "linux")]
mod linux {
    use std::os::unix::fs::MetadataExt;
    use std::path::Path;

    use super::{Agent, fs};

    /// The soft value of a `limits` row, for example `Max core file size`.
    fn limit(path: &Path, name: &str) -> (String, String) {
        let limits = fs::read_to_string(path).unwrap();
        let row = limits.lines().find(|l| l.starts_with(name)).unwrap();
        let skip = name.split_whitespace().count();
        let mut fields = row.split_whitespace().skip(skip);
        (
            fields.next().unwrap().to_owned(),
            fields.next().unwrap().to_owned(),
        )
    }

    /// Whether this test may lock a few pages (`RLIMIT_MEMLOCK` is not the cause of a failure).
    fn may_lock() -> bool {
        let (soft, _) = limit(Path::new("/proc/self/limits"), "Max locked memory");
        soft == "unlimited" || soft.parse::<u64>().is_ok_and(|bytes| bytes >= 1 << 20)
    }

    #[test]
    fn core_dumps_are_off() {
        let agent = Agent::start();
        for pid in [agent.pid(), agent.worker("default")] {
            let proc = format!("/proc/{pid}/limits");
            assert_eq!(
                limit(Path::new(&proc), "Max core file size"),
                ("0".to_owned(), "0".to_owned())
            );
        }
    }

    #[test]
    fn the_process_is_not_dumpable() {
        // Root owns everything under `/proc/<pid>` anyway, so the check proves nothing there.
        let own_uid = fs::metadata("/proc/self").unwrap().uid();
        if own_uid == 0 {
            eprintln!("skipped: running as root");
            return;
        }
        let agent = Agent::start();
        for pid in [agent.pid(), agent.worker("default")] {
            let owner = fs::metadata(format!("/proc/{pid}/mem")).unwrap().uid();
            assert_ne!(owner, own_uid, "a non-dumpable process is owned by root");
            assert_eq!(owner, 0);
        }
    }

    /// `VmLck` of `pid` in KiB.
    fn locked_kib(pid: u32) -> u64 {
        let status = fs::read_to_string(format!("/proc/{pid}/status")).unwrap();
        status
            .lines()
            .find_map(|line| line.strip_prefix("VmLck:"))
            .and_then(|rest| rest.split_whitespace().next())
            .and_then(|value| value.parse().ok())
            .unwrap()
    }

    #[test]
    fn the_key_pages_are_locked_and_the_start_line_says_so() {
        if !may_lock() {
            eprintln!("skipped: RLIMIT_MEMLOCK is below 1 MiB");
            return;
        }
        let agent = Agent::start();
        let line = agent.hardening("default");
        assert!(
            line.contains(
                "hardening: core_dumps=off inspection=denied mlock=applied dontdump=applied"
            ),
            "{line}"
        );
        assert!(locked_kib(agent.worker("default")) > 0);
        // The supervisor holds no key and locks no page.
        assert_eq!(locked_kib(agent.pid()), 0);
        assert!(agent.socket().exists());
    }
}

/// `PT_DENY_ATTACH` (`TM-MEM-7` on macOS): a debugger cannot attach to the agent, while the same
/// debugger can attach to an unprotected process. Without the working control the test proves
/// nothing and fails.
#[cfg(target_os = "macos")]
mod macos {
    use super::{Agent, Command, Stdio};

    fn attach(pid: u32) -> String {
        let output = Command::new("lldb")
            .args(["--batch", "-p", &pid.to_string()])
            .stdin(Stdio::null())
            .output()
            .unwrap();
        format!(
            "{}{}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        )
    }

    #[test]
    fn a_debugger_cannot_attach_to_the_agent_but_can_to_a_control() {
        let mut control = Command::new("sleep").arg("60").spawn().unwrap();
        let control_text = attach(control.id());
        // arch-lint: allow(no-silent-result-drop)
        control.kill().ok();
        // arch-lint: allow(no-silent-result-drop)
        control.wait().ok();
        println!("control: {control_text}");
        assert!(
            control_text.contains("stopped") && !control_text.contains("attach failed"),
            "the control could not be attached, so the test proves nothing: {control_text}"
        );

        let agent = Agent::start();
        for pid in [agent.pid(), agent.worker("default")] {
            let text = attach(pid);
            println!("agent: {text}");
            assert!(
                text.contains("attach failed"),
                "attach was not denied: {text}"
            );
        }
    }

    #[test]
    fn the_start_line_reports_no_dump_exclusion() {
        let agent = Agent::start();
        let line = agent.hardening("default");
        assert!(
            line.contains("mlock=applied dontdump=unsupported"),
            "{line}"
        );
    }
}

/// Whether the limit binds this process: it does not bind root.
fn is_root() -> bool {
    let out = Command::new("id").arg("-u").output().unwrap();
    out.stdout == b"0\n"
}

/// A worker's one key slot is smaller than a page, so 64 KiB, the lowest default of the release
/// targets, is enough to lock it in each of 8 workers, since the limit binds each process by
/// itself.
#[test]
fn the_slot_of_every_worker_is_locked_under_a_limit_of_64_kib() {
    let names = ["default", "p1", "p2", "p3", "p4", "p5", "p6", "p7"];
    let agent = Agent::start_limited(64, &names);
    for name in names {
        let line = agent.hardening(name);
        assert!(line.contains("mlock=applied"), "{line}");
    }
}

#[test]
fn with_no_memory_to_lock_it_warns_once_and_serves() {
    if is_root() {
        eprintln!("skipped: the limit does not bind root");
        return;
    }
    let agent = Agent::start_limited(0, &["default"]);
    let line = agent.hardening("default");
    assert!(line.contains("mlock=failed"), "{line}");
    let warnings = agent
        .log
        .iter()
        .filter(|line| line.contains("mlock of the key pages failed"))
        .count();
    assert_eq!(warnings, 1, "{:?}", agent.log);
    let socket = agent.dir.join("agent.sock");
    assert!(std::os::unix::net::UnixStream::connect(socket).is_ok());
}
