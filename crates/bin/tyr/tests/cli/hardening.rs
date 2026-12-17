//! `tyr` disables core dumps before it runs any command (`TM-MEM-11`). The refuse-to-start
//! mapping is a unit test in `main.rs`: no hook makes the real call fail. Synthetic values only.

#[cfg(target_os = "linux")]
mod linux {
    use std::fs;
    use std::process::{Command, Stdio};
    use std::time::{Duration, Instant};

    use crate::harness::{StateHome, no_socket};

    /// The "Max core file size" row of `/proc/<pid>/limits`: soft and hard.
    fn core_limit(pid: u32) -> (String, String) {
        let limits = fs::read_to_string(format!("/proc/{pid}/limits")).unwrap();
        let row = limits
            .lines()
            .find(|line| line.starts_with("Max core file size"))
            .unwrap();
        let mut fields = row.split_whitespace().skip(4);
        (
            fields.next().unwrap().to_owned(),
            fields.next().unwrap().to_owned(),
        )
    }

    /// Wait for the core limit of `pid` to read 0/0; the last value seen otherwise.
    fn core_limit_after_start(pid: u32) -> (String, String) {
        let start = Instant::now();
        loop {
            let seen = core_limit(pid);
            if seen == ("0".to_owned(), "0".to_owned()) || start.elapsed() > Duration::from_secs(10)
            {
                return seen;
            }
            std::thread::sleep(Duration::from_millis(20));
        }
    }

    #[test]
    fn a_running_tyr_has_a_core_limit_of_zero() {
        let home = StateHome::new();
        // The shell lifts the soft core limit to the hard one before it starts `tyr`, so a 0/0
        // seen afterwards was set by `tyr` and not inherited. A hard limit of 0 proves nothing.
        let mut child = Command::new("sh")
            .arg("-c")
            .arg("ulimit -S -c unlimited 2>/dev/null; [ \"$(ulimit -S -c)\" != 0 ] || exit 77; exec \"$0\" \"$@\"")
            .arg(env!("CARGO_BIN_EXE_tyr"))
            .args([
                "auth",
                "login",
                "--server",
                "https://vault.example.test",
                "--email",
                "user@example.test",
                "--password-stdin",
            ])
            .env_remove("TYR_LOG")
            .env_remove("HOME")
            .env("XDG_STATE_HOME", home.path())
            .env("XDG_CONFIG_HOME", "/nonexistent/config-home")
            .env("TYR_AGENT_SOCK", no_socket())
            // `tyr` waits for the password line while the pipe stays open.
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .unwrap();
        let observed = core_limit_after_start(child.id());
        child.kill().unwrap();
        child.wait().unwrap();
        assert_eq!(observed, ("0".to_owned(), "0".to_owned()));
    }
}
