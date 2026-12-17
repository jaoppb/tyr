//! `tyr config` and the configuration file of every other command (`cli-surface.md` sections
//! 3.12 to 3.16 and 13). Synthetic values only (`TM-LEAK-7`).

use std::fs;
use std::os::unix::fs::{PermissionsExt, symlink};
use std::path::PathBuf;
use std::process::Output;

use serde_json::json;

use crate::harness::{
    StateHome, assert_error, assert_valid, error_of, example, json_of, no_socket, scratch,
    stderr_lines, tyr_state_env,
};

/// A scratch `XDG_CONFIG_HOME` with a `tyr` directory (mode 0755, as a normal `~/.config`).
struct ConfigHome {
    base: PathBuf,
}

impl ConfigHome {
    fn new() -> Self {
        let base = scratch();
        let dir = base.join("tyr");
        fs::create_dir(&dir).unwrap();
        fs::set_permissions(&dir, fs::Permissions::from_mode(0o755)).unwrap();
        Self { base }
    }

    fn dir(&self) -> PathBuf {
        self.base.join("tyr")
    }

    fn file(&self) -> PathBuf {
        self.dir().join("config.toml")
    }

    fn write(&self, text: &str, mode: u32) {
        fs::write(self.file(), text).unwrap();
        fs::set_permissions(self.file(), fs::Permissions::from_mode(mode)).unwrap();
    }

    fn run(&self, args: &[&str]) -> Output {
        self.run_env(args, &[])
    }

    fn run_env(&self, args: &[&str], env: &[(&str, &str)]) -> Output {
        let state = StateHome::new();
        let mut all = vec![("XDG_CONFIG_HOME", self.base.to_str().unwrap())];
        all.extend_from_slice(env);
        tyr_state_env(no_socket(), state.path(), args, &all)
    }
}

fn stdout(out: &Output) -> String {
    String::from_utf8(out.stdout.clone()).unwrap()
}

#[test]
fn list_prints_the_documents_and_the_human_form() {
    let home = ConfigHome::new();
    let out = home.run(&["config", "list", "--json"]);
    assert_eq!(out.status.code(), Some(0));
    let document = json_of(&out.stdout);
    assert_valid("config_list", &document);
    assert_eq!(
        document,
        json!([{"key": "cli.log_level", "value": "warn", "source": "default"}])
    );
    assert_eq!(document, example("config-list"));
    assert_eq!(out.stderr, [] as [u8; 0]);
    let out = home.run(&["config", "list"]);
    assert_eq!(stdout(&out), "cli.log_level  warn  default\n");
}

#[test]
fn get_prints_the_effective_value_with_its_source() {
    let home = ConfigHome::new();
    home.write("[cli]\nlog_level = \"debug\"\n", 0o600);
    let out = home.run(&["config", "get", "cli.log_level", "--json"]);
    assert_eq!(out.status.code(), Some(0));
    let document = json_of(&out.stdout);
    assert_valid("config_get", &document);
    assert_eq!(document, example("config-get"));
    // Human: the value and a newline, also when stdout is a pipe.
    assert_eq!(
        stdout(&home.run(&["config", "get", "cli.log_level"])),
        "debug\n"
    );
}

#[test]
fn the_environment_beats_the_file_beats_the_default() {
    let home = ConfigHome::new();
    let source = |env: &[(&str, &str)]| {
        let out = home.run_env(&["config", "get", "cli.log_level", "--json"], env);
        assert_eq!(out.status.code(), Some(0));
        let document = json_of(&out.stdout);
        (
            document["value"].as_str().unwrap().to_owned(),
            document["source"].as_str().unwrap().to_owned(),
        )
    };
    assert_eq!(source(&[]), ("warn".into(), "default".into()));
    home.write("[cli]\nlog_level = \"info\"\n", 0o600);
    assert_eq!(source(&[]), ("info".into(), "file".into()));
    assert_eq!(
        source(&[("TYR_LOG", "error")]),
        ("error".into(), "env".into())
    );
    // An invalid TYR_LOG does not win: the file is used (and `tyr` warns).
    assert_eq!(
        source(&[("TYR_LOG", "loud")]),
        ("info".into(), "file".into())
    );
}

#[test]
fn the_file_sets_the_log_level_and_the_environment_overrides_it() {
    let home = ConfigHome::new();
    home.write("[cli]\nlog_level = \"debug\"\n", 0o600);
    // At debug level the load of the file is logged.
    let out = home.run(&["config", "list"]);
    assert!(String::from_utf8_lossy(&out.stderr).contains("loading the configuration"));
    let out = home.run_env(&["config", "list"], &[("TYR_LOG", "error")]);
    assert_eq!(out.stderr, [] as [u8; 0]);
}

#[test]
fn set_writes_the_file_with_its_modes_and_prints_the_document() {
    let base = scratch();
    let home = ConfigHome { base };
    let out = home.run(&["config", "set", "cli.log_level", "trace", "--json"]);
    assert_eq!(out.status.code(), Some(0), "{:?}", out.stderr);
    let document = json_of(&out.stdout);
    assert_valid("config_set", &document);
    assert_eq!(document, json!({"key": "cli.log_level", "value": "trace"}));
    assert_eq!(
        fs::metadata(home.dir()).unwrap().permissions().mode() & 0o777,
        0o700
    );
    assert_eq!(
        fs::metadata(home.file()).unwrap().permissions().mode() & 0o777,
        0o600
    );
    assert_eq!(
        fs::read_to_string(home.file()).unwrap(),
        "[cli]\nlog_level = \"trace\"\n"
    );
    let out = home.run(&["config", "set", "cli.log_level", "info"]);
    assert_eq!(stdout(&out), "set cli.log_level\n");
    assert_eq!(
        stdout(&home.run(&["config", "get", "cli.log_level"])),
        "info\n"
    );
}

#[test]
fn set_warns_when_the_environment_still_overrides() {
    let home = ConfigHome::new();
    let out = home.run_env(
        &["config", "set", "cli.log_level", "info"],
        &[("TYR_LOG", "warn")],
    );
    assert_eq!(out.status.code(), Some(0));
    assert_eq!(
        stderr_lines(&out),
        ["tyr: warning: TYR_LOG is set and overrides the configuration file"]
    );
    let out = home.run_env(
        &["config", "set", "cli.log_level", "info", "--json"],
        &[("TYR_LOG", "warn")],
    );
    let lines = stderr_lines(&out);
    assert_eq!(lines.len(), 1);
    assert!(json_of(lines[0].as_bytes())["warning"]["message"].is_string());
}

#[test]
fn set_keeps_the_comments_and_unset_removes_only_the_key() {
    let home = ConfigHome::new();
    let text = "# mine\n[cli]\nlog_level = \"warn\" # why\nfuture = 1\n";
    home.write(text, 0o640);
    home.run(&["config", "set", "cli.log_level", "debug"]);
    assert_eq!(
        fs::read_to_string(home.file()).unwrap(),
        text.replace("\"warn\"", "\"debug\"")
    );
    assert_eq!(
        fs::metadata(home.file()).unwrap().permissions().mode() & 0o777,
        0o640
    );
    let out = home.run(&["config", "unset", "cli.log_level", "--json"]);
    let document = json_of(&out.stdout);
    assert_valid("config_unset", &document);
    assert_eq!(document, example("config-unset"));
    assert_eq!(
        fs::read_to_string(home.file()).unwrap(),
        "# mine\n[cli]\nfuture = 1\n"
    );
    // Again: nothing to remove is a success, human form.
    let out = home.run(&["config", "unset", "cli.log_level"]);
    assert_eq!(out.status.code(), Some(0));
    assert_eq!(stdout(&out), "unset cli.log_level\n");
}

#[test]
fn unset_with_no_file_creates_nothing() {
    let base = scratch();
    let home = ConfigHome { base };
    let out = home.run(&["config", "unset", "cli.log_level"]);
    assert_eq!(out.status.code(), Some(0));
    assert!(!home.dir().exists());
}

#[test]
fn the_set_example_matches_the_real_document() {
    let home = ConfigHome::new();
    let out = home.run(&["config", "set", "cli.log_level", "debug", "--json"]);
    assert_eq!(json_of(&out.stdout), example("config-set"));
}

#[test]
fn path_prints_the_path_and_whether_it_exists_even_when_the_file_is_broken() {
    let home = ConfigHome::new();
    let out = home.run(&["config", "path", "--json"]);
    assert_eq!(out.status.code(), Some(0));
    let document = json_of(&out.stdout);
    assert_valid("config_path", &document);
    assert_eq!(
        document,
        json!({"path": home.file().to_str().unwrap(), "exists": false})
    );
    home.write("[cli\nbroken", 0o666);
    let out = home.run(&["config", "path"]);
    assert_eq!(out.status.code(), Some(0));
    assert_eq!(stdout(&out), format!("{}\n", home.file().display()));
    let document = json_of(&home.run(&["config", "path", "--json"]).stdout);
    assert_eq!(document["exists"], true);
    let example = example("config-path");
    assert_valid("config_path", &example);
}

#[test]
fn path_with_no_usable_location_is_config_invalid() {
    let state = StateHome::new();
    let out = tyr_state_env(
        no_socket(),
        state.path(),
        &["config", "path", "--json"],
        &[("XDG_CONFIG_HOME", ""), ("HOME", "relative")],
    );
    assert_eq!(out.status.code(), Some(16));
    assert_error(&out, "config_invalid");
}

#[test]
fn unknown_keys_and_bad_values_are_usage_errors_that_echo_nothing() {
    let home = ConfigHome::new();
    for args in [
        &["config", "get", "nope.key"][..],
        &["config", "set", "nope.key", "x"],
        &["config", "unset", "nope.key"],
    ] {
        let out = home.run(args);
        assert_eq!(out.status.code(), Some(2), "{args:?}");
        assert_eq!(
            String::from_utf8(out.stderr).unwrap(),
            "tyr: unknown configuration key. Run: tyr config list\n"
        );
        assert!(!home.file().exists());
    }
    let out = home.run(&["config", "set", "cli.log_level", "sentinel-loud", "--json"]);
    assert_eq!(out.status.code(), Some(2));
    assert_error(&out, "usage");
    let message = error_of(&out)["error"]["message"]
        .as_str()
        .unwrap()
        .to_owned();
    assert!(message.contains("error, warn, info, debug, trace"));
    assert!(!message.contains("sentinel-loud"));
    assert!(!home.file().exists());
}

#[test]
fn an_unsafe_or_invalid_file_stops_ordinary_commands_with_exit_16() {
    let home = ConfigHome::new();
    // Unsafe: group-writable.
    home.write("", 0o664);
    let out = home.run(&["auth", "status", "--json"]);
    assert_eq!(out.status.code(), Some(16));
    assert_error(&out, "config_unsafe");
    let message = error_of(&out)["error"]["message"]
        .as_str()
        .unwrap()
        .to_owned();
    assert!(!message.contains(home.base.to_str().unwrap()));
    // Invalid: not TOML, a bad value, a wrong type.
    for text in [
        "[cli\nbroken",
        "[cli]\nlog_level = \"sentinel-loud\"\n",
        "cli = 3\n",
    ] {
        home.write(text, 0o600);
        let out = home.run(&["auth", "status", "--json"]);
        assert_eq!(out.status.code(), Some(16), "{text}");
        assert_error(&out, "config_invalid");
        assert_eq!(error_of(&out), example("error-exit-16-config_invalid"));
        assert!(!String::from_utf8_lossy(&out.stderr).contains("sentinel-loud"));
        // Human form.
        let out = home.run(&["auth", "status"]);
        assert_eq!(out.status.code(), Some(16));
        assert_eq!(
            String::from_utf8(out.stderr).unwrap(),
            "tyr: the configuration file is not valid. Fix it. Its path: tyr config path\n"
        );
    }
    // The config verbs that read it fail the same way.
    let out = home.run(&["config", "list", "--json"]);
    assert_error(&out, "config_invalid");
}

#[test]
fn a_usage_error_comes_before_the_configuration_error() {
    let home = ConfigHome::new();
    home.write("[cli\nbroken", 0o600);
    let out = home.run(&["auth", "bogus"]);
    assert_eq!(out.status.code(), Some(2));
    let out = home.run(&["config", "get", "nope.key"]);
    assert_eq!(out.status.code(), Some(2));
}

#[test]
fn vault_lock_and_help_ignore_a_broken_file() {
    let home = ConfigHome::new();
    home.write("[cli\nbroken", 0o666);
    // No agent runs: exit 11 is the lock's own answer, not 16.
    let out = home.run(&["vault", "lock", "--json"]);
    assert_eq!(out.status.code(), Some(11));
    assert_error(&out, "agent_unavailable");
    assert_eq!(home.run(&["--help"]).status.code(), Some(0));
    assert_eq!(home.run(&["--version"]).status.code(), Some(0));
}

#[test]
fn set_and_unset_refuse_a_symbolic_link_and_an_invalid_file() {
    let home = ConfigHome::new();
    let target = scratch().join("managed.toml");
    fs::write(&target, "[cli]\nlog_level = \"error\"\n").unwrap();
    fs::set_permissions(&target, fs::Permissions::from_mode(0o444)).unwrap();
    symlink(&target, home.file()).unwrap();
    // Reading follows the link.
    assert_eq!(
        stdout(&home.run(&["config", "get", "cli.log_level"])),
        "error\n"
    );
    for args in [
        &["config", "set", "cli.log_level", "info", "--json"][..],
        &["config", "unset", "cli.log_level", "--json"],
    ] {
        let out = home.run(args);
        assert_eq!(out.status.code(), Some(16), "{args:?}");
        assert_error(&out, "config_unsafe");
        assert_eq!(
            error_of(&out)["error"]["message"],
            "the configuration file is managed outside tyr and was not changed. Edit it where it is managed."
        );
    }
    assert_eq!(
        fs::read_to_string(&target).unwrap(),
        "[cli]\nlog_level = \"error\"\n"
    );
    fs::remove_file(home.file()).unwrap();
    home.write("[cli\nbroken", 0o600);
    let out = home.run(&["config", "set", "cli.log_level", "info", "--json"]);
    assert_error(&out, "config_invalid");
    assert_eq!(fs::read_to_string(home.file()).unwrap(), "[cli\nbroken");
}

#[test]
fn unknown_keys_warn_once_each_and_the_command_still_runs() {
    let home = ConfigHome::new();
    home.write(
        "[cli]\nlog_level = \"warn\"\nfuture = 1\n[pinentry]\nprogram = \"x\"\n",
        0o600,
    );
    let out = home.run(&["config", "get", "cli.log_level"]);
    assert_eq!(out.status.code(), Some(0));
    assert_eq!(stdout(&out), "warn\n");
    assert_eq!(
        stderr_lines(&out),
        [
            "tyr: warning: unknown configuration key cli.future",
            "tyr: warning: unknown configuration key pinentry"
        ]
    );
    // Under --json every stderr line is a JSON object.
    let out = home.run(&["auth", "status", "--json"]);
    assert_eq!(out.status.code(), Some(0));
    let lines = stderr_lines(&out);
    assert_eq!(lines.len(), 2);
    for line in lines {
        assert!(json_of(line.as_bytes())["warning"]["message"].is_string());
    }
}

#[test]
fn nothing_but_config_path_prints_the_path() {
    let home = ConfigHome::new();
    home.write(
        "[cli]\nlog_level = \"debug\"\nsentinel_key_name = 1\n",
        0o666,
    );
    let base = home.base.to_str().unwrap().to_owned();
    for args in [
        &["config", "list"][..],
        &["auth", "status"],
        &["config", "set", "cli.log_level", "info"],
    ] {
        let out = home.run_env(args, &[("TYR_LOG", "warn")]);
        let text = format!(
            "{}{}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        assert!(!text.contains(&base), "{args:?}: {text}");
    }
}

#[test]
fn the_error_examples_validate() {
    assert_valid("error", &example("error-exit-16-config_invalid"));
}
