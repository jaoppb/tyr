//! The global flags: `--json`, `--no-prompt`, `--help`, `--version` and the colour rule.

use crate::harness::{error_of, no_socket, stderr_lines, tyr, tyr_env};

#[test]
fn help_and_version_are_exit_0_on_stdout_with_and_without_json() {
    for flag in ["--help", "--version"] {
        for json in [false, true] {
            let args: Vec<&str> = if json {
                vec!["--json", flag]
            } else {
                vec![flag]
            };
            let out = tyr(no_socket(), &args);
            assert_eq!(out.status.code(), Some(0), "{args:?}");
            assert!(!out.stdout.is_empty(), "{args:?}");
            assert!(out.stderr.is_empty(), "{args:?}");
            assert!(String::from_utf8(out.stdout).unwrap().contains("tyr"));
        }
    }
}

#[test]
fn global_flags_are_accepted_before_and_after_the_subcommand() {
    for args in [
        ["--json", "--no-prompt", "vault", "status"],
        ["vault", "status", "--json", "--no-prompt"],
    ] {
        let out = tyr(no_socket(), &args);
        assert_eq!(out.status.code(), Some(0), "{args:?}");
        assert!(serde_json::from_slice::<serde_json::Value>(&out.stdout).is_ok());
    }
}

#[test]
fn json_stderr_lines_all_parse_and_the_error_is_last() {
    for log in [None, Some("trace"), Some("not-a-level")] {
        let env: Vec<(&str, &str)> = log.map(|l| ("TYR_LOG", l)).into_iter().collect();
        let out = tyr_env(no_socket(), &["--json", "vault", "bogus"], &env);
        let lines = stderr_lines(&out);
        for line in &lines {
            assert!(
                serde_json::from_str::<serde_json::Value>(line)
                    .unwrap()
                    .is_object()
            );
        }
        let document = error_of(&out);
        assert_eq!(document["error"]["code"], "usage");
        if log != Some("trace") && log != Some("not-a-level") {
            assert_eq!(lines.len(), 1, "{lines:?}");
        }
    }
}

#[test]
fn an_invalid_log_level_warns_as_json_under_json() {
    let out = tyr_env(
        no_socket(),
        &["--json", "vault", "status"],
        &[("TYR_LOG", "loud")],
    );
    let lines = stderr_lines(&out);
    assert_ne!(lines, [] as [String; 0]);
    for line in lines {
        assert!(
            serde_json::from_str::<serde_json::Value>(&line)
                .unwrap()
                .is_object()
        );
    }
}

#[test]
fn no_output_carries_an_escape_byte() {
    for no_color in [None, Some("1")] {
        let env: Vec<(&str, &str)> = no_color.map(|v| ("NO_COLOR", v)).into_iter().collect();
        for args in [
            vec!["--help"],
            vec!["--version"],
            vec!["vault", "status"],
            vec!["vault", "bogus"],
            vec!["--json", "vault", "bogus"],
        ] {
            let out = tyr_env(no_socket(), &args, &env);
            assert!(
                !out.stdout.contains(&0x1b) && !out.stderr.contains(&0x1b),
                "{args:?}"
            );
        }
    }
}
