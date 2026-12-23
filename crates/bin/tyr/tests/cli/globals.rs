//! The global flags: `--json`, `--no-prompt`, `--help`, `--version` and the colour rule.

use crate::harness::{assert_error, error_of, no_socket, stderr_lines, tyr, tyr_env};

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
        // With no agent the command runs and fails as `agent_unavailable`, not as a usage error.
        let out = tyr(no_socket(), &args);
        assert_eq!(out.status.code(), Some(11), "{args:?}");
        assert_error(&out, "agent_unavailable");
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

/// Whether `bytes` hold an escape sequence.
fn has_escape(bytes: &[u8]) -> bool {
    bytes.contains(&0x1b)
}

fn run_painted(args: &[&str], colors: tyr_cli::globals::Colors) -> (u8, Vec<u8>, Vec<u8>) {
    let (mut stdout, mut stderr) = (Vec::new(), Vec::new());
    let code = tyr_cli::cli::run_with(
        std::iter::once("tyr")
            .chain(args.iter().copied())
            .map(std::ffi::OsString::from),
        args.contains(&"--json"),
        colors,
        &mut stdout,
        &mut stderr,
    );
    (code, stdout, stderr)
}

#[test]
fn help_is_painted_only_when_stdout_is_and_never_under_json() {
    use tyr_cli::globals::Colors;
    let on = Colors {
        out: true,
        err: true,
    };
    for args in [
        vec!["--help"],
        vec!["item", "list", "--help"],
        vec!["--version"],
    ] {
        let (code, out, err) = run_painted(&args, on);
        assert_eq!(code, 0);
        assert_eq!(err, b"");
        let plain = String::from_utf8(run_painted(&args, Colors::NONE).1).unwrap();
        assert!(!plain.contains('\x1b'), "{args:?}");
        if args != ["--version"] {
            assert!(has_escape(&out), "{args:?}");
        }
        // The same words, painted or not.
        let stripped: String = String::from_utf8(out)
            .unwrap()
            .split('\x1b')
            .enumerate()
            .map(|(i, part)| {
                if i == 0 {
                    part.to_owned()
                } else {
                    part.split_once('m')
                        .map_or(String::new(), |(_, rest)| rest.to_owned())
                }
            })
            .collect();
        assert_eq!(stripped, plain, "{args:?}");
        let mut json = args.clone();
        json.push("--json");
        assert!(!has_escape(&run_painted(&json, on).1), "{json:?}");
    }
    // stdout alone decides the help.
    let (_, out, _) = run_painted(
        &["--help"],
        Colors {
            out: false,
            err: true,
        },
    );
    assert!(!has_escape(&out));
}

#[test]
fn usage_errors_are_painted_by_stderr_alone_and_never_under_json() {
    use tyr_cli::globals::Colors;
    let (code, out, err) = run_painted(
        &["bogus"],
        Colors {
            out: false,
            err: true,
        },
    );
    assert_eq!(code, 2);
    assert_eq!(out, b"");
    let err = String::from_utf8(err).unwrap();
    assert!(err.contains('\x1b') && err.contains("unknown command. Run: tyr --help"));
    for (args, colors) in [
        (
            vec!["bogus"],
            Colors {
                out: true,
                err: false,
            },
        ),
        (
            vec!["--json", "bogus"],
            Colors {
                out: true,
                err: true,
            },
        ),
    ] {
        assert!(!has_escape(&run_painted(&args, colors).2), "{args:?}");
    }
}

#[test]
fn the_binary_writes_no_escape_when_piped_under_no_color_or_json() {
    for (args, env) in [
        (vec!["vault", "status"], vec![]),
        (vec!["vault", "status"], vec![("NO_COLOR", "1")]),
        (vec!["--json", "vault", "status"], vec![]),
        (vec!["--help"], vec![]),
        (vec!["bogus"], vec![]),
        (vec!["--json", "bogus"], vec![]),
        (vec!["config", "list"], vec![]),
    ] {
        let out = tyr_env(no_socket(), &args, &env);
        assert!(!has_escape(&out.stdout), "{args:?} {env:?}");
        assert!(!has_escape(&out.stderr), "{args:?} {env:?}");
    }
}
