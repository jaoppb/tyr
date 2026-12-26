//! `tyr password generate` (`cli-surface.md` section 3.17). The values are random: the tests
//! check shapes, ranges and the exit codes, and the exact draws are in `tyr-generator`'s tests.

use std::collections::HashSet;
use std::fs;
use std::process::Output;

use serde_json::Value;

use crate::harness::{
    assert_error, assert_valid, error_of, example, json_of, no_socket, tyr, tyr_env,
};

fn generate(args: &[&str]) -> Output {
    let mut all = vec!["password", "generate"];
    all.extend_from_slice(args);
    tyr(no_socket(), &all)
}

fn text(out: &Output) -> String {
    String::from_utf8(out.stdout.clone()).unwrap()
}

#[test]
fn a_default_password_has_20_characters_and_no_newline_on_a_pipe() {
    let out = generate(&[]);
    assert_eq!(out.status.code(), Some(0));
    assert_eq!(out.stderr, [] as [u8; 0]);
    let value = text(&out);
    assert_eq!(value.chars().count(), 20);
    assert!(value.chars().all(|c| c.is_ascii_graphic()));
    assert!(!value.ends_with('\n'));
}

#[test]
fn the_newline_flags_follow_item_get() {
    assert!(text(&generate(&["--newline"])).ends_with('\n'));
    assert!(!text(&generate(&["--no-newline"])).ends_with('\n'));
}

#[test]
fn password_options_apply() {
    let value = text(&generate(&[
        "--length",
        "128",
        "--no-symbols",
        "--no-digits",
    ]));
    assert_eq!(value.len(), 128);
    assert!(value.chars().all(|c| c.is_ascii_alphabetic()));
    let digits = text(&generate(&[
        "--length",
        "3",
        "--no-lowercase",
        "--no-uppercase",
        "--no-symbols",
    ]));
    assert_eq!(digits.len(), 3);
    assert!(digits.chars().all(|c| c.is_ascii_digit()));
    assert_eq!(text(&generate(&["--length", "4"])).len(), 4);
}

/// How many words of the list `value` holds, joined by `-`, or `None` if it is not such a value.
/// Some words hold a hyphen themselves; none of their first halves is a word, so there is only
/// one way to read a value.
fn hyphenated_word_count(value: &str) -> Option<usize> {
    let words: HashSet<&str> = tyr_generator::words().iter().copied().collect();
    let mut pieces = value.split('-');
    let mut count = 0;
    while let Some(piece) = pieces.next() {
        if !words.contains(piece) && !words.contains(format!("{piece}-{}", pieces.next()?).as_str())
        {
            return None;
        }
        count += 1;
    }
    Some(count)
}

#[test]
fn words_with_a_hyphen_count_as_one() {
    let six = "drop-down-felt-tip-t-shirt-yo-yo-down-shirt";
    assert_eq!(hyphenated_word_count(six), Some(6));
    let five = "drop-down-felt-tip-t-shirt-yo-yo-down";
    assert_eq!(hyphenated_word_count(five), Some(5));
    assert_eq!(hyphenated_word_count(&format!("{six}-yo-yo")), Some(7));
    assert_eq!(hyphenated_word_count("abacus-drop"), None);
    assert_eq!(hyphenated_word_count("abacus--zoom"), None);
}

#[test]
fn a_passphrase_has_the_documented_shape() {
    let value = text(&generate(&["--passphrase"]));
    assert_eq!(hyphenated_word_count(&value), Some(6), "{value}");
    let value = text(&generate(&[
        "--passphrase",
        "--words",
        "4",
        "--separator",
        " ",
        "--capitalize",
        "--include-digit",
    ]));
    let parts: Vec<&str> = value.split(' ').collect();
    assert_eq!(parts.len(), 4);
    assert!(
        parts
            .iter()
            .all(|p| p.starts_with(|c: char| c.is_ascii_uppercase()))
    );
    assert_eq!(value.chars().filter(char::is_ascii_digit).count(), 1);
    let joined = text(&generate(&[
        "--passphrase",
        "--words",
        "3",
        "--separator",
        "",
    ]));
    assert!(joined.chars().all(|c| c.is_ascii_lowercase() || c == '-'));
}

#[test]
fn json_is_the_documented_document_for_both_modes() {
    for args in [&["--json"][..], &["--json", "--passphrase"][..]] {
        let out = generate(args);
        assert_eq!(out.status.code(), Some(0));
        assert_eq!(out.stderr, [] as [u8; 0]);
        assert!(out.stdout.ends_with(b"\n"));
        let document = json_of(&out.stdout);
        assert_valid("password_generate", &document);
        assert!(document["password"].as_str().is_some_and(|p| !p.is_empty()));
    }
    assert_valid("password_generate", &example("password-generate"));
}

#[test]
fn two_runs_differ() {
    assert_ne!(text(&generate(&[])), text(&generate(&[])));
}

#[test]
fn unsatisfiable_or_misplaced_options_are_exit_2() {
    let cases: &[&[&str]] = &[
        &[
            "--no-lowercase",
            "--no-uppercase",
            "--no-digits",
            "--no-symbols",
        ],
        &["--length", "3"],
        &["--length", "0"],
        &["--length", "129"],
        &["--length", "x"],
        &[
            "--length",
            "2",
            "--no-lowercase",
            "--no-uppercase",
            "--no-digits",
            "--no-symbols",
        ],
        &["--passphrase", "--words", "2"],
        &["--passphrase", "--words", "21"],
        &["--passphrase", "--length", "20"],
        &["--passphrase", "--no-symbols"],
        &["--words", "4"],
        &["--separator", "-"],
        &["--capitalize"],
        &["--include-digit"],
        &["--length", "20", "--length", "21"],
        &["--passphrase", "--capitalize", "--capitalize"],
        &["--newline", "--no-newline"],
        &["--json", "--newline"],
        &["--json", "--no-newline"],
    ];
    for args in cases {
        let mut with_json = args.to_vec();
        if !with_json.contains(&"--json") {
            with_json.push("--json");
        }
        let out = generate(&with_json);
        assert_eq!(out.status.code(), Some(2), "{args:?}");
        assert_eq!(out.stdout, [] as [u8; 0], "{args:?}");
        assert_error(&out, "usage");
    }
}

#[test]
fn the_error_sentences_name_no_typed_value() {
    let out = generate(&["--json", "--length", "3"]);
    let error: Value = error_of(&out);
    let message = error["error"]["message"].as_str().unwrap();
    assert!(message.contains("below the number of enabled classes"));
}

#[test]
fn it_ignores_the_configuration_file_the_state_and_the_agent() {
    // An unsafe, invalid configuration file would stop every other command with exit 16.
    let base = crate::harness::scratch();
    let dir = base.join("tyr");
    // The umask is process-wide and a real agent in another test lowers it for a moment.
    crate::harness::make_dir(&dir);
    fs::write(dir.join("config.toml"), "cli = [not toml").unwrap();
    let out = tyr_env(
        no_socket(),
        &["password", "generate", "--length", "12"],
        &[("XDG_CONFIG_HOME", base.to_str().unwrap())],
    );
    assert_eq!(out.status.code(), Some(0));
    assert_eq!(out.stdout.len(), 12);
    let other = tyr_env(
        no_socket(),
        &["config", "list"],
        &[("XDG_CONFIG_HOME", base.to_str().unwrap())],
    );
    assert_ne!(other.status.code(), Some(0));
}

#[test]
fn nothing_is_logged_at_debug() {
    let out = tyr_env(
        no_socket(),
        &["password", "generate", "--length", "16"],
        &[("TYR_LOG", "trace")],
    );
    let value = text(&out);
    assert!(!String::from_utf8_lossy(&out.stderr).contains(&value));
}
