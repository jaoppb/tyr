//! `tyr completion generate` and `tyr man generate` (`cli-surface.md` sections 3.29 and 3.30).
//!
//! The expectations are read from the command tree of the parser, so a new noun, verb or flag is
//! checked without a change here. bash and fish complete for real; zsh is checked for syntax and
//! for the names. The three shells come from the dev shell.

use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

use serde_json::Value;

use crate::harness::{
    assert_error, assert_valid, error_of, example, json_of, no_socket, scratch, tyr,
};

const SHELLS: [&str; 3] = ["bash", "zsh", "fish"];

/// One command of `tyr`: the words after `tyr`, its verbs, its long flags and the fixed values of
/// each place that has them.
struct Node {
    path: Vec<String>,
    verbs: Vec<String>,
    flags: Vec<String>,
    values: Vec<(Option<String>, Vec<String>)>,
}

fn nodes() -> Vec<Node> {
    fn walk(command: &clap::Command, path: &[String], nodes: &mut Vec<Node>) {
        let verbs = command.get_subcommands().map(|c| c.get_name().to_owned());
        let flags = command
            .get_arguments()
            .filter_map(clap::Arg::get_long)
            .map(|long| format!("--{long}"));
        let values = command
            .get_arguments()
            .filter(|arg| arg.get_action().takes_values())
            .map(|arg| {
                let flag = arg.get_long().map(|long| format!("--{long}"));
                let values = arg.get_possible_values();
                (
                    flag,
                    values.iter().map(|v| v.get_name().to_owned()).collect(),
                )
            })
            .filter(|(_, values): &(_, Vec<String>)| !values.is_empty())
            .collect();
        nodes.push(Node {
            path: path.to_vec(),
            verbs: verbs.collect(),
            flags: flags.collect(),
            values,
        });
        for subcommand in command.get_subcommands() {
            let mut path = path.to_vec();
            path.push(subcommand.get_name().to_owned());
            walk(subcommand, &path, nodes);
        }
    }
    let mut command = tyr_cli::cli::command().disable_help_subcommand(true);
    command.build();
    let mut nodes = Vec::new();
    walk(&command, &[], &mut nodes);
    nodes
}

fn generate(args: &[&str]) -> Output {
    let out = tyr(no_socket(), args);
    assert_eq!(out.status.code(), Some(0), "{args:?}");
    assert_eq!(out.stderr, [] as [u8; 0], "{args:?}");
    out
}

/// The script of `shell`, written to a file in `dir`.
fn script_file(dir: &Path, shell: &str) -> PathBuf {
    let path = dir.join(format!("tyr.{shell}"));
    let out = generate(&["completion", "generate", shell]);
    fs::write(&path, out.stdout).unwrap();
    path
}

/// Run `shell` with a scratch home, so no file of the person running the tests takes part.
fn run_shell(shell: &str, home: &Path, args: &[&str]) -> Output {
    let out = Command::new(shell)
        .args(args)
        .env("HOME", home)
        .env("XDG_CONFIG_HOME", home)
        .env("XDG_DATA_HOME", home)
        .current_dir(home)
        .output()
        .unwrap_or_else(|error| panic!("{shell} of the dev shell: {error}"));
    assert!(
        out.status.success(),
        "{shell}: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    out
}

/// One Tab: the words before the cursor, the word being typed and what must be offered.
struct Query {
    words: Vec<String>,
    current: String,
    expected: Vec<String>,
}

/// Every verb, flag and fixed value of the tree as the Tab that must offer it.
fn queries() -> Vec<Query> {
    let mut queries = Vec::new();
    for node in nodes() {
        let words: Vec<String> = [vec!["tyr".to_owned()], node.path.clone()].concat();
        let mut push = |extra: Option<&String>, current: &str, expected: &[String]| {
            if !expected.is_empty() {
                let mut words = words.clone();
                words.extend(extra.cloned());
                queries.push(Query {
                    words,
                    current: current.to_owned(),
                    expected: expected.to_vec(),
                });
            }
        };
        push(None, "", &node.verbs);
        push(None, "--", &node.flags);
        for (flag, values) in &node.values {
            push(flag.as_ref(), "", values);
        }
    }
    queries
}

/// Run every query in one shell process and compare: `answers` prints the candidates of each query,
/// one per line, then a line `=`.
fn assert_offers(shell: &str, queries: &[Query], stdout: &[u8]) {
    let text = String::from_utf8(stdout.to_vec()).unwrap();
    let answers: Vec<&str> = text.split("=\n").collect();
    assert_eq!(answers.len(), queries.len() + 1, "{shell}: {text}");
    for (query, answer) in queries.iter().zip(answers) {
        // fish puts a description after a tab.
        let offered: BTreeSet<&str> = answer
            .lines()
            .map(|line| line.split('\t').next().unwrap_or(line))
            .collect();
        for expected in &query.expected {
            assert!(
                offered.contains(expected.as_str()),
                "{shell}: {:?} + {:?} does not offer {expected}: {offered:?}",
                query.words,
                query.current,
            );
        }
    }
}

#[test]
fn bash_completes_every_verb_flag_and_fixed_value() {
    let home = scratch();
    let script = script_file(&home, "bash");
    let queries = queries();
    let driver: Vec<String> = queries
        .iter()
        .map(|query| {
            let words = query.words.join(" ");
            let current = &query.current;
            let previous = &query.words[query.words.len() - 1];
            format!(
                "COMP_WORDS=({words} '{current}'); COMP_CWORD={}; COMPREPLY=()\n\
                 _tyr tyr '{current}' '{previous}'\n\
                 printf '%s\\n' \"${{COMPREPLY[@]}}\"; echo =\n",
                query.words.len(),
            )
        })
        .collect();
    let driver = format!("source '{}'\n{}", script.display(), driver.concat());
    let out = run_shell("bash", &home, &["--norc", "--noprofile", "-c", &driver]);
    assert_offers("bash", &queries, &out.stdout);
}

#[test]
fn fish_completes_every_verb_flag_and_fixed_value() {
    let home = scratch();
    let script = script_file(&home, "fish");
    let queries = queries();
    let driver: Vec<String> = queries
        .iter()
        .map(|query| {
            let words = query.words.join(" ");
            format!("complete -C '{words} {}'; echo =\n", query.current)
        })
        .collect();
    let driver = format!("source '{}'\n{}", script.display(), driver.concat());
    let out = run_shell("fish", &home, &["--no-config", "-c", &driver]);
    assert_offers("fish", &queries, &out.stdout);
}

#[test]
fn each_script_passes_the_syntax_check_of_its_shell() {
    let home = scratch();
    for shell in SHELLS {
        let script = script_file(&home, shell);
        let script = script.to_str().unwrap();
        let flag = if shell == "fish" {
            "--no-execute"
        } else {
            "-n"
        };
        run_shell(shell, &home, &[flag, script]);
    }
}

#[test]
fn the_zsh_script_names_every_verb_flag_and_fixed_value() {
    let script = String::from_utf8(generate(&["completion", "generate", "zsh"]).stdout).unwrap();
    for name in queries().iter().flat_map(|query| &query.expected) {
        assert!(script.contains(name.as_str()), "{name}");
    }
}

#[test]
fn the_config_key_names_complete_and_any_key_still_parses() {
    let script = String::from_utf8(generate(&["completion", "generate", "fish"]).stdout).unwrap();
    for key in tyr_config::KEYS {
        assert!(script.contains(key.name()), "{}", key.name());
    }
    // The key names are in the script only: an unknown one is the same usage error as before.
    let out = tyr(no_socket(), &["--json", "config", "get", "no.such.key"]);
    assert_error(&out, "usage");
    assert!(
        error_of(&out)["error"]["message"]
            .as_str()
            .unwrap()
            .contains("key")
    );
}

#[test]
fn the_script_under_json_is_the_same_script() {
    let plain = generate(&["completion", "generate", "bash"]).stdout;
    let document = json_of(&generate(&["--json", "completion", "generate", "bash"]).stdout);
    assert_valid("completion_generate", &document);
    assert_valid("completion_generate", &example("completion-generate"));
    assert_eq!(document["shell"], "bash");
    assert_eq!(document["script"].as_str().unwrap().as_bytes(), plain);
}

/// The page names the tree calls for.
fn page_names() -> BTreeSet<String> {
    nodes()
        .iter()
        .map(|node| {
            let mut name = "tyr".to_owned();
            for word in &node.path {
                name.push('-');
                name.push_str(word);
            }
            format!("{name}.1")
        })
        .collect()
}

fn files_of(dir: &Path) -> BTreeSet<String> {
    fs::read_dir(dir)
        .unwrap()
        .map(|entry| entry.unwrap().file_name().into_string().unwrap())
        .collect()
}

#[test]
fn man_generate_writes_one_page_per_command_and_leaves_other_files_alone() {
    let dir = scratch().join("share").join("man1");
    let path = dir.to_str().unwrap();
    assert_eq!(generate(&["man", "generate", path]).stdout, [] as [u8; 0]);
    assert_eq!(files_of(&dir), page_names());

    fs::write(dir.join("other.1"), "kept").unwrap();
    fs::write(dir.join("tyr.1"), "stale").unwrap();
    generate(&["man", "generate", path]);
    assert_eq!(fs::read(dir.join("other.1")).unwrap(), b"kept");
    let root = fs::read_to_string(dir.join("tyr.1")).unwrap();
    let version = env!("CARGO_PKG_VERSION");
    // The title line: no date, and the version of this binary.
    assert!(
        root.contains(&format!(".TH tyr 1  \"tyr {version}\"")),
        "{root}"
    );
    let item_get = fs::read_to_string(dir.join("tyr-item-get.1")).unwrap();
    assert!(item_get.contains(&format!("\"tyr {version}\"")));
    assert!(item_get.contains("\\-\\-field"));
    // Nothing of the machine: not even the directory it was written to.
    assert!(!root.contains(path) && !item_get.contains(path));
}

#[test]
fn man_generate_under_json_lists_the_pages() {
    let dir = scratch();
    let document = json_of(&generate(&["--json", "man", "generate", dir.to_str().unwrap()]).stdout);
    assert_valid("man_generate", &document);
    assert_valid("man_generate", &example("man-generate"));
    let files: Vec<&str> = document["files"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(Value::as_str)
        .collect();
    assert_eq!(files, page_names().iter().collect::<Vec<_>>());
}

#[test]
fn a_directory_that_cannot_be_written_is_internal_and_is_not_echoed() {
    let file = scratch().join("a-file");
    fs::write(&file, "").unwrap();
    let path = file.to_str().unwrap();
    let out = tyr(no_socket(), &["--json", "man", "generate", path]);
    assert_error(&out, "internal");
    assert_eq!(
        error_of(&out)["error"]["message"],
        "cannot write the man pages. Check the directory and its permissions."
    );
    assert!(!String::from_utf8(out.stderr).unwrap().contains(path));
}

#[test]
fn the_hand_written_agent_page_names_the_flags_the_agent_takes() {
    let page =
        fs::read_to_string(Path::new(env!("CARGO_MANIFEST_DIR")).join("../../../man/tyr-agent.1"))
            .unwrap();
    assert!(page.starts_with(".TH tyr-agent 1 "), "{page}");
    let options = page
        .split(".SH OPTIONS\n")
        .nth(1)
        .and_then(|rest| rest.split(".SH ").next())
        .unwrap();
    let flags: Vec<&str> = options
        .lines()
        .filter(|line| line.contains("\\fB"))
        .collect();
    assert_eq!(
        flags,
        [
            "\\fB\\-h\\fR, \\fB\\-\\-help\\fR",
            "\\fB\\-V\\fR, \\fB\\-\\-version\\fR"
        ]
    );
}
