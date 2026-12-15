//! Helpers shared by every integration test.
//!
//! - [`tyr`] runs the real binary with `TYR_LOG`, `NO_COLOR` and the socket variables scrubbed.
//! - [`assert_valid`] validates a document against a `$defs` entry of the output schema, and
//!   [`example`] reads `docs/architecture/cli-examples/<name>.json`.
//! - [`error_of`] and [`assert_error`] read the error document, the last line of stderr.
//! - [`fake_agent`] serves the `tyr-ipc` handshake and a `status` answer on a scratch socket.
//!
//! The validator is `jsonschema` with default features off: no HTTP resolver, no network.
//! Tests use synthetic values only (`TM-LEAK-7`).

use std::fs;
use std::io::{BufRead, BufReader, Write};
use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
use std::os::unix::net::UnixListener;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::sync::atomic::{AtomicU32, Ordering};
use std::thread::{self, JoinHandle};

use serde_json::{Value, json};
use tyr_ipc::{HelloOk, Id, LockState, Payload, Response, StatusOk, encode_response};

/// A fresh scratch directory with mode 0700.
pub fn scratch() -> PathBuf {
    static N: AtomicU32 = AtomicU32::new(0);
    let dir = std::env::temp_dir().join(format!(
        "tyr-bin-{}-{}",
        std::process::id(),
        N.fetch_add(1, Ordering::Relaxed)
    ));
    fs::DirBuilder::new().mode(0o700).create(&dir).unwrap();
    fs::set_permissions(&dir, fs::Permissions::from_mode(0o700)).unwrap();
    dir
}

/// Run the `tyr` binary against the agent socket `sock`.
pub fn tyr(sock: &Path, args: &[&str]) -> Output {
    tyr_env(sock, args, &[])
}

/// Run the `tyr` binary with extra environment variables (for example `TYR_LOG`, `NO_COLOR`).
pub fn tyr_env(sock: &Path, args: &[&str], env: &[(&str, &str)]) -> Output {
    let mut command = Command::new(env!("CARGO_BIN_EXE_tyr"));
    command
        .args(args)
        .env_remove("TYR_LOG")
        .env_remove("NO_COLOR")
        .env_remove("XDG_RUNTIME_DIR")
        .env("TYR_AGENT_SOCK", sock);
    for (key, value) in env {
        command.env(key, value);
    }
    command.output().unwrap()
}

/// A socket path nothing listens on.
pub fn no_socket() -> &'static Path {
    Path::new("/nonexistent/agent.sock")
}

/// Parse `bytes` as one JSON document.
pub fn json_of(bytes: &[u8]) -> Value {
    serde_json::from_slice(bytes).unwrap()
}

fn docs() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../../../docs/architecture")
}

/// Validate `instance` against the `$defs` entry `def` of the output schema.
pub fn assert_valid(def: &str, instance: &Value) {
    let schema_text = fs::read_to_string(docs().join("cli-output.schema.json")).unwrap();
    let mut schema: Value = serde_json::from_str(&schema_text).unwrap();
    schema["$ref"] = json!(format!("#/$defs/{def}"));
    let validator = jsonschema::validator_for(&schema).unwrap();
    let errors: Vec<String> = validator
        .iter_errors(instance)
        .map(|error| error.to_string())
        .collect();
    assert!(
        errors.is_empty(),
        "{instance} is not a valid {def}: {errors:?}"
    );
}

/// The example document `docs/architecture/cli-examples/<name>.json`.
pub fn example(name: &str) -> Value {
    let path = docs().join("cli-examples").join(format!("{name}.json"));
    json_of(&fs::read(path).unwrap())
}

/// The non-empty lines of stderr.
pub fn stderr_lines(output: &Output) -> Vec<String> {
    String::from_utf8(output.stderr.clone())
        .unwrap()
        .lines()
        .map(str::to_owned)
        .collect()
}

/// The error document: the last line of stderr, which must be the only one with `error`.
pub fn error_of(output: &Output) -> Value {
    let lines = stderr_lines(output);
    let (last, before) = lines.split_last().expect("stderr is empty");
    for line in before {
        let value: Value = serde_json::from_str(line).unwrap();
        assert!(
            value.get("error").is_none(),
            "an earlier error line: {line}"
        );
    }
    json_of(last.as_bytes())
}

/// Assert the run failed with `code`, empty stdout and a valid error document.
pub fn assert_error(output: &Output, code: &str) {
    let document = error_of(output);
    assert_valid("error", &document);
    assert_eq!(document["error"]["code"], code);
    assert_eq!(
        output.status.code(),
        Some(i32::try_from(document["error"]["exit_code"].as_i64().unwrap()).unwrap())
    );
    assert_eq!(output.stdout, [] as [u8; 0]);
}

/// A fake agent speaking `protocol` on `dir/agent.sock`, answering `hello` and one `status`.
pub fn fake_agent(dir: &Path, protocol: u32) -> JoinHandle<()> {
    let listener = UnixListener::bind(dir.join("agent.sock")).unwrap();
    thread::spawn(move || {
        let (stream, _) = listener.accept().unwrap();
        let mut reader = BufReader::new(stream.try_clone().unwrap());
        let mut writer = stream;
        let mut line = String::new();
        let mut step = 0;
        while reader.read_line(&mut line).unwrap_or(0) > 0 {
            line.clear();
            step += 1;
            let response = if step == 1 {
                let hello = HelloOk {
                    protocol,
                    build: "0.0.0".into(),
                    capabilities: vec![],
                };
                Response::ok(Some(Id::Int(1)), Payload::Hello(hello))
            } else {
                let status = StatusOk {
                    state: LockState::Locked,
                    idle_timeout_secs: 900,
                };
                Response::ok(Some(Id::Int(2)), Payload::Status(status))
            };
            writer
                .write_all(encode_response(&response).unwrap().as_bytes())
                .unwrap();
        }
    })
}
