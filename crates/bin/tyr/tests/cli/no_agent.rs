//! The commands that touch an account need an agent (D13 of #44); the others do not. An agent of
//! another protocol version is told apart by `hello` alone.

use std::collections::BTreeMap;
use std::fs;
use std::io::{BufRead, BufReader, Write};
use std::os::unix::net::UnixListener;

use serde_json::{Value, json};

use crate::harness::{
    StateHome, assert_error, no_socket, scratch, tyr_state, tyr_state_env, tyr_stdin,
};

/// The name and the content of every file of the state.
fn files(home: &StateHome) -> BTreeMap<String, Vec<u8>> {
    fs::read_dir(home.default_dir())
        .unwrap()
        .map(|entry| entry.unwrap())
        .map(|entry| {
            (
                entry.file_name().into_string().unwrap(),
                fs::read(entry.path()).unwrap(),
            )
        })
        .collect()
}

#[test]
fn every_account_command_is_exit_11_and_touches_nothing() {
    let home = StateHome::new();
    home.seed_logged_in();
    let before = files(&home);
    for command in [
        &["auth", "login", "--password-stdin"][..],
        &["auth", "logout"],
        &["auth", "status"],
        &["vault", "sync"],
        &["vault", "unlock", "--password-stdin"],
        &["vault", "lock"],
        &["vault", "status"],
    ] {
        let mut args = command.to_vec();
        args.push("--json");
        let out = tyr_stdin(no_socket(), home.path(), &args, &[], b"");
        assert_eq!(out.status.code(), Some(11), "{command:?}");
        assert_error(&out, "agent_unavailable");
        assert_eq!(out.stdout, [] as [u8; 0]);
    }
    assert_eq!(files(&home), before);
}

#[test]
fn what_needs_no_account_needs_no_agent_and_no_state() {
    let home = StateHome::new();
    for command in [
        &["password", "generate"][..],
        &["config", "list"],
        &["config", "path"],
        &["--help"],
        &["--version"],
    ] {
        let out = tyr_state(no_socket(), home.path(), command);
        assert_eq!(out.status.code(), Some(0), "{command:?}");
    }
    assert!(!home.state_dir().exists());
    // Under a trace log too: nothing tries the socket.
    let out = tyr_state_env(
        no_socket(),
        home.path(),
        &["password", "generate"],
        &[("TYR_LOG", "trace")],
    );
    assert_eq!(out.status.code(), Some(0));
}

/// `ipc-contract.md` section 5: the password never reaches an agent of protocol 1.
#[test]
fn an_agent_of_protocol_1_receives_hello_and_nothing_else() {
    for command in [
        &[
            "auth",
            "login",
            "--password-stdin",
            "--server",
            "https://vault.example.test",
            "--email",
            "user@example.test",
        ][..],
        &["vault", "unlock", "--password-stdin"],
    ] {
        let dir = scratch();
        let listener = UnixListener::bind(dir.join("agent.sock")).unwrap();
        let agent = std::thread::spawn(move || {
            let (stream, _) = listener.accept().unwrap();
            let mut reader = BufReader::new(stream.try_clone().unwrap());
            let mut writer = stream;
            let mut line = String::new();
            reader.read_line(&mut line).unwrap();
            let hello: Value = serde_json::from_str(&line).unwrap();
            let answer = json!({"id": hello["id"], "ok": {
                "protocol": 1, "build": "0.3.0", "capabilities": ["totp"]}});
            writeln!(writer, "{answer}").unwrap();
            let mut rest = String::new();
            while reader.read_line(&mut rest).unwrap_or(0) > 0 {}
            (hello["type"].clone(), rest)
        });
        let home = StateHome::new();
        let out = tyr_stdin(
            &dir.join("agent.sock"),
            home.path(),
            command,
            &[],
            b"synthetic-password\n",
        );
        assert_eq!(out.status.code(), Some(12), "{command:?}");
        assert!(
            String::from_utf8_lossy(&out.stderr).contains("Stop it, then run: tyr agent start"),
            "{command:?}"
        );
        assert_eq!(agent.join().unwrap(), (json!("hello"), String::new()));
        fs::remove_dir_all(dir).unwrap();
    }
}
