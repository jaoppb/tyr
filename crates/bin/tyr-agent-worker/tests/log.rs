//! The panic line of a worker says which profile it is of (`ipc-contract.md` section 11.7). The
//! logger is compiled into this test, which starts itself again to panic for real.

#[path = "../src/log.rs"]
mod log;

use std::process::Command;

use log::{Tagged, init, install_panic_hook};

const VARIABLE: &str = "TYR_TEST_PANIC";

#[test]
fn a_panic_is_one_line_of_the_profile_before_the_message() {
    if std::env::var_os(VARIABLE).is_some() {
        let tagged = Tagged::new("work");
        init(tagged.clone());
        install_panic_hook(tagged);
        tracing::info!("before");
        panic!("SYNTHETIC-PANIC");
    }
    let output = Command::new(std::env::current_exe().unwrap())
        .args(["a_panic_is_one_line", "--nocapture", "--test-threads=1"])
        .env(VARIABLE, "1")
        .env_remove("TYR_LOG")
        .output()
        .unwrap();
    let text = String::from_utf8_lossy(&output.stderr);
    let line = text.find("tyr-agent-worker: panic profile=work\n");
    let message = text.find("SYNTHETIC-PANIC");
    assert!(line.is_some() && line < message, "{text}");
    let logged = text.lines().find(|line| line.contains("before")).unwrap();
    assert!(logged.ends_with(" profile=work"), "{text}");
}

#[test]
fn every_line_of_an_event_is_tagged_once() {
    let tagged = Tagged::new("work");
    assert_eq!(
        tagged.tagged(b"INFO agent{profile=work}: locked\n"),
        b"INFO agent{profile=work}: locked\n"
    );
    assert_eq!(
        tagged.tagged(b"WARN first\nsecond\n"),
        b"WARN first profile=work\nsecond profile=work\n"
    );
}
