//! The flags of the program. Each run here ends before a window is opened.

use std::process::{Command, Output};

fn run(arguments: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_tyr-gui"))
        .args(arguments)
        // A program that ignored its arguments would find no session to open a window in.
        .env_remove("WAYLAND_DISPLAY")
        .env_remove("DISPLAY")
        .output()
        .unwrap()
}

#[test]
fn the_version_and_the_help_are_printed_and_no_window_opens() {
    let version = run(&["--version"]);
    assert_eq!(version.status.code(), Some(0));
    assert_eq!(
        String::from_utf8_lossy(&version.stdout),
        concat!("tyr-gui ", env!("CARGO_PKG_VERSION"), "\n")
    );
    let help = run(&["--help"]);
    assert_eq!(help.status.code(), Some(0));
    assert!(String::from_utf8_lossy(&help.stdout).contains("Usage: tyr-gui"));
}

#[test]
fn an_argument_it_does_not_know_is_a_usage_error() {
    for argument in ["--unknown", "work"] {
        let output = run(&[argument]);
        assert_eq!(output.status.code(), Some(2), "{argument}");
        assert!(output.stdout.is_empty(), "{argument}");
        assert!(!output.stderr.is_empty(), "{argument}");
    }
}
