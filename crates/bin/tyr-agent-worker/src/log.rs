//! The log of a worker: every line says which profile it is of (`ipc-contract.md` section 11.7).

use std::io::{self, Write};
use std::panic;

use tracing::level_filters::LevelFilter;

/// stderr, with `profile=<name>` at the end of each line that does not say it already.
#[derive(Debug, Clone)]
pub struct Tagged {
    tag: String,
}

impl Tagged {
    /// The writer of the lines of `profile`, a name that follows the rule of a profile name.
    #[must_use]
    pub fn new(profile: &str) -> Self {
        Self {
            tag: format!("profile={profile}"),
        }
    }

    /// `event` as it is written: each of its lines with the tag.
    #[must_use]
    pub fn tagged(&self, event: &[u8]) -> Vec<u8> {
        let text = String::from_utf8_lossy(event);
        let mut tagged = Vec::with_capacity(text.len() + self.tag.len() + 2);
        for line in text.lines() {
            tagged.extend_from_slice(line.as_bytes());
            // The only profile this process logs about is its own.
            if !line.contains(&self.tag) {
                tagged.push(b' ');
                tagged.extend_from_slice(self.tag.as_bytes());
            }
            tagged.push(b'\n');
        }
        tagged
    }
}

impl Write for Tagged {
    /// One event is one call, and leaves in one write, so that the lines of two processes on one
    /// stderr do not mix.
    fn write(&mut self, event: &[u8]) -> io::Result<usize> {
        io::stderr().write_all(&self.tagged(event))?;
        Ok(event.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        io::stderr().flush()
    }
}

/// Level from `TYR_LOG`; an invalid value gives the default and one warning.
pub fn init(tagged: Tagged) {
    // An unset or non-Unicode `TYR_LOG` means the default level.
    // arch-lint: allow(no-silent-result-drop)
    let requested = std::env::var("TYR_LOG").ok();
    let parsed = requested.as_deref().and_then(|v| match v {
        "error" => Some(LevelFilter::ERROR),
        "warn" => Some(LevelFilter::WARN),
        "info" => Some(LevelFilter::INFO),
        "debug" => Some(LevelFilter::DEBUG),
        "trace" => Some(LevelFilter::TRACE),
        _ => None,
    });
    // A missing or invalid value falls back to the default (and warns below).
    // arch-lint: allow(no-silent-result-drop)
    let level = parsed.unwrap_or(LevelFilter::INFO);
    tracing_subscriber::fmt()
        .with_writer(move || tagged.clone())
        .with_ansi(false)
        .with_max_level(level)
        .init();
    if requested.is_some() && parsed.is_none() {
        tracing::warn!("TYR_LOG must be one of error, warn, info, debug, trace; using the default");
    }
}

/// Write one line with the profile before the message of a panic.
pub fn install_panic_hook(tagged: Tagged) {
    let report = panic::take_hook();
    panic::set_hook(Box::new(move |info| {
        // Nothing to do when stderr is gone.
        // arch-lint: allow(no-silent-result-drop)
        tagged.clone().write_all(b"tyr-agent-worker: panic").ok();
        report(info);
    }));
}
