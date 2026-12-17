//! Logging to stderr, level from `TYR_LOG`, else `cli.log_level` of the configuration file, else
//! `warn`.
//!
//! Under `--json` every log line is a JSON object too, so every stderr line parses; the layout of
//! those lines is not a contract.

use tracing::level_filters::LevelFilter;

fn level_of(value: &str) -> Option<LevelFilter> {
    match value {
        "error" => Some(LevelFilter::ERROR),
        "warn" => Some(LevelFilter::WARN),
        "info" => Some(LevelFilter::INFO),
        "debug" => Some(LevelFilter::DEBUG),
        "trace" => Some(LevelFilter::TRACE),
        _ => None,
    }
}

/// `cli.log_level` of the configuration file. Best effort, and silent: the subscriber is not
/// installed yet, and a file that is unsafe or invalid is reported by the command itself, after
/// usage (`cli-surface.md` section 13.4); here it only means "no level from the file".
fn file_level() -> Option<LevelFilter> {
    let Ok(path) = tyr_config::path_from_env() else {
        return None;
    };
    let Ok(loaded) = tyr_config::load(&path) else {
        return None;
    };
    loaded
        .values
        .get(&tyr_config::Key::CliLogLevel)
        .and_then(tyr_config::Value::as_text)
        .and_then(level_of)
}

/// Install the subscriber; `json` selects the JSON formatter.
pub fn init(json: bool) {
    // An unset or non-Unicode `TYR_LOG` means the default level.
    // arch-lint: allow(no-silent-result-drop)
    let requested = std::env::var("TYR_LOG").ok();
    let parsed = requested.as_deref().and_then(level_of);
    // A missing or invalid value falls back to the file, then the default (and warns below).
    // arch-lint: allow(no-silent-result-drop)
    let level = parsed.or_else(file_level).unwrap_or(LevelFilter::WARN);
    let builder = tracing_subscriber::fmt()
        .with_writer(std::io::stderr)
        .with_ansi(false)
        .with_max_level(level);
    // `try_init` fails only when a subscriber is already installed, which keeps that one.
    if json {
        // arch-lint: allow(no-silent-result-drop)
        builder.json().try_init().ok();
    } else {
        // arch-lint: allow(no-silent-result-drop)
        builder.try_init().ok();
    }
    if requested.is_some() && parsed.is_none() {
        tracing::warn!("TYR_LOG must be one of error, warn, info, debug, trace; using the default");
    }
}
