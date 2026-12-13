//! `tyr-agent`: the agent composition root. Runs in the foreground, starts locked and serves the
//! agent socket until `SIGTERM` or `SIGINT`.

use std::process::ExitCode;
use std::time::Duration;

use clap::Parser;
use tokio::signal::unix::{SignalKind, signal};
use tracing::level_filters::LevelFilter;
use tyr_keyring::Keyring;
use tyr_keyring_domain::IdleTimeout;

/// The agent that holds the vault keys for `tyr`.
#[derive(Debug, Parser)]
#[command(name = "tyr-agent", version)]
struct Args {
    /// How long the agent stays unlocked after its last use: an integer and a unit s, m or h.
    #[arg(long, value_name = "DURATION", default_value = "15m", value_parser = parse_idle_timeout)]
    idle_timeout: IdleTimeout,
}

fn parse_idle_timeout(text: &str) -> Result<IdleTimeout, String> {
    let split = text.len().saturating_sub(1);
    let (digits, unit) = text
        .split_at_checked(split)
        .ok_or("expected a value like 15m")?;
    let unit_secs: u64 = match unit {
        "s" => 1,
        "m" => 60,
        "h" => 3600,
        _ => return Err("expected an integer followed by s, m or h, for example 15m".into()),
    };
    if digits.is_empty() || !digits.bytes().all(|b| b.is_ascii_digit()) {
        return Err("expected an integer followed by s, m or h, for example 15m".into());
    }
    let count: u64 = digits
        .parse()
        .map_err(|_| "the value is too large".to_owned())?;
    let secs = count
        .checked_mul(unit_secs)
        .ok_or("the value is too large")?;
    IdleTimeout::new(Duration::from_secs(secs)).map_err(|e| e.to_string())
}

/// Level from `TYR_LOG`; an invalid value gives the default and one warning.
fn init_logging(default: LevelFilter) {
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
    let level = parsed.unwrap_or(default);
    tracing_subscriber::fmt()
        .with_writer(std::io::stderr)
        .with_ansi(false)
        .with_max_level(level)
        .init();
    if requested.is_some() && parsed.is_none() {
        tracing::warn!("TYR_LOG must be one of error, warn, info, debug, trace; using the default");
    }
}

fn main() -> ExitCode {
    let args = Args::parse();
    init_logging(LevelFilter::INFO);
    let runtime = match tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
    {
        Ok(runtime) => runtime,
        Err(error) => return fail(&format!("cannot start the async runtime: {error}")),
    };
    runtime.block_on(run(args))
}

async fn run(args: Args) -> ExitCode {
    let (Ok(mut sigterm), Ok(mut sigint)) = (
        signal(SignalKind::terminate()),
        signal(SignalKind::interrupt()),
    ) else {
        return fail("cannot install the signal handlers");
    };
    let socket = tyr_ipc::socket_path_from_env();
    let server = match tyr_agent_server::bind(&socket, Keyring::locked(args.idle_timeout)).await {
        Ok(server) => server,
        Err(error) => return fail(&error.to_string()),
    };
    tracing::info!(socket = %socket.display(), "listening, locked");
    server
        .serve(async {
            tokio::select! {
                _ = sigterm.recv() => {}
                _ = sigint.recv() => {}
            }
        })
        .await;
    tracing::info!("stopped");
    ExitCode::SUCCESS
}

fn fail(message: &str) -> ExitCode {
    eprintln!("tyr-agent: {message}");
    ExitCode::FAILURE
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_durations_with_a_unit() {
        assert_eq!(parse_idle_timeout("30s").unwrap().as_secs(), 30);
        assert_eq!(parse_idle_timeout("15m").unwrap().as_secs(), 900);
        assert_eq!(parse_idle_timeout("2h").unwrap().as_secs(), 7200);
    }

    #[test]
    fn rejects_zero_and_malformed_values() {
        for bad in [
            "0s",
            "0",
            "15",
            "m",
            "",
            "-5m",
            "1.5h",
            "5d",
            "5 m",
            "99999999999999999999h",
        ] {
            assert!(parse_idle_timeout(bad).is_err(), "{bad}");
        }
    }
}
