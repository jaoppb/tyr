//! `tyr-agent`: the agent composition root. Runs in the foreground, starts locked and serves the
//! agent socket until `SIGTERM` or `SIGINT`.

use std::process::ExitCode;
use std::sync::Arc;

use clap::Parser;
use tokio::signal::unix::{SignalKind, signal};
use tracing::level_filters::LevelFilter;
use tyr_agent_server::TokioClock;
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
    let duration = tyr_ipc::parse_duration(text).map_err(|error| error.to_string())?;
    IdleTimeout::new(duration).map_err(|error| error.to_string())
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
    let server = match tyr_agent_server::bind(
        &socket,
        Keyring::new(args.idle_timeout, Arc::new(TokioClock)),
    )
    .await
    {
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
    fn the_minimum_of_one_second_applies_after_parsing() {
        assert_eq!(parse_idle_timeout("30s").unwrap().as_secs(), 30);
        assert_eq!(parse_idle_timeout("15m").unwrap().as_secs(), 900);
        assert!(parse_idle_timeout("0s").is_err());
        assert!(parse_idle_timeout("15").is_err());
        assert!(parse_idle_timeout("99999999999999999999h").is_err());
    }
}
