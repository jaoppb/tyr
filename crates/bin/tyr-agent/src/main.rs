//! `tyr-agent`: the agent composition root. Runs in the foreground, starts locked and serves the
//! agent socket until `SIGTERM` or `SIGINT`.

mod wiring;

use std::collections::BTreeMap;
use std::ffi::OsStr;
use std::process::ExitCode;
use std::sync::Arc;
use std::time::Duration;

use clap::Parser;
use tokio::signal::unix::{SignalKind, signal};
use tracing::level_filters::LevelFilter;
use tyr_agent_server::{ProfileSettings, Settings, SystemWallClock, Timings, TokioClock};
use tyr_config_file::agent::{self, AgentSettings, LoadError};
use tyr_keyring::{Keyring, RandomFailure, RandomSource};
use tyr_keyring_domain::IdleTimeout;
use tyr_store::{LOCK_WAIT, StateDir};
use tyr_vault::{NotificationTiming, SyncTiming};

use crate::wiring::Wiring;

/// The variable that shortens the wait for the state lock, in milliseconds, as for `tyr`. For
/// tests.
const WAIT_VARIABLE: &str = "TYR_STATE_LOCK_WAIT_MS";

/// The OS random source behind the port of `tyr-keyring`: IVs and new item keys of `encrypt`.
struct OsRandom;

impl RandomSource for OsRandom {
    fn fill(&self, buffer: &mut [u8]) -> Result<(), RandomFailure> {
        tyr_random::fill(buffer).map_err(|_| RandomFailure)
    }
}

/// The agent that holds the vault keys for `tyr`. Its settings are the `agent` table of
/// `config.toml`, read once at start.
#[derive(Debug, Parser)]
#[command(name = "tyr-agent", version)]
struct Args {}

/// The exit code of an unsafe or invalid configuration file, the one `tyr` uses for the same
/// fault (`cli-surface.md` section 4).
const CONFIG_EXIT: u8 = 16;

const fn config_message(error: LoadError) -> &'static str {
    match error {
        LoadError::Unsafe => {
            "the configuration file or its directory has unsafe ownership or permissions. \
             Fix them. Its path: tyr config path"
        }
        LoadError::Invalid => {
            "the configuration file is not valid. Fix it. Its path: tyr config path"
        }
    }
}

/// Read `config.toml`, once (`TM-DISK-10`), and warn about each key that is not known.
fn settings() -> Result<AgentSettings, LoadError> {
    let settings = agent::load_from_env(
        std::env::var_os("XDG_CONFIG_HOME").as_deref(),
        std::env::var_os("HOME").as_deref(),
    )?;
    for key in &settings.unknown {
        tracing::warn!(%key, "unknown configuration key");
    }
    Ok(settings)
}

/// The wait the variable asks for, or the bound when it is absent, not a number or over it.
fn wait_from(value: Option<&OsStr>) -> Duration {
    let Some(text) = value.and_then(OsStr::to_str) else {
        return LOCK_WAIT;
    };
    match text.parse::<u64>() {
        Ok(millis) if Duration::from_millis(millis) <= LOCK_WAIT => Duration::from_millis(millis),
        Ok(_) | Err(_) => LOCK_WAIT,
    }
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
    // Before anything else: no argument parsing, logging, runtime, socket or directory yet. No
    // flag, variable or build turns this off (`TM-MEM-6`, `TM-MEM-7`).
    if let Err(error) = harden() {
        return fail(error.message());
    }
    let Args {} = Args::parse();
    init_logging(LevelFilter::INFO);
    // Before the state and the socket, so that a refused file serves nothing.
    let settings = match settings() {
        Ok(settings) => settings,
        Err(error) => {
            eprintln!("tyr-agent: {}", config_message(error));
            return ExitCode::from(CONFIG_EXIT);
        }
    };
    let runtime = match tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
    {
        Ok(runtime) => runtime,
        Err(error) => return fail(&format!("cannot start the async runtime: {error}")),
    };
    let code = runtime.block_on(run(settings));
    // Exit never waits (`TM-MEM-14`): a use case can be inside a request to the server.
    runtime.shutdown_background();
    code
}

/// When the agent syncs and holds the channel, as the settings of one profile say.
fn timings(settings: &AgentSettings) -> Timings {
    Timings {
        sync: SyncTiming {
            interval: settings.sync.interval,
            retry_min: settings.sync.retry_min,
            retry_max: settings.sync.retry_max,
        },
        periodic: settings.periodic_sync,
        notifications: settings.notifications.map(|channel| NotificationTiming {
            debounce: channel.debounce,
            min_gap: channel.min_gap,
            retry_min: channel.retry_min,
            retry_max: channel.retry_max,
        }),
    }
}

/// The settings of every profile with a table of its own, resolved once (G4). `None` when an
/// idle timeout is out of range.
fn profiles(settings: &AgentSettings) -> Option<BTreeMap<String, ProfileSettings>> {
    settings
        .profiles
        .iter()
        .map(|(name, own)| {
            // Out of range is the answer of the whole start.
            // arch-lint: allow(no-silent-result-drop)
            let idle_timeout = IdleTimeout::new(own.idle_timeout).ok()?;
            let own = ProfileSettings {
                idle_timeout,
                timings: timings(own),
            };
            Some((name.clone(), own))
        })
        .collect()
}

async fn run(settings: AgentSettings) -> ExitCode {
    let (Ok(idle_timeout), Some(profiles)) =
        (IdleTimeout::new(settings.idle_timeout), profiles(&settings))
    else {
        return fail("the idle timeout is out of range");
    };
    let settings = Settings {
        timings: timings(&settings),
        profiles,
    };
    let (Ok(mut sigterm), Ok(mut sigint)) = (
        signal(SignalKind::terminate()),
        signal(SignalKind::interrupt()),
    ) else {
        return fail("cannot install the signal handlers");
    };
    let socket = tyr_ipc::socket_path_from_env();
    // A directory that cannot be resolved does not stop the agent: every request that needs the
    // state answers it.
    let wiring = Wiring::new(
        StateDir::from_env(),
        wait_from(std::env::var_os(WAIT_VARIABLE).as_deref()),
    );
    let server = match tyr_agent_server::bind(
        &socket,
        Keyring::new(idle_timeout, Arc::new(TokioClock))
            .with_wall_clock(Arc::new(SystemWallClock))
            .with_random_source(Arc::new(OsRandom)),
        wiring,
        settings,
    )
    .await
    {
        Ok(server) => server,
        Err(error) => return fail(&error.to_string()),
    };
    // Still locked and not yet serving: the slot that will hold the user key is protected once
    // (`TM-MEM-9`, `TM-MEM-10`); a failure warns and the agent goes on.
    let pages = server.with_key_memory(tyr_hardening::protect_pages);
    log_hardening(pages);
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

/// A hardening step that must succeed for the agent to start.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum HardenFailure {
    CoreDumps,
    Inspection,
}

impl HardenFailure {
    const fn message(self) -> &'static str {
        match self {
            Self::CoreDumps => "cannot disable core dumps",
            Self::Inspection => "cannot deny debugger attach",
        }
    }
}

/// Disable core dumps, then deny inspection. The OS error text is not kept (`TM-LEAK-1`).
fn harden() -> Result<(), HardenFailure> {
    tyr_hardening::disable_core_dumps().map_err(|_| HardenFailure::CoreDumps)?;
    tyr_hardening::deny_inspection().map_err(|_| HardenFailure::Inspection)
}

/// The start-up line and, for each page protection that failed, one warning.
fn log_hardening(pages: tyr_hardening::PageProtection) {
    if pages.mlock == tyr_hardening::Outcome::Failed {
        tracing::warn!("mlock of the key pages failed; they may reach swap");
    }
    if pages.dont_dump == tyr_hardening::Outcome::Failed {
        tracing::warn!("MADV_DONTDUMP of the key pages failed");
    }
    tracing::info!(
        "hardening: core_dumps=off inspection=denied mlock={} dontdump={}",
        pages.mlock.as_str(),
        pages.dont_dump.as_str()
    );
}

fn fail(message: &str) -> ExitCode {
    eprintln!("tyr-agent: {message}");
    ExitCode::FAILURE
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn each_hardening_failure_has_its_fixed_message() {
        assert_eq!(
            HardenFailure::CoreDumps.message(),
            "cannot disable core dumps"
        );
        assert_eq!(
            HardenFailure::Inspection.message(),
            "cannot deny debugger attach"
        );
    }

    #[test]
    fn the_lock_wait_is_45_seconds_unless_the_variable_shortens_it() {
        assert_eq!(wait_from(None), LOCK_WAIT);
        assert_eq!(
            wait_from(Some(OsStr::new("300"))),
            Duration::from_millis(300)
        );
        assert_eq!(wait_from(Some(OsStr::new("45001"))), LOCK_WAIT);
        assert_eq!(wait_from(Some(OsStr::new("soon"))), LOCK_WAIT);
    }

    #[test]
    fn each_configuration_failure_has_its_fixed_message_without_a_path() {
        for error in [LoadError::Unsafe, LoadError::Invalid] {
            let message = config_message(error);
            assert!(message.ends_with("Its path: tyr config path"), "{message}");
            assert!(!message.contains("  "), "{message}");
        }
    }
}
