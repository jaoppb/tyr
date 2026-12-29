//! `tyr-agent`: the supervisor composition root (`ipc-contract.md` section 11). Runs in
//! the foreground, starts one worker per profile and serves the agent socket until `SIGTERM` or
//! `SIGINT`.

mod activation;
mod process;
mod settings;

use std::process::ExitCode;

use clap::Parser;
use tokio::signal::unix::{SignalKind, signal};
use tracing::level_filters::LevelFilter;
use tyr_config_file::agent::{self, LoadError};
use tyr_hardening::ProgramError;
use tyr_supervisor::{Config, Options, StateRoot, Supervisor};

use crate::process::Processes;

/// The agent that holds the vault keys for `tyr`, one worker process per account. Its settings are the `agent` table of `config.toml`, read once at
/// start.
#[derive(Debug, Parser)]
#[command(name = "tyr-agent", version)]
struct Args {}

/// The exit code of an unsafe or invalid configuration file (`cli-surface.md` section 4).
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

/// Why there is no worker to start, without a path (`TM-LEAK-2`).
const fn worker_message(error: ProgramError) -> &'static str {
    match error {
        ProgramError::Unusable => {
            "cannot run tyr-agent-worker. Install it in the same directory as tyr-agent."
        }
        ProgramError::Unsafe => {
            "tyr-agent-worker or its directory has unsafe ownership or permissions. Fix them."
        }
    }
}

/// Level from `TYR_LOG`; an invalid value gives the default and one warning.
fn init_logging() {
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
        .with_writer(std::io::stderr)
        .with_ansi(false)
        .with_max_level(level)
        .init();
    if requested.is_some() && parsed.is_none() {
        tracing::warn!("TYR_LOG must be one of error, warn, info, debug, trace; using the default");
    }
}

fn main() -> ExitCode {
    // Before anything else (`TM-MEM-6`, `TM-MEM-7`): master passwords pass through this process.
    if let Err(error) = harden() {
        return fail(error.message());
    }
    let Args {} = Args::parse();
    init_logging();
    // First, while descriptor 3 is still what the service manager put there.
    let inherited = match activation::inherited() {
        Ok(inherited) => inherited,
        Err(error) => return fail(&error.to_string()),
    };
    // Once: a worker opens no configuration file.
    let config = match agent::load_from_env(
        std::env::var_os("XDG_CONFIG_HOME").as_deref(),
        std::env::var_os("HOME").as_deref(),
    ) {
        Ok(settings) => {
            for key in &settings.unknown {
                tracing::warn!(%key, "unknown configuration key");
            }
            settings::config(&settings)
        }
        Err(error) => {
            report(config_message(error));
            return ExitCode::from(CONFIG_EXIT);
        }
    };
    // Resolved once, links included, so that a later upgrade moves nothing under it.
    let directory = std::env::current_exe()
        .and_then(std::fs::canonicalize)
        // Reported below as the program that cannot be found.
        // arch-lint: allow(no-silent-result-drop)
        .ok()
        .and_then(|program| program.parent().map(std::path::Path::to_owned));
    let Some(directory) = directory else {
        return fail("cannot find the directory of the program");
    };
    // Before the lock and the move of `default`, so that an install with no worker changes
    // nothing. The same check runs before every start of a worker.
    if let Err(error) = process::check_worker(&directory) {
        return fail(worker_message(error));
    }
    // Before the runtime, and alive as long as the process: every worker is forked on it.
    let processes = match Processes::new(directory) {
        Ok(processes) => processes,
        Err(error) => return fail(&format!("cannot start the starter thread: {error}")),
    };
    let runtime = match tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
    {
        Ok(runtime) => runtime,
        Err(error) => return fail(&format!("cannot start the async runtime: {error}")),
    };
    let code = runtime.block_on(run(config, processes, inherited));
    // Exit never waits (`TM-MEM-14`).
    runtime.shutdown_background();
    code
}

async fn run(
    config: Config,
    processes: Processes,
    inherited: Option<std::os::unix::net::UnixListener>,
) -> ExitCode {
    // Watched before the first worker starts, so that no end is missed.
    let (Ok(mut sigterm), Ok(mut sigint), Ok(mut sigchld)) = (
        signal(SignalKind::terminate()),
        signal(SignalKind::interrupt()),
        signal(SignalKind::child()),
    ) else {
        return fail("cannot install the signal handlers");
    };
    let reaper = processes.clone();
    tokio::spawn(async move {
        while sigchld.recv().await.is_some() {
            reaper.reap();
        }
    });
    tracing::info!("hardening: core_dumps=off inspection=denied");
    let socket = tyr_ipc::socket_path_from_env();
    let options = Options {
        socket: socket.clone(),
        state: StateRoot::from_env(),
        config,
        inherited,
    };
    let supervisor = match Supervisor::start(options, processes).await {
        Ok(supervisor) => supervisor,
        Err(error) => return fail(&error.to_string()),
    };
    tracing::info!(socket = %socket.display(), "listening");
    supervisor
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

fn report(message: &str) {
    eprintln!("tyr-agent: {message}");
}

fn fail(message: &str) -> ExitCode {
    report(message);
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
    fn each_configuration_failure_has_its_fixed_message_without_a_path() {
        for error in [LoadError::Unsafe, LoadError::Invalid] {
            let message = config_message(error);
            assert!(message.ends_with("Its path: tyr config path"), "{message}");
            assert!(!message.contains("  "), "{message}");
        }
    }

    #[test]
    fn each_worker_failure_has_its_fixed_message_without_a_path() {
        for error in [ProgramError::Unusable, ProgramError::Unsafe] {
            let message = worker_message(error);
            assert!(message.contains("tyr-agent-worker"), "{message}");
            assert!(!message.contains('/'), "{message}");
        }
    }
}
