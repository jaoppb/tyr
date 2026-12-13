//! `tyr`: the CLI composition root. This slice has one command, `tyr vault status`.

mod logging;
mod output;

use std::process::ExitCode;

use clap::error::ErrorKind;
use clap::{Args, Parser, Subcommand};
use tyr_agent_client::{ClientError, Unavailable, fetch_status};

use output::{AgentState, CliError, VaultStatus};

/// An unofficial Bitwarden CLI.
#[derive(Debug, Parser)]
#[command(name = "tyr", version, arg_required_else_help = true)]
struct Cli {
    /// Print one JSON document on stdout, or one JSON error document on stderr.
    #[arg(long, global = true)]
    json: bool,
    /// Never prompt. Accepted now, used by commands that prompt.
    #[arg(long, global = true)]
    no_prompt: bool,
    #[command(subcommand)]
    command: Command,
}

#[derive(Debug, Subcommand)]
enum Command {
    /// Lock state and agent status.
    Vault(VaultArgs),
}

#[derive(Debug, Args)]
struct VaultArgs {
    #[command(subcommand)]
    command: VaultCommand,
}

#[derive(Debug, Subcommand)]
enum VaultCommand {
    /// Report whether the agent is reachable and locked.
    Status,
}

fn main() -> ExitCode {
    logging::init();
    let json = std::env::args_os()
        .take_while(|a| a != "--")
        .any(|a| a == "--json");
    let cli = match Cli::try_parse() {
        Ok(cli) => cli,
        Err(error) => {
            if matches!(
                error.kind(),
                ErrorKind::DisplayHelp | ErrorKind::DisplayVersion
            ) {
                error.exit();
            }
            let text = error.to_string();
            // An empty or unprefixed clap message is shown as it is.
            // arch-lint: allow(no-silent-result-drop)
            let first = text.lines().next().unwrap_or_default();
            // arch-lint: allow(no-silent-result-drop)
            let message = first.strip_prefix("error: ").unwrap_or(first);
            return CliError::usage(message).report(json);
        }
    };
    let Cli {
        json,
        no_prompt: _,
        command,
    } = cli;
    match command {
        Command::Vault(VaultArgs {
            command: VaultCommand::Status,
        }) => vault_status(json),
    }
}

fn vault_status(json: bool) -> ExitCode {
    let runtime = match tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
    {
        Ok(runtime) => runtime,
        Err(error) => {
            return CliError::internal(&format!("cannot start the async runtime: {error}"))
                .report(json);
        }
    };
    let socket = tyr_ipc::socket_path_from_env();
    let status = match runtime.block_on(fetch_status(&socket)) {
        Ok(status) => VaultStatus::reachable(status.state, status.idle_timeout_secs),
        Err(ClientError::Unavailable(unavailable)) => {
            if let Unavailable::UnsafeLocation(reason) = &unavailable {
                eprintln!("tyr: warning: not connecting to the agent: {reason}");
            }
            VaultStatus::without_agent(AgentState::Unreachable)
        }
        Err(ClientError::VersionMismatch { .. }) => {
            VaultStatus::without_agent(AgentState::Incompatible)
        }
        Err(error @ ClientError::Protocol(_)) => {
            return CliError::internal(&error.to_string()).report(json);
        }
    };
    status.print(json);
    ExitCode::SUCCESS
}
