//! What `tyr` writes: the `vault_status` document and the error document
//! (`docs/architecture/cli-output.schema.json`).

use std::process::ExitCode;

use serde::Serialize;
use tyr_ipc::LockState;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum AgentState {
    Reachable,
    Unreachable,
    Incompatible,
}

impl AgentState {
    const fn word(self) -> &'static str {
        match self {
            Self::Reachable => "reachable",
            Self::Unreachable => "unreachable (start it with: tyr-agent)",
            Self::Incompatible => "incompatible (restart tyr-agent to match this tyr)",
        }
    }
}

/// The `vault_status` document.
#[derive(Debug, Serialize)]
pub struct VaultStatus {
    agent: AgentState,
    state: Option<LockState>,
    idle_timeout_secs: Option<u64>,
    /// Always null in this slice: no cache exists yet.
    last_sync: Option<String>,
}

impl VaultStatus {
    pub const fn reachable(state: LockState, idle_timeout_secs: u64) -> Self {
        Self {
            agent: AgentState::Reachable,
            state: Some(state),
            idle_timeout_secs: Some(idle_timeout_secs),
            last_sync: None,
        }
    }

    pub const fn without_agent(agent: AgentState) -> Self {
        Self {
            agent,
            state: None,
            idle_timeout_secs: None,
            last_sync: None,
        }
    }

    pub fn print(&self, json: bool) {
        if json {
            println!("{}", serde_json::to_string(self).unwrap_or_default());
            return;
        }
        println!("agent: {}", self.agent.word());
        if let (Some(state), Some(secs)) = (self.state, self.idle_timeout_secs) {
            let state = match state {
                LockState::Locked => "locked",
                LockState::Unlocked => "unlocked",
            };
            println!("state: {state}");
            println!("idle timeout: {secs}s");
        }
        println!("last sync: never");
    }
}

#[derive(Debug, Clone, Copy, Serialize)]
#[serde(rename_all = "snake_case")]
enum ErrorCode {
    Usage,
    Internal,
}

#[derive(Serialize)]
struct ErrorBody<'a> {
    code: ErrorCode,
    message: &'a str,
    exit_code: u8,
}

/// A failure of this slice: `usage` (exit 2) or `internal` (exit 1).
#[derive(Debug, thiserror::Error)]
#[error("{message}")]
pub struct CliError {
    code: ErrorCode,
    exit_code: u8,
    message: String,
}

impl CliError {
    pub fn usage(message: &str) -> Self {
        Self {
            code: ErrorCode::Usage,
            exit_code: 2,
            message: message.to_owned(),
        }
    }

    pub fn internal(message: &str) -> Self {
        Self {
            code: ErrorCode::Internal,
            exit_code: 1,
            message: message.to_owned(),
        }
    }

    /// Write the error on stderr (JSON under `--json`) and return its exit code.
    pub fn report(self, json: bool) -> ExitCode {
        if json {
            let body = ErrorBody {
                code: self.code,
                message: &self.message,
                exit_code: self.exit_code,
            };
            let document = serde_json::json!({ "error": body });
            eprintln!("{document}");
        } else {
            eprintln!("tyr: {}", self.message);
        }
        ExitCode::from(self.exit_code)
    }
}
