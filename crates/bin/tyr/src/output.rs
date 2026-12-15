//! What `tyr` writes besides errors: the `vault_status` document and warnings
//! (`docs/architecture/cli-output.schema.json`).

use std::io::Write;

use serde::Serialize;
use tyr_ipc::LockState;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
/// Whether the agent can be used.
pub enum AgentState {
    /// The agent answered.
    Reachable,
    /// Nothing answered.
    Unreachable,
    /// Another protocol version.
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
    /// The cache's `synced_at`, RFC 3339 UTC; null when there is no cache.
    last_sync: Option<String>,
}

impl VaultStatus {
    /// A reachable agent and its answer.
    #[must_use]
    pub const fn reachable(
        state: LockState,
        idle_timeout_secs: u64,
        last_sync: Option<String>,
    ) -> Self {
        Self {
            agent: AgentState::Reachable,
            state: Some(state),
            idle_timeout_secs: Some(idle_timeout_secs),
            last_sync,
        }
    }

    /// No agent answer: only why.
    #[must_use]
    pub const fn without_agent(agent: AgentState, last_sync: Option<String>) -> Self {
        Self {
            agent,
            state: None,
            idle_timeout_secs: None,
            last_sync,
        }
    }

    /// Write the document, or its human form, on `out`.
    ///
    /// # Errors
    ///
    /// The error of writing to `out`.
    pub fn write(&self, json: bool, out: &mut impl Write) -> std::io::Result<()> {
        if json {
            return writeln!(out, "{}", serde_json::to_string(self).unwrap_or_default());
        }
        writeln!(out, "agent: {}", self.agent.word())?;
        if let (Some(state), Some(secs)) = (self.state, self.idle_timeout_secs) {
            let state = match state {
                LockState::Locked => "locked",
                LockState::Unlocked => "unlocked",
            };
            writeln!(out, "state: {state}")?;
            writeln!(out, "idle timeout: {secs}s")?;
        }
        match &self.last_sync {
            Some(time) => writeln!(out, "last sync: {time}"),
            None => writeln!(out, "last sync: never"),
        }
    }
}

/// The `vault_unlock` document.
#[derive(Debug, Clone, Copy, Serialize)]
pub struct VaultUnlock;

impl VaultUnlock {
    /// Write the document, or its human form, on `out`.
    ///
    /// # Errors
    ///
    /// The error of writing to `out`.
    pub fn write(json: bool, out: &mut impl Write) -> std::io::Result<()> {
        if json {
            return writeln!(out, r#"{{"state":"unlocked"}}"#);
        }
        writeln!(out, "unlocked")
    }
}

/// The `vault_lock` document.
#[derive(Debug, Clone, Copy, Serialize)]
pub struct VaultLock;

impl VaultLock {
    /// Write the document, or its human form, on `out`.
    ///
    /// # Errors
    ///
    /// The error of writing to `out`.
    pub fn write(json: bool, out: &mut impl Write) -> std::io::Result<()> {
        if json {
            return writeln!(out, r#"{{"state":"locked"}}"#);
        }
        writeln!(out, "locked")
    }
}

/// The `auth_status` document.
#[derive(Debug, Serialize)]
pub struct AuthStatus<'a> {
    logged_in: bool,
    server: Option<&'a str>,
    email: Option<&'a str>,
}

impl<'a> AuthStatus<'a> {
    /// The status for `logged_in` and the kept account, when there is one.
    #[must_use]
    pub const fn new(logged_in: bool, account: Option<(&'a str, &'a str)>) -> Self {
        match account {
            Some((server, email)) => Self {
                logged_in,
                server: Some(server),
                email: Some(email),
            },
            None => Self {
                logged_in,
                server: None,
                email: None,
            },
        }
    }

    /// Write the document, or its human form, on `out`.
    ///
    /// # Errors
    ///
    /// The error of writing to `out`.
    pub fn write(&self, json: bool, out: &mut impl Write) -> std::io::Result<()> {
        if json {
            return writeln!(out, "{}", serde_json::to_string(self).unwrap_or_default());
        }
        match (self.logged_in, self.email, self.server) {
            (true, Some(email), Some(server)) => writeln!(out, "logged in as {email} on {server}"),
            (false, Some(email), Some(server)) => {
                writeln!(out, "logged out; last account {email} on {server}")
            }
            _ => writeln!(out, "not logged in"),
        }
    }
}

/// The `auth_login` document.
#[derive(Debug, Serialize)]
pub struct AuthLogin {
    logged_in: bool,
    state: &'static str,
    items: usize,
    folders: usize,
    synced_at: String,
}

impl AuthLogin {
    /// What the first sync wrote and when.
    #[must_use]
    pub const fn new(items: usize, folders: usize, synced_at: String) -> Self {
        Self {
            logged_in: true,
            state: "unlocked",
            items,
            folders,
            synced_at,
        }
    }

    /// Write the document, or `logged in as <email>, 3 items, 1 folder`, on `out`.
    ///
    /// # Errors
    ///
    /// The error of writing to `out`.
    pub fn write(&self, email: &str, json: bool, out: &mut impl Write) -> std::io::Result<()> {
        if json {
            return writeln!(out, "{}", serde_json::to_string(self).unwrap_or_default());
        }
        writeln!(
            out,
            "logged in as {email}, {}, {}",
            count(self.items, "item", "items"),
            count(self.folders, "folder", "folders")
        )
    }
}

/// The `auth_logout` document.
#[derive(Debug, Clone, Copy, Serialize)]
pub struct AuthLogout;

impl AuthLogout {
    /// Write the document, or its human form, on `out`.
    ///
    /// # Errors
    ///
    /// The error of writing to `out`.
    pub fn write(json: bool, out: &mut impl Write) -> std::io::Result<()> {
        if json {
            return writeln!(out, r#"{{"logged_in":false,"state":"locked"}}"#);
        }
        writeln!(out, "logged out")
    }
}

/// The `vault_sync` document.
#[derive(Debug, Serialize)]
pub struct VaultSync {
    items: usize,
    folders: usize,
    synced_at: String,
}

fn count(number: usize, singular: &str, plural: &str) -> String {
    format!("{number} {}", if number == 1 { singular } else { plural })
}

impl VaultSync {
    /// What a sync wrote and when.
    #[must_use]
    pub const fn new(items: usize, folders: usize, synced_at: String) -> Self {
        Self {
            items,
            folders,
            synced_at,
        }
    }

    /// Write the document, or `synced 3 items, 1 folder`, on `out`.
    ///
    /// # Errors
    ///
    /// The error of writing to `out`.
    pub fn write(&self, json: bool, out: &mut impl Write) -> std::io::Result<()> {
        if json {
            return writeln!(out, "{}", serde_json::to_string(self).unwrap_or_default());
        }
        writeln!(
            out,
            "synced {}, {}",
            count(self.items, "item", "items"),
            count(self.folders, "folder", "folders")
        )
    }
}

/// The warning for entries a sync left out: the count only, no id and no name.
#[must_use]
pub fn dropped_message(dropped: u32) -> String {
    if dropped == 1 {
        "1 entry could not be read and was left out".to_owned()
    } else {
        format!("{dropped} entries could not be read and were left out")
    }
}

/// A warning on stderr: `{"warning":{"message":...}}` under `--json`, `tyr: warning: ...`
/// otherwise. Written by `tyr` itself, independent of `TYR_LOG`.
pub fn warn(message: &str, json: bool, stderr: &mut impl Write) {
    let line = if json {
        serde_json::json!({ "warning": { "message": message } }).to_string()
    } else {
        format!("tyr: warning: {message}")
    };
    // Nothing more can be done when stderr itself is closed.
    // arch-lint: allow(no-silent-result-drop)
    writeln!(stderr, "{line}").ok();
}
