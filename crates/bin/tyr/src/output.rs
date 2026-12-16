//! What `tyr` writes besides errors: the `vault_status` document and warnings
//! (`docs/architecture/cli-output.schema.json`).

use std::io::Write;

use serde::Serialize;
use tyr_ipc::LockState;
use tyr_vault::{FolderSummary, ItemSummary};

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

/// The warning for items a list left out: the count only, no id and no name.
#[must_use]
pub fn skipped_items_message(count: usize) -> String {
    if count == 1 {
        "1 item could not be decrypted and was left out".to_owned()
    } else {
        format!("{count} items could not be decrypted and were left out")
    }
}

/// The warning for folders a list left out: the count only, no id and no name.
#[must_use]
pub fn skipped_folders_message(count: usize) -> String {
    if count == 1 {
        "1 folder could not be decrypted and was left out".to_owned()
    } else {
        format!("{count} folders could not be decrypted and were left out")
    }
}

/// A value for a human line: every control character is printed as `?`, so a name cannot break
/// the line structure or send escape codes to the terminal.
fn printable(value: &str) -> String {
    value
        .chars()
        .map(|c| if c.is_control() { '?' } else { c })
        .collect()
}

#[derive(Serialize)]
struct ItemRow<'a> {
    id: &'a str,
    name: &'a str,
    username: Option<&'a str>,
    folder: Option<&'a str>,
}

/// The `item_list` document: an array of `id`, `name`, `username`, `folder`.
#[derive(Debug)]
pub struct ItemListing<'a> {
    items: &'a [ItemSummary],
}

impl<'a> ItemListing<'a> {
    /// The listing of `items`, in the order given.
    #[must_use]
    pub const fn new(items: &'a [ItemSummary]) -> Self {
        Self { items }
    }

    /// Write the JSON document on one line, or one `<id>  <name>  <username>  <folder>` line per
    /// item (nothing at all when there are none).
    ///
    /// # Errors
    ///
    /// The error of writing to `out`.
    pub fn write(&self, json: bool, out: &mut impl Write) -> std::io::Result<()> {
        if json {
            let rows: Vec<ItemRow<'_>> = self
                .items
                .iter()
                .map(|item| ItemRow {
                    id: item.id.as_str(),
                    name: &item.name,
                    username: item.username.as_deref(),
                    folder: item.folder.as_deref(),
                })
                .collect();
            return writeln!(out, "{}", serde_json::to_string(&rows).unwrap_or_default());
        }
        for item in self.items {
            writeln!(
                out,
                "{}  {}  {}  {}",
                item.id.as_str(),
                printable(&item.name),
                printable(item.username.as_deref().unwrap_or("")),
                printable(item.folder.as_deref().unwrap_or("")),
            )?;
        }
        Ok(())
    }
}

#[derive(Serialize)]
struct FolderRow<'a> {
    id: &'a str,
    name: &'a str,
}

/// The `folder_list` document: an array of `id`, `name`.
#[derive(Debug)]
pub struct FolderListing<'a> {
    folders: &'a [FolderSummary],
}

impl<'a> FolderListing<'a> {
    /// The listing of `folders`, in the order given.
    #[must_use]
    pub const fn new(folders: &'a [FolderSummary]) -> Self {
        Self { folders }
    }

    /// Write the JSON document on one line, or one `<id>  <name>` line per folder (nothing at
    /// all when there are none).
    ///
    /// # Errors
    ///
    /// The error of writing to `out`.
    pub fn write(&self, json: bool, out: &mut impl Write) -> std::io::Result<()> {
        if json {
            let rows: Vec<FolderRow<'_>> = self
                .folders
                .iter()
                .map(|folder| FolderRow {
                    id: folder.id.as_str(),
                    name: &folder.name,
                })
                .collect();
            return writeln!(out, "{}", serde_json::to_string(&rows).unwrap_or_default());
        }
        for folder in self.folders {
            writeln!(out, "{}  {}", folder.id.as_str(), printable(&folder.name))?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use tyr_vault_domain::{FolderId, ItemId};

    use super::*;

    const ID: &str = "10000001-4f50-4a61-8b72-93a4b5c6d7e8";

    fn summary(name: &str, username: Option<&str>, folder: Option<&str>) -> ItemSummary {
        ItemSummary {
            id: ItemId::parse(ID).unwrap(),
            name: name.to_owned(),
            username: username.map(str::to_owned),
            folder: folder.map(str::to_owned),
        }
    }

    fn written(listing: &ItemListing<'_>, json: bool) -> String {
        let mut out = Vec::new();
        listing.write(json, &mut out).unwrap();
        String::from_utf8(out).unwrap()
    }

    // No vector can express a name with a control character, so the case is checked here, at
    // the writer, rather than through the binary.
    #[test]
    fn control_characters_are_question_marks_in_human_mode_and_exact_in_json() {
        let items = [summary("a\nb\u{1b}[31mc\td", Some("u\r"), Some("f\u{7f}"))];
        let listing = ItemListing::new(&items);
        assert_eq!(
            written(&listing, false),
            format!("{ID}  a?b?[31mc?d  u?  f?\n")
        );
        let json: serde_json::Value = serde_json::from_str(&written(&listing, true)).unwrap();
        assert_eq!(json[0]["name"], "a\nb\u{1b}[31mc\td");
        assert_eq!(json[0]["username"], "u\r");
        assert_eq!(json[0]["folder"], "f\u{7f}");
    }

    #[test]
    fn a_missing_username_and_folder_are_empty_columns_or_null() {
        let items = [summary("n", None, None)];
        let listing = ItemListing::new(&items);
        assert_eq!(written(&listing, false), format!("{ID}  n    \n"));
        assert_eq!(
            written(&listing, true),
            format!("[{{\"id\":\"{ID}\",\"name\":\"n\",\"username\":null,\"folder\":null}}]\n")
        );
    }

    #[test]
    fn an_empty_list_is_nothing_or_brackets() {
        let listing = ItemListing::new(&[]);
        assert_eq!(written(&listing, false), "");
        assert_eq!(written(&listing, true), "[]\n");
        let folders = FolderListing::new(&[]);
        let mut out = Vec::new();
        folders.write(true, &mut out).unwrap();
        assert_eq!(out, b"[]\n");
        let one = [FolderSummary {
            id: FolderId::parse(ID).unwrap(),
            name: "x\ny".to_owned(),
        }];
        let mut out = Vec::new();
        FolderListing::new(&one).write(false, &mut out).unwrap();
        assert_eq!(String::from_utf8(out).unwrap(), format!("{ID}  x?y\n"));
    }

    #[test]
    fn the_count_messages_are_singular_or_plural() {
        assert_eq!(
            skipped_items_message(1),
            "1 item could not be decrypted and was left out"
        );
        assert_eq!(
            skipped_items_message(3),
            "3 items could not be decrypted and were left out"
        );
        assert_eq!(
            skipped_folders_message(1),
            "1 folder could not be decrypted and was left out"
        );
        assert_eq!(
            skipped_folders_message(2),
            "2 folders could not be decrypted and were left out"
        );
    }
}
