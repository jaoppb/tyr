//! What `tyr` writes besides errors: the `vault_status` document and warnings
//! (`docs/architecture/cli-output.schema.json`).

use std::io::Write;

use serde::Serialize;
use tyr_ipc::LockState;
use tyr_vault::{FolderSummary, ItemDetail, ItemSummary, Repair, RepairOutcome, TotpCode};
use tyr_vault_domain::Plaintext;

use crate::globals::Globals;
use crate::style::{ATTENTION, DIM, ERROR, GOOD, LABEL, WARNING, paint};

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
    const fn is_good(self) -> bool {
        matches!(self, Self::Reachable)
    }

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
    pub fn write(&self, json: bool, color: bool, out: &mut impl Write) -> std::io::Result<()> {
        if json {
            return writeln!(out, "{}", serde_json::to_string(self).unwrap_or_default());
        }
        let label = |text| paint(color, LABEL, text);
        let agent = self.agent.word();
        let agent_style = if self.agent.is_good() {
            GOOD
        } else {
            ATTENTION
        };
        writeln!(
            out,
            "{} {}",
            label("agent:"),
            paint(color, agent_style, agent)
        )?;
        if let (Some(state), Some(secs)) = (self.state, self.idle_timeout_secs) {
            let (state, style) = match state {
                LockState::Locked => ("locked", ATTENTION),
                LockState::Unlocked => ("unlocked", GOOD),
            };
            writeln!(out, "{} {}", label("state:"), paint(color, style, state))?;
            writeln!(out, "{} {secs}s", label("idle timeout:"))?;
        }
        match &self.last_sync {
            Some(time) => writeln!(out, "{} {time}", label("last sync:")),
            None => writeln!(out, "{} never", label("last sync:")),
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
    pub fn write(json: bool, color: bool, out: &mut impl Write) -> std::io::Result<()> {
        if json {
            return writeln!(out, r#"{{"state":"unlocked"}}"#);
        }
        writeln!(out, "{}", paint(color, GOOD, "unlocked"))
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
    pub fn write(json: bool, color: bool, out: &mut impl Write) -> std::io::Result<()> {
        if json {
            return writeln!(out, r#"{{"state":"locked"}}"#);
        }
        writeln!(out, "{}", paint(color, ATTENTION, "locked"))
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
    pub fn write(&self, json: bool, color: bool, out: &mut impl Write) -> std::io::Result<()> {
        if json {
            return writeln!(out, "{}", serde_json::to_string(self).unwrap_or_default());
        }
        match (self.logged_in, self.email, self.server) {
            (true, Some(email), Some(server)) => writeln!(
                out,
                "{} as {email} on {server}",
                paint(color, GOOD, "logged in")
            ),
            (false, Some(email), Some(server)) => writeln!(
                out,
                "{}; last account {email} on {server}",
                paint(color, ATTENTION, "logged out")
            ),
            _ => writeln!(out, "{}", paint(color, ATTENTION, "not logged in")),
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
    pub fn write(
        &self,
        email: &str,
        json: bool,
        color: bool,
        out: &mut impl Write,
    ) -> std::io::Result<()> {
        if json {
            return writeln!(out, "{}", serde_json::to_string(self).unwrap_or_default());
        }
        writeln!(
            out,
            "{} as {email}, {}, {}",
            paint(color, GOOD, "logged in"),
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
    pub fn write(json: bool, color: bool, out: &mut impl Write) -> std::io::Result<()> {
        if json {
            return writeln!(out, r#"{{"logged_in":false,"state":"locked"}}"#);
        }
        writeln!(out, "{}", paint(color, ATTENTION, "logged out"))
    }
}

/// The `folder_create` document: the new folder's identifier, `null` only for an accepted create
/// whose answer `tyr` could not read (`cli-surface.md` section 3.24).
#[derive(Debug, Serialize)]
pub struct FolderCreate {
    id: Option<String>,
}

impl FolderCreate {
    /// The identifier of the created folder, when known.
    #[must_use]
    pub const fn new(id: Option<String>) -> Self {
        Self { id }
    }

    /// Write the document, or `created <id>`, on `out`.
    ///
    /// # Errors
    ///
    /// The error of writing to `out`.
    pub fn write(&self, json: bool, color: bool, out: &mut impl Write) -> std::io::Result<()> {
        if json {
            // A struct of an optional string always serializes.
            // arch-lint: allow(no-silent-result-drop)
            return writeln!(out, "{}", serde_json::to_string(self).unwrap_or_default());
        }
        match &self.id {
            Some(id) => writeln!(out, "{} {id}", paint(color, GOOD, "created")),
            None => writeln!(out, "{}", paint(color, GOOD, "created")),
        }
    }
}

/// The `item_create` document has the shape of `folder_create`: `{"id": <uuid or null>}`, and
/// the human line `created <id>` (`cli-surface.md` section 3.20).
pub type ItemCreate = FolderCreate;

/// The `folder_rename` and `folder_delete` documents: the folder's identifier.
#[derive(Debug, Serialize)]
pub struct FolderChanged {
    id: String,
    #[serde(skip)]
    verb: &'static str,
}

impl FolderChanged {
    /// A rename (`"renamed"`) or a delete (`"deleted"`) of the folder `id`.
    #[must_use]
    pub const fn new(verb: &'static str, id: String) -> Self {
        Self { id, verb }
    }

    /// Write the document, or `renamed <id>` / `deleted <id>`, on `out`.
    ///
    /// # Errors
    ///
    /// The error of writing to `out`.
    pub fn write(&self, json: bool, color: bool, out: &mut impl Write) -> std::io::Result<()> {
        if json {
            // A struct of one string always serializes.
            // arch-lint: allow(no-silent-result-drop)
            return writeln!(out, "{}", serde_json::to_string(self).unwrap_or_default());
        }
        writeln!(out, "{} {}", paint(color, GOOD, self.verb), self.id)
    }
}

/// The `item_delete` document.
#[derive(Debug, Serialize)]
pub struct ItemDeleted {
    id: String,
    permanent: bool,
}

impl ItemDeleted {
    /// The item `id`, trashed or, with `permanent`, deleted for good.
    #[must_use]
    pub const fn new(id: String, permanent: bool) -> Self {
        Self { id, permanent }
    }

    /// Write the document, or `trashed <id>` / `deleted <id>`, on `out`.
    ///
    /// # Errors
    ///
    /// The error of writing to `out`.
    pub fn write(&self, json: bool, color: bool, out: &mut impl Write) -> std::io::Result<()> {
        if json {
            // A struct of a string and a flag always serializes.
            // arch-lint: allow(no-silent-result-drop)
            return writeln!(out, "{}", serde_json::to_string(self).unwrap_or_default());
        }
        let verb = if self.permanent { "deleted" } else { "trashed" };
        writeln!(out, "{} {}", paint(color, GOOD, verb), self.id)
    }
}

/// The `item_restore` document.
#[derive(Debug, Serialize)]
pub struct ItemRestored {
    id: String,
}

impl ItemRestored {
    /// The restored item `id`.
    #[must_use]
    pub const fn new(id: String) -> Self {
        Self { id }
    }

    /// Write the document, or `restored <id>`, on `out`.
    ///
    /// # Errors
    ///
    /// The error of writing to `out`.
    pub fn write(&self, json: bool, color: bool, out: &mut impl Write) -> std::io::Result<()> {
        if json {
            // A struct of one string always serializes.
            // arch-lint: allow(no-silent-result-drop)
            return writeln!(out, "{}", serde_json::to_string(self).unwrap_or_default());
        }
        writeln!(out, "{} {}", paint(color, GOOD, "restored"), self.id)
    }
}

/// The `item_edit` document.
#[derive(Debug, Serialize)]
pub struct ItemEdited {
    id: String,
    changed: bool,
}

impl ItemEdited {
    /// The item `id`; `changed` is false when nothing was sent.
    #[must_use]
    pub const fn new(id: String, changed: bool) -> Self {
        Self { id, changed }
    }

    /// Write the document, or `edited <id>` / `unchanged <id>`, on `out`.
    ///
    /// # Errors
    ///
    /// The error of writing to `out`.
    pub fn write(&self, json: bool, color: bool, out: &mut impl Write) -> std::io::Result<()> {
        if json {
            // A struct of a string and a flag always serializes.
            // arch-lint: allow(no-silent-result-drop)
            return writeln!(out, "{}", serde_json::to_string(self).unwrap_or_default());
        }
        let verb = if self.changed { "edited" } else { "unchanged" };
        writeln!(out, "{} {}", paint(color, GOOD, verb), self.id)
    }
}

/// One item of the `item_repair` document.
#[derive(Debug, Serialize)]
struct RepairLine<'a> {
    id: &'a str,
    missing: usize,
    unverified: usize,
    result: &'static str,
}

/// The `item_repair` document: what a repair did, or with `dry_run` would do.
#[derive(Debug, Serialize)]
pub struct ItemRepaired<'a> {
    dry_run: bool,
    items: Vec<RepairLine<'a>>,
}

impl<'a> ItemRepaired<'a> {
    /// The document of `repair`.
    #[must_use]
    pub fn new(dry_run: bool, repair: &'a Repair) -> Self {
        Self {
            dry_run,
            items: repair
                .items
                .iter()
                .map(|item| RepairLine {
                    id: item.id.as_str(),
                    missing: item.missing,
                    unverified: item.unverified,
                    result: match item.outcome {
                        RepairOutcome::Repaired => "repaired",
                        RepairOutcome::Planned => "planned",
                        RepairOutcome::Unverified => "unverified",
                        RepairOutcome::Unsupported => "unsupported",
                        RepairOutcome::Rejected => "rejected",
                        RepairOutcome::Unknown => "unknown",
                        RepairOutcome::NotAttempted => "not_attempted",
                    },
                })
                .collect(),
        }
    }

    /// Write the document, or one line per item (`nothing to repair` when there is none), on
    /// `out`.
    ///
    /// # Errors
    ///
    /// The error of writing to `out`.
    pub fn write(&self, json: bool, color: bool, out: &mut impl Write) -> std::io::Result<()> {
        if json {
            // Structs of strings and numbers always serialize.
            // arch-lint: allow(no-silent-result-drop)
            return writeln!(out, "{}", serde_json::to_string(self).unwrap_or_default());
        }
        if self.items.is_empty() {
            return writeln!(out, "nothing to repair");
        }
        for item in &self.items {
            let word = match item.result {
                "planned" => "would repair",
                "not_attempted" => "not attempted",
                other => other,
            };
            writeln!(
                out,
                "{} {}  missing {}, unverified {}",
                paint(color, GOOD, word),
                item.id,
                item.missing,
                item.unverified
            )?;
        }
        Ok(())
    }
}

/// The warning of stored URIs whose checksum does not fit, which were left as they are.
pub fn warn_unverified(count: usize, globals: Globals, stderr: &mut impl Write) {
    if count > 0 {
        let message = format!(
            "URIs with a wrong or unreadable checksum, left as stored: {count}. Official Bitwarden \
             clients hide them and delete them when they save the item; replace them with \
             --clear-uris and --add-uri."
        );
        warn(&message, globals.json, globals.colors.err, stderr);
    }
}

/// The warning of an accepted write whose cache could not be brought up to date.
pub const CACHE_STALE_MESSAGE: &str =
    "the change was saved, but the local cache could not be updated. Run: tyr vault sync";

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
    pub fn write(&self, json: bool, color: bool, out: &mut impl Write) -> std::io::Result<()> {
        if json {
            return writeln!(out, "{}", serde_json::to_string(self).unwrap_or_default());
        }
        writeln!(
            out,
            "{} {}, {}",
            paint(color, GOOD, "synced"),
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

/// The warning for ciphers the cache keeps and the read view cannot show yet (blob ciphers,
/// `local-state.md` section 3): the count only.
#[must_use]
pub fn blob_message(blobs: u32) -> String {
    if blobs == 1 {
        "1 item is stored in a format tyr cannot read yet and was left out".to_owned()
    } else {
        format!("{blobs} items are stored in a format tyr cannot read yet and were left out")
    }
}

/// A warning on stderr: `{"warning":{"message":...}}` under `--json`, `tyr: warning: ...`
/// otherwise (`tyr:` and `warning:` painted when `color`). Written by `tyr` itself, independent
/// of `TYR_LOG`.
pub fn warn(message: &str, json: bool, color: bool, stderr: &mut impl Write) {
    let line = if json {
        serde_json::json!({ "warning": { "message": message } }).to_string()
    } else {
        format!(
            "{} {} {message}",
            paint(color, ERROR, "tyr:"),
            paint(color, WARNING, "warning:")
        )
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

/// The warning for URIs that could not be checked against a URL: the count only.
#[must_use]
pub fn unchecked_uris_message(count: usize) -> String {
    if count == 1 {
        "1 URI could not be decrypted and was not checked".to_owned()
    } else {
        format!("{count} URIs could not be decrypted and were not checked")
    }
}

/// A value for a human line: every control character is printed as `?`, so a name cannot break
/// the line structure or send escape codes to the terminal.
#[must_use]
pub fn printable(value: &str) -> String {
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
    pub fn write(&self, json: bool, color: bool, out: &mut impl Write) -> std::io::Result<()> {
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
                paint(color, DIM, item.id.as_str()),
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
    pub fn write(&self, json: bool, color: bool, out: &mut impl Write) -> std::io::Result<()> {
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
            writeln!(
                out,
                "{}  {}",
                paint(color, DIM, folder.id.as_str()),
                printable(&folder.name)
            )?;
        }
        Ok(())
    }
}

/// The trailing newline of a single value: `--newline`, `--no-newline`, or neither.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NewlineFlag {
    /// Neither flag: a newline only when stdout is a terminal.
    Default,
    /// `--newline`.
    Always,
    /// `--no-newline`.
    Never,
}

impl NewlineFlag {
    /// Whether a newline follows the value.
    #[must_use]
    pub const fn applies(self, stdout_is_terminal: bool) -> bool {
        match self {
            Self::Default => stdout_is_terminal,
            Self::Always => true,
            Self::Never => false,
        }
    }
}

/// Write `buffer` once. The buffer is wiped on drop (`TM-MEM-12`).
fn write_once(buffer: Vec<u8>, out: &mut impl Write) -> std::io::Result<()> {
    let buffer = Plaintext::new(buffer);
    out.write_all(buffer.expose_bytes())?;
    out.flush()
}

/// Write one value, exactly its bytes, then a newline when `newline` says so. The value is
/// copied once, into a buffer of the final size that is wiped on drop (`TM-MEM-12`).
///
/// # Errors
///
/// The error of writing to `out`.
pub fn write_value(
    value: &[u8],
    newline: NewlineFlag,
    stdout_is_terminal: bool,
    out: &mut impl Write,
) -> std::io::Result<()> {
    let newline = newline.applies(stdout_is_terminal);
    let mut buffer = Vec::with_capacity(value.len() + 1);
    buffer.extend_from_slice(value);
    if newline {
        buffer.push(b'\n');
    }
    write_once(buffer, out)
}

/// The `password_generate` document. The value is SECRET.
#[derive(Serialize)]
struct PasswordDocument<'a> {
    password: &'a str,
}

/// Write the `password_generate` document: one line. The buffer is sized for the worst case
/// first, so it is never reallocated, and it is wiped on drop (`TM-MEM-12`).
///
/// # Errors
///
/// The error of writing to `out`.
pub fn write_password_json(value: &str, out: &mut impl Write) -> std::io::Result<()> {
    let mut buffer = Vec::with_capacity(32 + escaped_max(value.len()));
    serde_json::to_writer(&mut buffer, &PasswordDocument { password: value })
        .map_err(std::io::Error::other)?;
    buffer.push(b'\n');
    write_once(buffer, out)
}

/// The most bytes serde's escaping can make of `len` bytes of a string.
const fn escaped_max(len: usize) -> usize {
    len * 6 + 2
}

/// The `item_get` document.
#[derive(Serialize)]
struct ItemDocument<'a> {
    id: &'a str,
    name: &'a str,
    username: Option<&'a str>,
    password: Option<&'a str>,
    uris: Vec<&'a str>,
    folder: Option<&'a str>,
    notes: Option<&'a str>,
    has_totp: bool,
}

/// The text of a value; the callers checked that it is UTF-8 (the use cases fail otherwise).
fn utf8(plain: &Plaintext) -> &str {
    plain.as_utf8().map_or("", |text| text)
}

/// Write the `item_get` document: one line, the values exact.
///
/// The buffer is sized for the worst case first, so it is never reallocated and no copy of a
/// value is left behind; it is wiped on drop (`TM-MEM-12`).
///
/// # Errors
///
/// The error of writing to `out`.
pub fn write_item_json(detail: &ItemDetail, out: &mut impl Write) -> std::io::Result<()> {
    let document = ItemDocument {
        id: detail.summary.id.as_str(),
        name: &detail.summary.name,
        username: detail.summary.username.as_deref(),
        password: detail.password.as_ref().map(utf8),
        uris: detail.uris.iter().map(utf8).collect(),
        folder: detail.summary.folder.as_deref(),
        notes: detail.notes.as_ref().map(utf8),
        has_totp: detail.has_totp,
    };
    let strings = [
        detail.summary.name.len(),
        detail.summary.username.as_ref().map_or(0, String::len),
        detail.summary.folder.as_ref().map_or(0, String::len),
        detail
            .password
            .as_ref()
            .map_or(0, |p| p.expose_bytes().len()),
        detail.notes.as_ref().map_or(0, |p| p.expose_bytes().len()),
    ];
    let uris: usize = detail
        .uris
        .iter()
        .map(|u| escaped_max(u.expose_bytes().len()))
        .sum();
    let capacity =
        512 + strings.iter().map(|len| escaped_max(*len)).sum::<usize>() + uris + detail.uris.len();
    let mut buffer = Vec::with_capacity(capacity);
    serde_json::to_writer(&mut buffer, &document).map_err(std::io::Error::other)?;
    buffer.push(b'\n');
    write_once(buffer, out)
}

/// Append a label and the space after it: a leading `\n` stays outside the paint.
fn push_label(buffer: &mut Vec<u8>, color: bool, label: &str) {
    let (newline, word) = label
        .strip_prefix('\n')
        .map_or(("", label), |word| ("\n", word));
    buffer.extend_from_slice(newline.as_bytes());
    buffer.extend_from_slice(paint(color, LABEL, word).to_string().as_bytes());
    buffer.push(b' ');
}

/// Append `text` to `buffer`, every control character as `?`.
fn push_printable(buffer: &mut Vec<u8>, text: &str) {
    let mut encoded = [0_u8; 4];
    for c in text.chars() {
        let c = if c.is_control() { '?' } else { c };
        buffer.extend_from_slice(c.encode_utf8(&mut encoded).as_bytes());
    }
}

/// Append `text` with a line break starting a new line indented by two spaces; the other control
/// characters are `?`.
fn push_notes(buffer: &mut Vec<u8>, text: &str) {
    let mut encoded = [0_u8; 4];
    let mut chars = text.chars().peekable();
    while let Some(c) = chars.next() {
        match c {
            '\r' if chars.peek() == Some(&'\n') => {}
            '\n' | '\r' => buffer.extend_from_slice(b"\n  "),
            c if c.is_control() => buffer.push(b'?'),
            c => buffer.extend_from_slice(c.encode_utf8(&mut encoded).as_bytes()),
        }
    }
}

/// Write the labelled human view of an item.
///
/// A line for what the item has, the password masked (it is not decrypted), `totp: yes` or
/// `totp: no` always, ending in a newline. Only the labels are painted, when `color`; a value
/// never is.
///
/// Built in one buffer, sized for the worst case, wiped on drop (`TM-MEM-12`).
///
/// # Errors
///
/// The error of writing to `out`.
pub fn write_item_human(
    detail: &ItemDetail,
    color: bool,
    out: &mut impl Write,
) -> std::io::Result<()> {
    let summary = &detail.summary;
    let mut capacity = 512 + summary.name.len() * 4;
    capacity += summary.username.as_ref().map_or(0, |v| v.len() * 4);
    capacity += summary.folder.as_ref().map_or(0, |v| v.len() * 4);
    capacity += detail
        .uris
        .iter()
        .map(|u| u.expose_bytes().len() * 4 + 16)
        .sum::<usize>();
    capacity += detail
        .notes
        .as_ref()
        .map_or(0, |n| n.expose_bytes().len() * 4 + 16);
    let mut buffer: Vec<u8> = Vec::with_capacity(capacity);
    push_label(&mut buffer, color, "id:");
    buffer.extend_from_slice(summary.id.as_str().as_bytes());
    push_label(&mut buffer, color, "\nname:");
    push_printable(&mut buffer, &summary.name);
    if let Some(username) = &summary.username {
        push_label(&mut buffer, color, "\nusername:");
        push_printable(&mut buffer, username);
    }
    if detail.has_password {
        push_label(&mut buffer, color, "\npassword:");
        buffer.extend_from_slice(b"********");
    }
    for uri in &detail.uris {
        push_label(&mut buffer, color, "\nuri:");
        push_printable(&mut buffer, utf8(uri));
    }
    if let Some(folder) = &summary.folder {
        push_label(&mut buffer, color, "\nfolder:");
        push_printable(&mut buffer, folder);
    }
    push_label(&mut buffer, color, "\ntotp:");
    buffer.extend_from_slice(if detail.has_totp { b"yes" } else { b"no" });
    if let Some(notes) = &detail.notes {
        push_label(&mut buffer, color, "\nnotes:");
        push_notes(&mut buffer, utf8(notes));
    }
    buffer.push(b'\n');
    write_once(buffer, out)
}

/// The `item_totp` document and its human form.
///
/// # Errors
///
/// The error of writing to `out`.
pub fn write_totp(
    code: &TotpCode,
    json: bool,
    newline: NewlineFlag,
    stdout_is_terminal: bool,
    out: &mut impl Write,
) -> std::io::Result<()> {
    if !json {
        return write_value(code.code.expose_bytes(), newline, stdout_is_terminal, out);
    }
    let text = utf8(&code.code);
    // The agent answers digits or Steam letters; nothing else may be put in a string unescaped.
    if !text.bytes().all(|b| b.is_ascii_alphanumeric()) {
        return Err(std::io::Error::other("unexpected code"));
    }
    let mut buffer = Vec::with_capacity(96 + text.len());
    buffer.extend_from_slice(br#"{"code":""#);
    buffer.extend_from_slice(text.as_bytes());
    buffer.extend_from_slice(br#"","period":"#);
    buffer.extend_from_slice(code.period.to_string().as_bytes());
    buffer.extend_from_slice(br#","remaining_secs":"#);
    buffer.extend_from_slice(code.remaining_secs.to_string().as_bytes());
    buffer.extend_from_slice(b"}\n");
    write_once(buffer, out)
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
        listing.write(json, false, &mut out).unwrap();
        String::from_utf8(out).unwrap()
    }

    // No vector can express a name with a control character, so the case is checked here, at
    // the writer, rather than through the binary.
    #[test]
    fn painting_wraps_only_the_fixed_words_never_the_values() {
        let items = [summary("n\u{1b}[31m", Some("u"), None)];
        let mut out = Vec::new();
        ItemListing::new(&items)
            .write(false, true, &mut out)
            .unwrap();
        let text = String::from_utf8(out).unwrap();
        assert!(text.starts_with("\x1b[2m10000001"), "{text:?}");
        // The ESC of the name is a `?`; the only escapes are the paint around the ID.
        assert_eq!(text.matches('\x1b').count(), 2, "{text:?}");
        assert!(text.contains("n?[31m"));
    }

    #[test]
    fn json_and_unpainted_human_have_no_escape_and_painted_state_words_keep_their_text() {
        let status = VaultStatus::reachable(LockState::Unlocked, 60, None);
        let mut painted = Vec::new();
        status.write(false, true, &mut painted).unwrap();
        let painted = String::from_utf8(painted).unwrap();
        assert!(painted.contains('\x1b') && painted.contains("unlocked"));
        for (json, color) in [(false, false), (true, false), (true, true)] {
            let mut out = Vec::new();
            status.write(json, color, &mut out).unwrap();
            assert!(!out.contains(&0x1b), "json={json} color={color}");
        }
        let mut plain = Vec::new();
        status.write(false, false, &mut plain).unwrap();
        assert_eq!(
            String::from_utf8(plain).unwrap(),
            "agent: reachable\nstate: unlocked\nidle timeout: 60s\nlast sync: never\n"
        );
    }

    #[test]
    fn a_warning_is_painted_only_in_human_form_when_asked() {
        let (mut plain, mut painted, mut json) = (Vec::new(), Vec::new(), Vec::new());
        warn("m", false, false, &mut plain);
        warn("m", false, true, &mut painted);
        warn("m", true, true, &mut json);
        assert_eq!(plain, b"tyr: warning: m\n");
        let painted = String::from_utf8(painted).unwrap();
        assert!(painted.contains('\x1b') && painted.ends_with("warning:\x1b[0m m\n"));
        assert!(!json.contains(&0x1b));
    }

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
        folders.write(true, false, &mut out).unwrap();
        assert_eq!(out, b"[]\n");
        let one = [FolderSummary {
            id: FolderId::parse(ID).unwrap(),
            name: "x\ny".to_owned(),
        }];
        let mut out = Vec::new();
        FolderListing::new(&one)
            .write(false, false, &mut out)
            .unwrap();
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

/// A configuration value as the documents carry it: a string, a boolean or an array of strings.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(untagged)]
pub enum ConfigValue {
    /// A string.
    Text(String),
    /// A boolean.
    Bool(bool),
    /// An array of strings.
    List(Vec<String>),
}

impl ConfigValue {
    fn new(value: &tyr_config::Value) -> Self {
        match value {
            tyr_config::Value::Text(text) => Self::Text(text.clone()),
            tyr_config::Value::Bool(value) => Self::Bool(*value),
            tyr_config::Value::List(items) => Self::List(items.clone()),
        }
    }

    /// The human form: control characters printed as `?`, an array space-joined.
    fn human(&self) -> String {
        match self {
            Self::Text(text) => printable(text),
            Self::Bool(value) => value.to_string(),
            Self::List(items) => items
                .iter()
                .map(|item| printable(item))
                .collect::<Vec<_>>()
                .join(" "),
        }
    }
}

/// One key of the `config_list` and `config_get` documents.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ConfigEntry {
    key: &'static str,
    value: ConfigValue,
    source: &'static str,
}

impl ConfigEntry {
    /// The entry for an effective value.
    #[must_use]
    pub fn new(effective: &tyr_config::Effective) -> Self {
        Self {
            key: effective.key.name(),
            value: ConfigValue::new(&effective.value),
            source: effective.source.word(),
        }
    }

    /// Write the `config_get` document, or its human form (the value alone), on `out`.
    ///
    /// # Errors
    ///
    /// The error of writing to `out`.
    pub fn write_get(&self, json: bool, out: &mut impl Write) -> std::io::Result<()> {
        if json {
            return writeln!(out, "{}", serde_json::to_string(self).unwrap_or_default());
        }
        writeln!(out, "{}", self.value.human())
    }
}

/// Write the `config_list` document, or its human form, on `out`.
///
/// # Errors
///
/// The error of writing to `out`.
pub fn write_config_list(
    entries: &[ConfigEntry],
    json: bool,
    color: bool,
    out: &mut impl Write,
) -> std::io::Result<()> {
    if json {
        return writeln!(
            out,
            "{}",
            serde_json::to_string(entries).unwrap_or_default()
        );
    }
    for entry in entries {
        writeln!(
            out,
            "{}  {}  {}",
            paint(color, LABEL, entry.key),
            entry.value.human(),
            paint(color, DIM, entry.source)
        )?;
    }
    Ok(())
}

/// The `config_set` document.
#[derive(Debug, Serialize)]
pub struct ConfigSet<'a> {
    key: &'a str,
    value: ConfigValue,
}

impl<'a> ConfigSet<'a> {
    /// The document for the value written.
    #[must_use]
    pub fn new(key: &'a str, value: &tyr_config::Value) -> Self {
        Self {
            key,
            value: ConfigValue::new(value),
        }
    }

    /// Write the document, or its human form, on `out`.
    ///
    /// # Errors
    ///
    /// The error of writing to `out`.
    pub fn write(&self, json: bool, color: bool, out: &mut impl Write) -> std::io::Result<()> {
        if json {
            return writeln!(out, "{}", serde_json::to_string(self).unwrap_or_default());
        }
        writeln!(out, "{} {}", paint(color, GOOD, "set"), self.key)
    }
}

/// The `config_unset` document.
#[derive(Debug, Serialize)]
pub struct ConfigUnset<'a> {
    key: &'a str,
}

impl<'a> ConfigUnset<'a> {
    /// The document for the key removed.
    #[must_use]
    pub const fn new(key: &'a str) -> Self {
        Self { key }
    }

    /// Write the document, or its human form, on `out`.
    ///
    /// # Errors
    ///
    /// The error of writing to `out`.
    pub fn write(&self, json: bool, color: bool, out: &mut impl Write) -> std::io::Result<()> {
        if json {
            return writeln!(out, "{}", serde_json::to_string(self).unwrap_or_default());
        }
        writeln!(out, "{} {}", paint(color, GOOD, "unset"), self.key)
    }
}

/// The `config_path` document. The path is PRIVATE (`TM-LEAK-2`): only this command prints it.
#[derive(Debug, Serialize)]
pub struct ConfigPath {
    path: String,
    exists: bool,
}

impl ConfigPath {
    /// The document for `path`; `path` must be valid Unicode to be printed, else it is shown
    /// lossily.
    #[must_use]
    pub fn new(path: &std::path::Path, exists: bool) -> Self {
        Self {
            path: path.to_string_lossy().into_owned(),
            exists,
        }
    }

    /// Write the document, or its human form (the path), on `out`.
    ///
    /// # Errors
    ///
    /// The error of writing to `out`.
    pub fn write(&self, json: bool, out: &mut impl Write) -> std::io::Result<()> {
        if json {
            return writeln!(out, "{}", serde_json::to_string(self).unwrap_or_default());
        }
        writeln!(out, "{}", self.path)
    }
}
