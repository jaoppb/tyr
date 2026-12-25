//! The `agent` table (`cli-surface.md` sections 13.2 and 13.8): its keys, their value rules, and
//! the one call that reads the file for `tyr-agent`.
//!
//! The same rules serve `tyr`, which validates these keys too.

use std::collections::BTreeMap;
use std::ffi::OsStr;
use std::path::Path;
use std::time::Duration;

use toml_edit::{Item, TableLike};

use crate::file::{self, FileError};

/// A key of the `agent` table. Declared in the order of their names.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum AgentKey {
    /// `agent.idle_timeout`: the idle timeout of `TM-MEM-2`.
    IdleTimeout,
    /// `agent.notifications.debounce`.
    NotificationsDebounce,
    /// `agent.notifications.enabled`.
    NotificationsEnabled,
    /// `agent.notifications.min_gap`.
    NotificationsMinGap,
    /// `agent.notifications.retry.max`.
    NotificationsRetryMax,
    /// `agent.notifications.retry.min`.
    NotificationsRetryMin,
    /// `agent.sync.enabled`: the switch of the periodic sync.
    SyncEnabled,
    /// `agent.sync.interval`.
    SyncInterval,
    /// `agent.sync.retry.max`.
    SyncRetryMax,
    /// `agent.sync.retry.min`.
    SyncRetryMin,
}

/// The pairs whose `min` may not be above their `max`.
const RETRY_PAIRS: [(AgentKey, AgentKey); 2] = [
    (
        AgentKey::NotificationsRetryMin,
        AgentKey::NotificationsRetryMax,
    ),
    (AgentKey::SyncRetryMin, AgentKey::SyncRetryMax),
];

const fn secs(count: u64) -> Duration {
    Duration::from_secs(count)
}

/// The shape of a key: a switch, or a duration with its bounds.
enum Shape {
    Switch,
    Duration {
        min: Duration,
        max: Option<Duration>,
    },
}

impl AgentKey {
    /// Every key, ordered by name.
    pub const ALL: [Self; 10] = [
        Self::IdleTimeout,
        Self::NotificationsDebounce,
        Self::NotificationsEnabled,
        Self::NotificationsMinGap,
        Self::NotificationsRetryMax,
        Self::NotificationsRetryMin,
        Self::SyncEnabled,
        Self::SyncInterval,
        Self::SyncRetryMax,
        Self::SyncRetryMin,
    ];

    /// The dotted name, as typed on the command line.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::IdleTimeout => "agent.idle_timeout",
            Self::NotificationsDebounce => "agent.notifications.debounce",
            Self::NotificationsEnabled => "agent.notifications.enabled",
            Self::NotificationsMinGap => "agent.notifications.min_gap",
            Self::NotificationsRetryMax => "agent.notifications.retry.max",
            Self::NotificationsRetryMin => "agent.notifications.retry.min",
            Self::SyncEnabled => "agent.sync.enabled",
            Self::SyncInterval => "agent.sync.interval",
            Self::SyncRetryMax => "agent.sync.retry.max",
            Self::SyncRetryMin => "agent.sync.retry.min",
        }
    }

    /// The tables and the key inside them, from the root.
    #[must_use]
    pub const fn path(self) -> &'static [&'static str] {
        match self {
            Self::IdleTimeout => &["agent", "idle_timeout"],
            Self::NotificationsDebounce => &["agent", "notifications", "debounce"],
            Self::NotificationsEnabled => &["agent", "notifications", "enabled"],
            Self::NotificationsMinGap => &["agent", "notifications", "min_gap"],
            Self::NotificationsRetryMax => &["agent", "notifications", "retry", "max"],
            Self::NotificationsRetryMin => &["agent", "notifications", "retry", "min"],
            Self::SyncEnabled => &["agent", "sync", "enabled"],
            Self::SyncInterval => &["agent", "sync", "interval"],
            Self::SyncRetryMax => &["agent", "sync", "retry", "max"],
            Self::SyncRetryMin => &["agent", "sync", "retry", "min"],
        }
    }

    const fn shape(self) -> Shape {
        const fn between(min: u64, max: u64) -> Shape {
            Shape::Duration {
                min: secs(min),
                max: Some(secs(max)),
            }
        }
        match self {
            Self::NotificationsDebounce => between(1, 60),
            Self::NotificationsMinGap => between(10, 3600),
            Self::NotificationsRetryMax => between(1, 3600),
            Self::IdleTimeout | Self::NotificationsRetryMin => Shape::Duration {
                min: secs(1),
                max: None,
            },
            Self::NotificationsEnabled | Self::SyncEnabled => Shape::Switch,
            Self::SyncInterval => between(5 * 60, 24 * 3600),
            Self::SyncRetryMax => between(1, 24 * 3600),
            Self::SyncRetryMin => Shape::Duration {
                min: secs(10),
                max: None,
            },
        }
    }

    /// Whether the key holds a boolean.
    #[must_use]
    pub const fn is_bool(self) -> bool {
        matches!(self.shape(), Shape::Switch)
    }

    /// The text of the default.
    #[must_use]
    pub const fn default_text(self) -> &'static str {
        match self {
            Self::IdleTimeout => "15m",
            Self::NotificationsDebounce => "2s",
            Self::NotificationsEnabled | Self::SyncEnabled => "true",
            Self::NotificationsMinGap => "30s",
            Self::NotificationsRetryMax => "5m",
            Self::NotificationsRetryMin => "5s",
            Self::SyncInterval | Self::SyncRetryMax => "1h",
            Self::SyncRetryMin => "1m",
        }
    }

    /// Whether `text` is a value the key accepts: `true` or `false` for a switch, else a
    /// duration within the bounds.
    #[must_use]
    pub fn accepts(self, text: &str) -> bool {
        match self.shape() {
            Shape::Switch => matches!(text, "true" | "false"),
            Shape::Duration { min, max } => parse_duration(text)
                .is_some_and(|value| value >= min && max.is_none_or(|max| value <= max)),
        }
    }

    /// What the key accepts, in words, for a usage message.
    #[must_use]
    pub fn expects(self) -> String {
        match self.shape() {
            Shape::Switch => "true or false".to_owned(),
            Shape::Duration { min, max } => {
                let range = max.map_or_else(
                    || format!("at least {}", text_of(min)),
                    |max| format!("from {} to {}", text_of(min), text_of(max)),
                );
                format!("a duration such as 90s, 15m or 2h, {range}")
            }
        }
    }
}

/// The shortest text of a whole number of seconds.
fn text_of(duration: Duration) -> String {
    let seconds = duration.as_secs();
    match seconds {
        s if s % 3600 == 0 => format!("{}h", s / 3600),
        s if s % 60 == 0 => format!("{}m", s / 60),
        s => format!("{s}s"),
    }
}

/// An integer and a unit `s`, `m` or `h`, above zero: no sign, fraction or space.
#[must_use]
pub fn parse_duration(text: &str) -> Option<Duration> {
    let (digits, unit) = text.split_at_checked(text.len().saturating_sub(1))?;
    let scale = match unit {
        "s" => 1,
        "m" => 60,
        "h" => 3600,
        _ => return None,
    };
    if digits.is_empty() || !digits.bytes().all(|byte| byte.is_ascii_digit()) {
        return None;
    }
    // Over `u64` is no duration.
    // arch-lint: allow(no-silent-result-drop)
    let count: u64 = digits.parse().ok()?;
    count
        .checked_mul(scale)
        .filter(|seconds| *seconds > 0)
        .map(secs)
}

/// Why the `agent` table is refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum TableError {
    /// A table that is not a table, or a key of the wrong type or out of bounds.
    #[error("the agent table is not valid")]
    Invalid,
    /// A `retry.min` above its `retry.max`; the key is the `min`.
    #[error("a retry minimum is above its maximum")]
    RetryOrder(AgentKey),
}

/// What the `agent` table holds.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct AgentTable {
    /// The text of each key the file sets: a duration as written, or `true` / `false`.
    pub values: BTreeMap<AgentKey, String>,
    /// The unknown keys and tables inside it, dotted.
    pub unknown: Vec<String>,
}

impl AgentTable {
    /// The text in use for `key`: the file's, else the default.
    #[must_use]
    pub fn text(&self, key: AgentKey) -> &str {
        self.values
            .get(&key)
            .map_or_else(|| key.default_text(), String::as_str)
    }

    /// The duration in use. A loaded value was validated; the default is valid.
    #[must_use]
    pub fn duration(&self, key: AgentKey) -> Duration {
        // Not a `Result`: a validated text always parses.
        // arch-lint: allow(no-silent-result-drop)
        parse_duration(self.text(key)).unwrap_or(Duration::MAX)
    }

    /// Whether the switch `key` is on.
    #[must_use]
    pub fn is_on(&self, key: AgentKey) -> bool {
        self.text(key) == "true"
    }
}

/// Whether `prefix` is a table of the `agent` table.
fn is_table(prefix: &[&str]) -> bool {
    AgentKey::ALL
        .iter()
        .any(|key| key.path().len() > prefix.len() && key.path().starts_with(prefix))
}

fn walk<'a>(
    table: &'a dyn TableLike,
    prefix: &mut Vec<&'a str>,
    found: &mut AgentTable,
) -> Result<(), TableError> {
    for (name, item) in table.iter() {
        prefix.push(name);
        if let Some(key) = AgentKey::ALL.into_iter().find(|key| key.path() == *prefix) {
            let text = if key.is_bool() {
                item.as_bool().map(|value| value.to_string())
            } else {
                item.as_str().map(str::to_owned)
            };
            let text = text
                .filter(|text| key.accepts(text))
                .ok_or(TableError::Invalid)?;
            found.values.insert(key, text);
        } else if is_table(prefix) {
            let inner = item.as_table_like().ok_or(TableError::Invalid)?;
            walk(inner, prefix, found)?;
        } else {
            found.unknown.push(prefix.join("."));
        }
        prefix.pop();
    }
    Ok(())
}

/// Read and validate the value of the top-level key `agent`.
///
/// # Errors
///
/// [`TableError`].
pub fn read_table(item: &Item) -> Result<AgentTable, TableError> {
    let table = item.as_table_like().ok_or(TableError::Invalid)?;
    let mut found = AgentTable::default();
    walk(table, &mut vec!["agent"], &mut found)?;
    for (min, max) in RETRY_PAIRS {
        if found.duration(min) > found.duration(max) {
            return Err(TableError::RetryOrder(min));
        }
    }
    Ok(found)
}

/// The timing of the periodic sync.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SyncSettings {
    /// `agent.sync.interval`.
    pub interval: Duration,
    /// `agent.sync.retry.min`.
    pub retry_min: Duration,
    /// `agent.sync.retry.max`.
    pub retry_max: Duration,
}

/// The timing of the sync on a notification and of the channel's reconnect.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NotificationSettings {
    /// `agent.notifications.debounce`.
    pub debounce: Duration,
    /// `agent.notifications.min_gap`.
    pub min_gap: Duration,
    /// `agent.notifications.retry.min`.
    pub retry_min: Duration,
    /// `agent.notifications.retry.max`.
    pub retry_max: Duration,
}

/// What `tyr-agent` uses of the file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AgentSettings {
    /// `agent.idle_timeout`.
    pub idle_timeout: Duration,
    /// The timing of the sync, whether or not it is periodic.
    pub sync: SyncSettings,
    /// `agent.sync.enabled`.
    pub periodic_sync: bool,
    /// The notification channel, `None` when `agent.notifications.enabled` is `false`.
    pub notifications: Option<NotificationSettings>,
    /// The unknown keys and tables the agent warns about, dotted, control characters as `?`.
    pub unknown: Vec<String>,
}

impl AgentSettings {
    fn of(table: &AgentTable, unknown: Vec<String>) -> Self {
        Self {
            idle_timeout: table.duration(AgentKey::IdleTimeout),
            sync: SyncSettings {
                interval: table.duration(AgentKey::SyncInterval),
                retry_min: table.duration(AgentKey::SyncRetryMin),
                retry_max: table.duration(AgentKey::SyncRetryMax),
            },
            periodic_sync: table.is_on(AgentKey::SyncEnabled),
            notifications: table.is_on(AgentKey::NotificationsEnabled).then(|| {
                NotificationSettings {
                    debounce: table.duration(AgentKey::NotificationsDebounce),
                    min_gap: table.duration(AgentKey::NotificationsMinGap),
                    retry_min: table.duration(AgentKey::NotificationsRetryMin),
                    retry_max: table.duration(AgentKey::NotificationsRetryMax),
                }
            }),
            unknown,
        }
    }
}

/// Why the agent cannot start on the file.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum LoadError {
    /// The file or its directory fails `TM-DISK-10`.
    #[error("the configuration file or its directory is unsafe")]
    Unsafe,
    /// The file is unreadable or not valid, or no location is usable.
    #[error("the configuration file is not valid")]
    Invalid,
}

impl From<FileError> for LoadError {
    fn from(error: FileError) -> Self {
        match error {
            FileError::Unsafe => Self::Unsafe,
            FileError::Invalid | FileError::Io => Self::Invalid,
        }
    }
}

fn printable(name: &str) -> String {
    name.chars()
        .map(|c| if c.is_control() { '?' } else { c })
        .collect()
}

/// Read the file at `path` for the agent. An absent file gives the defaults. The `cli` and
/// `pinentry` tables are not looked at.
///
/// # Errors
///
/// [`LoadError`].
pub fn load(path: &Path) -> Result<AgentSettings, LoadError> {
    let Some(document) = file::read(path)? else {
        return Ok(AgentSettings::of(&AgentTable::default(), Vec::new()));
    };
    let mut table = AgentTable::default();
    let mut unknown = Vec::new();
    for (name, item) in document.as_table() {
        match name {
            "agent" => table = read_table(item).map_err(|_| LoadError::Invalid)?,
            "cli" | "pinentry" => {}
            other => unknown.push(printable(other)),
        }
    }
    unknown.extend(table.unknown.iter().map(|name| printable(name)));
    Ok(AgentSettings::of(&table, unknown))
}

/// [`load`] the file that `XDG_CONFIG_HOME` and `HOME` name.
///
/// # Errors
///
/// [`LoadError`]; no usable location is [`LoadError::Invalid`].
pub fn load_from_env(
    xdg_config_home: Option<&OsStr>,
    home: Option<&OsStr>,
) -> Result<AgentSettings, LoadError> {
    let path = file::resolve_path(xdg_config_home, home).ok_or(LoadError::Invalid)?;
    load(&path)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn table(text: &str) -> Result<AgentTable, TableError> {
        let document: toml_edit::DocumentMut = text.parse().unwrap();
        read_table(&document.as_table()["agent"])
    }

    #[test]
    fn every_default_is_a_value_its_key_accepts() {
        for key in AgentKey::ALL {
            assert!(key.accepts(key.default_text()), "{}", key.name());
            assert_eq!(key.path().join("."), key.name());
        }
    }

    #[test]
    fn the_bounds_are_checked() {
        for (key, good, bad) in [
            (AgentKey::SyncInterval, ["5m", "24h"], ["299s", "25h"]),
            (AgentKey::SyncRetryMin, ["10s", "48h"], ["9s", "0s"]),
            (AgentKey::SyncRetryMax, ["1s", "24h"], ["0s", "1441m"]),
            (AgentKey::IdleTimeout, ["1s", "1000h"], ["0s", "1.5h"]),
            (AgentKey::NotificationsDebounce, ["1s", "1m"], ["0s", "61s"]),
            (AgentKey::NotificationsMinGap, ["10s", "1h"], ["9s", "2h"]),
        ] {
            for value in good {
                assert!(key.accepts(value), "{} {value}", key.name());
            }
            for value in bad {
                assert!(!key.accepts(value), "{} {value}", key.name());
            }
        }
    }

    #[test]
    fn a_retry_minimum_above_its_maximum_is_refused_and_60m_is_1h() {
        assert_eq!(
            table("[agent.sync.retry]\nmin = \"2h\""),
            Err(TableError::RetryOrder(AgentKey::SyncRetryMin))
        );
        assert!(table("[agent.sync.retry]\nmin = \"60m\"\nmax = \"1h\"").is_ok());
    }

    #[test]
    fn a_wrong_type_or_a_table_that_is_not_one_is_refused_and_unknown_keys_are_named() {
        for bad in [
            "agent = 1",
            "[agent]\nidle_timeout = 900",
            "[agent]\nsync = true",
            "[agent.sync]\nenabled = \"false\"",
            "[agent.notifications]\nretry = []",
        ] {
            assert_eq!(table(bad), Err(TableError::Invalid), "{bad}");
        }
        let found = table("[agent]\nprogram = \"/x\"\n[agent.sync]\nurl = 1\n[agent.ssh]").unwrap();
        assert_eq!(
            found.unknown,
            ["agent.program", "agent.sync.url", "agent.ssh"]
        );
    }
}
