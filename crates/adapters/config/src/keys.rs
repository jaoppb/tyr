//! The known keys and their value rules (`cli-surface.md` section 13.2).

use crate::{AgentKey, Value, is_profile_name};

/// A known configuration key. Declared in the order of their names.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Key {
    /// A key of the `agent` table, which the agent reads.
    Agent(AgentKey),
    /// `cli.default_uri_match`: the rule of a URI that has none (`bitwarden-contracts.md`
    /// section 19.4).
    CliDefaultUriMatch,
    /// `cli.fuzzy_match`: whether the picker also offers fuzzy name matches.
    CliFuzzyMatch,
    /// `cli.log_level`: the level `tyr` logs at.
    CliLogLevel,
    /// `cli.picker`: whether `item get` and `item totp` may open the picker.
    CliPicker,
    /// `pinentry.args`: fixed arguments appended after the pinentry program.
    PinentryArgs,
    /// `pinentry.program`: the absolute path of the pinentry program.
    PinentryProgram,
}

/// Every known key, ordered by name.
pub const ALL: [Key; 16] = [
    Key::Agent(AgentKey::IdleTimeout),
    Key::Agent(AgentKey::NotificationsDebounce),
    Key::Agent(AgentKey::NotificationsEnabled),
    Key::Agent(AgentKey::NotificationsMinGap),
    Key::Agent(AgentKey::NotificationsRetryMax),
    Key::Agent(AgentKey::NotificationsRetryMin),
    Key::Agent(AgentKey::SyncEnabled),
    Key::Agent(AgentKey::SyncInterval),
    Key::Agent(AgentKey::SyncRetryMax),
    Key::Agent(AgentKey::SyncRetryMin),
    Key::CliDefaultUriMatch,
    Key::CliFuzzyMatch,
    Key::CliLogLevel,
    Key::CliPicker,
    Key::PinentryArgs,
    Key::PinentryProgram,
];

/// A key as it is written on the command line: of the file's own tables, or of a profile's
/// (`profile.<name>.agent.*` and `profile.<name>.cli.*`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Target {
    /// The profile whose table it is in, `None` for the file's own.
    pub profile: Option<String>,
    /// The key.
    pub key: Key,
}

impl From<Key> for Target {
    fn from(key: Key) -> Self {
        Self { profile: None, key }
    }
}

impl Target {
    /// The key named `name`, if it is known. A profile may set the keys of the `agent` table and
    /// the per-profile ones of `cli`; its name has to be one.
    #[must_use]
    pub fn parse(name: &str) -> Option<Self> {
        let Some(rest) = name.strip_prefix("profile.") else {
            return Key::parse(name).map(Self::from);
        };
        let (profile, key) = rest.split_once('.')?;
        let key = Key::parse(key).filter(|key| key.per_profile())?;
        is_profile_name(profile).then(|| Self {
            profile: Some(profile.to_owned()),
            key,
        })
    }

    /// The dotted name.
    #[must_use]
    pub fn name(&self) -> String {
        self.path().join(".")
    }

    /// The tables and the key inside them, from the root.
    pub(crate) fn path(&self) -> Vec<&str> {
        let own = self.key.path().iter().copied();
        match &self.profile {
            None => own.collect(),
            Some(profile) => ["profile", profile.as_str()]
                .into_iter()
                .chain(own)
                .collect(),
        }
    }
}

/// The values `cli.default_uri_match` accepts.
pub const URI_MATCHES: [&str; 5] = ["domain", "host", "starts_with", "exact", "never"];

/// The values `cli.log_level` accepts.
pub const LOG_LEVELS: [&str; 5] = ["error", "warn", "info", "debug", "trace"];

/// The values a boolean key accepts.
pub const BOOLS: [&str; 2] = ["true", "false"];

/// The most items `pinentry.args` holds.
pub const MAX_ARGS: usize = 32;

/// Whether `text` can be one argument or the program: no NUL byte.
fn no_nul(text: &str) -> bool {
    !text.contains('\0')
}

impl Key {
    /// The dotted name, as typed on the command line.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Agent(key) => key.name(),
            Self::CliDefaultUriMatch => "cli.default_uri_match",
            Self::CliFuzzyMatch => "cli.fuzzy_match",
            Self::CliLogLevel => "cli.log_level",
            Self::CliPicker => "cli.picker",
            Self::PinentryArgs => "pinentry.args",
            Self::PinentryProgram => "pinentry.program",
        }
    }

    /// The tables and the key inside them, from the root.
    pub(crate) const fn path(self) -> &'static [&'static str] {
        match self {
            Self::Agent(key) => key.path(),
            Self::CliDefaultUriMatch => &["cli", "default_uri_match"],
            Self::CliFuzzyMatch => &["cli", "fuzzy_match"],
            Self::CliLogLevel => &["cli", "log_level"],
            Self::CliPicker => &["cli", "picker"],
            Self::PinentryArgs => &["pinentry", "args"],
            Self::PinentryProgram => &["pinentry", "program"],
        }
    }

    /// Whether a profile's tables may set the key: never `cli.log_level` or a key of `pinentry`.
    #[must_use]
    pub const fn per_profile(self) -> bool {
        match self {
            Self::Agent(_) | Self::CliDefaultUriMatch | Self::CliFuzzyMatch | Self::CliPicker => {
                true
            }
            Self::CliLogLevel | Self::PinentryArgs | Self::PinentryProgram => false,
        }
    }

    /// The environment variable that overrides the key, when it has one.
    #[must_use]
    pub const fn env_var(self) -> Option<&'static str> {
        match self {
            Self::CliLogLevel => Some("TYR_LOG"),
            Self::Agent(_)
            | Self::CliDefaultUriMatch
            | Self::CliFuzzyMatch
            | Self::CliPicker
            | Self::PinentryArgs
            | Self::PinentryProgram => None,
        }
    }

    /// Whether the key holds an array of strings rather than one string.
    #[must_use]
    pub const fn is_list(self) -> bool {
        matches!(self, Self::PinentryArgs)
    }

    /// Whether the key holds a boolean.
    #[must_use]
    pub const fn is_bool(self) -> bool {
        match self {
            Self::Agent(key) => key.is_bool(),
            Self::CliFuzzyMatch | Self::CliPicker => true,
            Self::CliDefaultUriMatch
            | Self::CliLogLevel
            | Self::PinentryArgs
            | Self::PinentryProgram => false,
        }
    }

    /// The value when neither the environment nor the file sets the key.
    #[must_use]
    pub fn default_value(self) -> Value {
        match self {
            Self::Agent(key) if key.is_bool() => Value::Bool(key.default_text() == "true"),
            Self::Agent(key) => Value::Text(key.default_text().to_owned()),
            Self::CliDefaultUriMatch => Value::Text("domain".to_owned()),
            Self::CliFuzzyMatch | Self::CliPicker => Value::Bool(false),
            Self::CliLogLevel => Value::Text("warn".to_owned()),
            Self::PinentryArgs => Value::List(Vec::new()),
            Self::PinentryProgram => Value::Text(String::new()),
        }
    }

    /// The values the key accepts when they form a closed set, else empty.
    #[must_use]
    pub const fn accepted(self) -> &'static [&'static str] {
        match self {
            Self::Agent(key) if key.is_bool() => &BOOLS,
            Self::CliDefaultUriMatch => &URI_MATCHES,
            Self::CliLogLevel => &LOG_LEVELS,
            Self::CliFuzzyMatch | Self::CliPicker => &BOOLS,
            Self::Agent(_) | Self::PinentryArgs | Self::PinentryProgram => &[],
        }
    }

    /// Whether `value` is one the scalar key accepts.
    #[must_use]
    pub fn accepts(self, value: &str) -> bool {
        self.accepts_values(&[value.to_owned()])
    }

    /// Whether `values` is what the key holds: exactly one string for a scalar key, at most
    /// [`MAX_ARGS`] for `pinentry.args`.
    #[must_use]
    pub fn accepts_values(self, values: &[String]) -> bool {
        match self {
            Self::Agent(key) => values.len() == 1 && key.accepts(&values[0]),
            Self::CliDefaultUriMatch => {
                values.len() == 1 && URI_MATCHES.contains(&values[0].as_str())
            }
            Self::CliLogLevel => values.len() == 1 && LOG_LEVELS.contains(&values[0].as_str()),
            Self::CliFuzzyMatch | Self::CliPicker => {
                values.len() == 1 && BOOLS.contains(&values[0].as_str())
            }
            Self::PinentryProgram => {
                values.len() == 1 && values[0].starts_with('/') && no_nul(&values[0])
            }
            Self::PinentryArgs => values.len() <= MAX_ARGS && values.iter().all(|v| no_nul(v)),
        }
    }

    /// The key named `name`, if it is known.
    #[must_use]
    pub fn parse(name: &str) -> Option<Self> {
        ALL.into_iter().find(|key| key.name() == name)
    }
}

/// The names of the known tables.
pub fn is_known_table(name: &str) -> bool {
    ALL.iter().any(|key| key.path().first() == Some(&name))
}
