//! The known keys and their value rules (`cli-surface.md` section 13.2).

use crate::Value;

/// A known configuration key. Declared in the order of their names.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Key {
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
pub const ALL: [Key; 6] = [
    Key::CliDefaultUriMatch,
    Key::CliFuzzyMatch,
    Key::CliLogLevel,
    Key::CliPicker,
    Key::PinentryArgs,
    Key::PinentryProgram,
];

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
            Self::CliDefaultUriMatch => "cli.default_uri_match",
            Self::CliFuzzyMatch => "cli.fuzzy_match",
            Self::CliLogLevel => "cli.log_level",
            Self::CliPicker => "cli.picker",
            Self::PinentryArgs => "pinentry.args",
            Self::PinentryProgram => "pinentry.program",
        }
    }

    /// The table and the key inside it.
    pub(crate) const fn path(self) -> (&'static str, &'static str) {
        match self {
            Self::CliDefaultUriMatch => ("cli", "default_uri_match"),
            Self::CliFuzzyMatch => ("cli", "fuzzy_match"),
            Self::CliLogLevel => ("cli", "log_level"),
            Self::CliPicker => ("cli", "picker"),
            Self::PinentryArgs => ("pinentry", "args"),
            Self::PinentryProgram => ("pinentry", "program"),
        }
    }

    /// The environment variable that overrides the key, when it has one.
    #[must_use]
    pub const fn env_var(self) -> Option<&'static str> {
        match self {
            Self::CliLogLevel => Some("TYR_LOG"),
            Self::CliDefaultUriMatch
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
        matches!(self, Self::CliFuzzyMatch | Self::CliPicker)
    }

    /// The value when neither the environment nor the file sets the key.
    #[must_use]
    pub fn default_value(self) -> Value {
        match self {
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
            Self::CliDefaultUriMatch => &URI_MATCHES,
            Self::CliLogLevel => &LOG_LEVELS,
            Self::CliFuzzyMatch | Self::CliPicker => &BOOLS,
            Self::PinentryArgs | Self::PinentryProgram => &[],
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
    ALL.iter().any(|key| key.path().0 == name)
}
