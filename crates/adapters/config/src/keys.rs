//! The known keys and their value rules (`cli-surface.md` section 13.2).

/// A known configuration key.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Key {
    /// `cli.log_level`: the level `tyr` logs at.
    CliLogLevel,
}

/// Every known key, ordered by name.
pub const ALL: [Key; 1] = [Key::CliLogLevel];

/// The values `cli.log_level` accepts.
pub const LOG_LEVELS: [&str; 5] = ["error", "warn", "info", "debug", "trace"];

impl Key {
    /// The dotted name, as typed on the command line.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::CliLogLevel => "cli.log_level",
        }
    }

    /// The table and the key inside it.
    pub(crate) const fn path(self) -> (&'static str, &'static str) {
        match self {
            Self::CliLogLevel => ("cli", "log_level"),
        }
    }

    /// The environment variable that overrides the key, when it has one.
    #[must_use]
    pub const fn env_var(self) -> Option<&'static str> {
        match self {
            Self::CliLogLevel => Some("TYR_LOG"),
        }
    }

    /// The value when neither the environment nor the file sets the key.
    #[must_use]
    pub const fn default_value(self) -> &'static str {
        match self {
            Self::CliLogLevel => "warn",
        }
    }

    /// The values the key accepts.
    #[must_use]
    pub const fn accepted(self) -> &'static [&'static str] {
        match self {
            Self::CliLogLevel => &LOG_LEVELS,
        }
    }

    /// Whether `value` is one the key accepts.
    #[must_use]
    pub fn accepts(self, value: &str) -> bool {
        self.accepted().contains(&value)
    }

    /// The key named `name`, if it is known.
    #[must_use]
    pub fn parse(name: &str) -> Option<Self> {
        ALL.into_iter().find(|key| key.name() == name)
    }
}

/// The names of the known tables.
pub(crate) fn is_known_table(name: &str) -> bool {
    ALL.iter().any(|key| key.path().0 == name)
}
