//! The few values of the command line that are more than text. The model behind them is the
//! agent's (`crate-layout.md` section 4): the CLI builds protocol types from these.

/// The rule of a URI that has none, or of one URI (`bitwarden-contracts.md` section 19).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum DefaultMatch {
    /// The base domain.
    #[default]
    Domain,
    /// The host.
    Host,
    /// A prefix of the URL.
    StartsWith,
    /// The URL itself.
    Exact,
    /// Nothing.
    Never,
}

impl DefaultMatch {
    /// The number on the wire.
    #[must_use]
    pub const fn number(self) -> u8 {
        match self {
            Self::Domain => 0,
            Self::Host => 1,
            Self::StartsWith => 2,
            Self::Exact => 3,
            Self::Never => 5,
        }
    }
}

/// What happens to one field of an edit.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Change<T> {
    /// Left as stored.
    #[default]
    Keep,
    /// Cleared.
    Clear,
    /// Replaced.
    Set(T),
}

impl<T> Change<T> {
    /// Whether the field is left as stored.
    #[must_use]
    pub const fn is_keep(&self) -> bool {
        matches!(self, Self::Keep)
    }
}

/// Whether `text` has the shape of an ID: 8-4-4-4-12 hexadecimal digits, of either case.
#[must_use]
pub fn is_id_shaped(text: &str) -> bool {
    let groups: Vec<&str> = text.split('-').collect();
    groups.len() == 5
        && groups.iter().zip([8, 4, 4, 4, 12]).all(|(group, len)| {
            group.len() == len && group.bytes().all(|byte| byte.is_ascii_hexdigit())
        })
}
