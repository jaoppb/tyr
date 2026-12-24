//! The global flags and the pure rules derived from them.

use std::ffi::{OsStr, OsString};
use std::io::IsTerminal;
use std::path::PathBuf;

use crate::model::DefaultMatch;

/// What every command receives, computed once in `main`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Globals {
    /// `--json`: documents on stdout, the error document on stderr.
    pub json: bool,
    /// `--no-prompt`: never prompt.
    pub no_prompt: bool,
    /// Whether colour may be used on each stream; see [`color_enabled`].
    pub colors: Colors,
    /// The configured pinentry, when `pinentry.program` is set.
    pub pinentry: Option<&'static PinentrySettings>,
    /// The rule of a URI that has none: `cli.default_uri_match`.
    pub default_match: DefaultMatch,
    /// `cli.picker` and `cli.fuzzy_match`.
    pub picker: Picker,
}

/// What `item get` and `item totp` may offer in the picker.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Picker {
    /// `cli.picker` is off: no menu, and `cli.fuzzy_match` has no effect.
    Off,
    /// Several exact matches.
    Exact,
    /// Several exact matches, or fuzzy ones.
    Fuzzy,
}

/// The pinentry program and its fixed arguments from the configuration file. Both are PRIVATE
/// (`TM-LEAK-2`): `Debug` prints neither.
#[derive(Clone, PartialEq, Eq)]
pub struct PinentrySettings {
    /// The absolute path of the program, as written.
    pub program: PathBuf,
    /// The fixed arguments after it.
    pub args: Vec<String>,
}

impl std::fmt::Debug for PinentrySettings {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("PinentrySettings(..)")
    }
}

/// Whether `--json` appears in `args` before a `--` separator. Runs before clap, so a parse
/// failure is already reported as JSON.
pub fn scan_json(args: impl IntoIterator<Item = OsString>) -> bool {
    args.into_iter()
        .take_while(|arg| arg != "--")
        .any(|arg| arg == "--json")
}

/// Colour only when the stream is a terminal and `NO_COLOR` is unset or empty.
///
/// See <https://no-color.org>. Each stream asks for itself: stdout for the data and the help,
/// stderr for errors, warnings and usage errors.
#[must_use]
pub fn color_enabled(stream_is_terminal: bool, no_color: Option<&OsStr>) -> bool {
    stream_is_terminal && no_color.is_none_or(OsStr::is_empty)
}

/// The colour decision of each stream.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Colors {
    /// stdout.
    pub out: bool,
    /// stderr.
    pub err: bool,
}

impl Colors {
    /// No colour on either stream.
    pub const NONE: Self = Self {
        out: false,
        err: false,
    };

    /// Decide from the real streams and `NO_COLOR`.
    #[must_use]
    pub fn detect() -> Self {
        let no_color = std::env::var_os("NO_COLOR");
        Self {
            out: color_enabled(std::io::stdout().is_terminal(), no_color.as_deref()),
            err: color_enabled(std::io::stderr().is_terminal(), no_color.as_deref()),
        }
    }
}

/// Whether `waiting for the server...` may be written (`ipc-contract.md` section 8.2): never
/// under `--json`, and only when stderr is a terminal.
#[must_use]
pub const fn waiting_notice_wanted(json: bool, stderr_is_terminal: bool) -> bool {
    !json && stderr_is_terminal
}

/// Whether a prompt is possible (`cli-surface.md` section 5): never under `--no-prompt`,
/// otherwise when a pinentry is configured or a terminal is available.
#[must_use]
pub const fn prompt_possible(
    no_prompt: bool,
    pinentry_configured: bool,
    terminal_available: bool,
) -> bool {
    !no_prompt && (pinentry_configured || terminal_available)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn args(list: &[&str]) -> Vec<OsString> {
        list.iter().map(OsString::from).collect()
    }

    #[test]
    fn json_is_found_before_and_after_the_subcommand_but_not_after_the_separator() {
        assert!(scan_json(args(&["tyr", "--json", "vault"])));
        assert!(scan_json(args(&["tyr", "vault", "status", "--json"])));
        assert!(!scan_json(args(&["tyr", "item", "--", "--json"])));
        assert!(!scan_json(args(&["tyr", "vault"])));
    }

    #[test]
    fn colour_truth_table() {
        let set = OsString::from("1");
        let empty = OsString::new();
        assert!(color_enabled(true, None));
        assert!(color_enabled(true, Some(&empty)));
        assert!(!color_enabled(true, Some(&set)));
        assert!(!color_enabled(false, None));
        assert!(!color_enabled(false, Some(&set)));
    }

    #[test]
    fn prompt_truth_table() {
        assert!(prompt_possible(false, false, true));
        assert!(!prompt_possible(false, false, false));
        assert!(prompt_possible(false, true, false));
        assert!(prompt_possible(false, true, true));
        assert!(!prompt_possible(true, false, true));
        assert!(!prompt_possible(true, false, false));
        assert!(!prompt_possible(true, true, true));
        assert!(!prompt_possible(true, true, false));
    }

    #[test]
    fn the_waiting_notice_is_for_a_person_at_a_terminal() {
        assert!(waiting_notice_wanted(false, true));
        assert!(!waiting_notice_wanted(true, true));
        assert!(!waiting_notice_wanted(false, false));
    }
}
