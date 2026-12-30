//! The global flags and the pure rules derived from them.

use std::ffi::{OsStr, OsString};
use std::io::IsTerminal;
use std::path::PathBuf;

use tyr_ipc::ProfileName;

use crate::error::CliError;
use crate::model::DefaultMatch;
use crate::usage;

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
    /// The profile `--profile` or `TYR_PROFILE` selected; `None` with no selector, which means
    /// the default one.
    pub profile: Option<&'static ProfileName>,
}

impl Globals {
    /// The name of the selected profile (`cli-surface.md` section 14).
    #[must_use]
    pub fn profile_name(&self) -> &'static str {
        // No selector means the default profile.
        // arch-lint: allow(no-silent-result-drop)
        self.selected().unwrap_or(tyr_ipc::DEFAULT_PROFILE)
    }

    /// The name `--profile` or `TYR_PROFILE` selected, for the hints of [`name_profile`].
    #[must_use]
    pub fn selected(&self) -> Option<&'static str> {
        self.profile.map(ProfileName::as_str)
    }
}

/// Name the selected profile in the `Run:` hints of `text`.
///
/// Each hint of a command that acts on a profile gets it, so
/// that running the hint acts on the same profile. With no selector the text is unchanged. The one
/// rule of errors and warnings (`cli-surface.md` section 14).
#[must_use]
pub fn name_profile(text: String, profile: Option<&str>) -> String {
    let Some(name) = profile else {
        return text;
    };
    ["auth", "vault", "item", "folder"]
        .into_iter()
        .fold(text, |text, command| {
            text.replace(
                &format!("tyr {command} "),
                &format!("tyr --profile {name} {command} "),
            )
        })
}

/// The selection of M2: the flag, else the variable when set and not empty, else none.
///
/// An invalid flag is always refused; an invalid variable only by a command that `uses` the
/// selection, and a command that does not use it selects nothing.
///
/// # Errors
///
/// `usage` for a name that is not one. The text is never echoed.
pub fn select_profile(
    flag: Option<&str>,
    env: Option<&OsStr>,
    uses: bool,
) -> Result<Option<ProfileName>, CliError> {
    if let Some(name) = flag {
        let name = ProfileName::new(name).map_err(|_| usage::invalid_profile_flag())?;
        return Ok(uses.then_some(name));
    }
    if !uses {
        return Ok(None);
    }
    ProfileName::from_variable(env).map_err(|_| usage::invalid_profile_env())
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
    fn the_flag_wins_over_the_variable_and_an_empty_variable_is_unset() {
        let work = OsString::from("work");
        let bad = OsString::from("Not A Name");
        let empty = OsString::new();
        let of = |flag, env, uses| {
            select_profile(flag, env, uses)
                .map(|name| name.map(ProfileName::into_string))
                .map_err(|e| e.exit_code())
        };
        assert_eq!(of(None, None, true), Ok(None));
        assert_eq!(of(None, Some(&work), true), Ok(Some("work".to_owned())));
        assert_eq!(
            of(Some("home"), Some(&work), true),
            Ok(Some("home".to_owned()))
        );
        assert_eq!(
            of(Some("home"), Some(&bad), true),
            Ok(Some("home".to_owned()))
        );
        assert_eq!(of(None, Some(&empty), true), Ok(None));
        assert_eq!(of(None, Some(&bad), true), Err(2));
        assert_eq!(of(None, Some(&bad), false), Ok(None));
        assert_eq!(of(Some("home"), None, false), Ok(None));
        assert_eq!(of(Some(""), None, true), Err(2));
        assert_eq!(of(Some("Not A Name"), None, false), Err(2));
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
