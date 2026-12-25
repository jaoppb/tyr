//! Usage errors: clap's error kind mapped to a fixed sentence. clap's own text is never
//! forwarded, because it repeats what was typed (`TM-LEAK-1`, `TM-LEAK-2`).

use clap::error::ErrorKind;

use crate::error::CliError;

/// Whether clap's error asks for help or the version, which is a success, not a usage error.
#[must_use]
pub const fn is_display(kind: ErrorKind) -> bool {
    matches!(kind, ErrorKind::DisplayHelp | ErrorKind::DisplayVersion)
}

/// The usage error for a clap error of `kind`. Every kind that is not help or version is exit 2.
/// The sentences name only `tyr --help`; an unknown token is described, never echoed.
#[must_use]
pub fn from_kind(kind: ErrorKind) -> CliError {
    let sentence = match kind {
        ErrorKind::DisplayHelpOnMissingArgumentOrSubcommand | ErrorKind::MissingSubcommand => {
            "a command is required. Run: tyr --help"
        }
        ErrorKind::InvalidSubcommand => "unknown command. Run: tyr --help",
        ErrorKind::UnknownArgument => "unknown flag. Run: tyr --help",
        ErrorKind::InvalidValue
        | ErrorKind::ValueValidation
        | ErrorKind::InvalidUtf8
        | ErrorKind::NoEquals => "a flag or argument has an invalid value. Run: tyr --help",
        ErrorKind::MissingRequiredArgument => "a required argument is missing. Run: tyr --help",
        ErrorKind::ArgumentConflict => "these flags cannot be used together. Run: tyr --help",
        ErrorKind::WrongNumberOfValues | ErrorKind::TooManyValues | ErrorKind::TooFewValues => {
            "a flag or argument has the wrong number of values. Run: tyr --help"
        }
        _ => "invalid usage. Run: tyr --help",
    };
    CliError::usage(sentence.to_owned())
}

/// A folder name that is empty (`cli-surface.md` section 3.24): nothing typed is echoed.
#[must_use]
pub fn empty_folder_name() -> CliError {
    CliError::usage("the folder name must not be empty".to_owned())
}

/// `item delete --permanent` with a URL or `--uri`: a purge takes an ID or a name only.
#[must_use]
pub fn permanent_by_url() -> CliError {
    CliError::usage(
        "--permanent takes an ID or a name, not a URL or --uri. Run: tyr item delete --help"
            .to_owned(),
    )
}

/// `item restore` with something that is not an item ID.
#[must_use]
pub fn restore_by_id_only() -> CliError {
    CliError::usage("item restore takes an item ID. Run: tyr item list --trash".to_owned())
}

/// A `config set` that would give a ninth profile an `agent` table.
#[must_use]
pub fn too_many_profile_tables() -> CliError {
    CliError::usage(
        "at most 8 profiles may have an agent table. Remove one first. Run: tyr config list"
            .to_owned(),
    )
}

/// `--profile` with something that is not a profile name; what was typed is not echoed.
#[must_use]
pub fn invalid_profile_flag() -> CliError {
    CliError::usage(
        "--profile must be 1 to 32 characters of a-z, 0-9, - and _, starting with a letter or a \
         digit. Run: tyr --help"
            .to_owned(),
    )
}

/// `TYR_PROFILE` with something that is not a profile name.
#[must_use]
pub fn invalid_profile_env() -> CliError {
    CliError::usage(
        "TYR_PROFILE must be 1 to 32 characters of a-z, 0-9, - and _, starting with a letter or \
         a digit. Run: tyr --help"
            .to_owned(),
    )
}

/// A configuration key `tyr` does not know.
#[must_use]
pub fn unknown_config_key() -> CliError {
    CliError::usage("unknown configuration key. Run: tyr config list".to_owned())
}

/// A value outside the set of a configuration key; the set is `tyr`'s own, never the typed text.
#[must_use]
pub fn invalid_config_value(key: tyr_config::Key) -> CliError {
    let rule = match key {
        tyr_config::Key::Agent(agent) => format!("it takes {}", agent.expects()),
        tyr_config::Key::CliLogLevel
        | tyr_config::Key::CliDefaultUriMatch
        | tyr_config::Key::CliFuzzyMatch
        | tyr_config::Key::CliPicker => {
            format!("the accepted values are: {}", key.accepted().join(", "))
        }
        tyr_config::Key::PinentryProgram => "it must be an absolute path".to_owned(),
        tyr_config::Key::PinentryArgs => format!(
            "it takes at most {} arguments. Put -- before values that start with a dash",
            tyr_config::MAX_ARGS
        ),
    };
    CliError::usage(format!("invalid value for {}; {rule}", key.name()))
}

/// `config set` or `config unset` would leave a `retry.min` above its `retry.max`.
#[must_use]
pub fn retry_order(min: tyr_config::AgentKey) -> CliError {
    let name = min.name();
    let table = name.trim_end_matches(".min");
    CliError::usage(format!(
        "{name} would be above {table}.max; change the other key first. Nothing was written"
    ))
}

/// `config set` was given more than one value for a key that holds one.
#[must_use]
pub fn config_value_count(key: tyr_config::Key) -> CliError {
    CliError::usage(format!("{} takes exactly one value", key.name()))
}

/// `--field` was given with `--json`.
#[must_use]
pub fn field_with_json() -> CliError {
    CliError::usage("--field cannot be used with --json. Run: tyr item get --help".to_owned())
}

/// `--newline` was given with `--no-newline`.
#[must_use]
pub fn newline_conflict() -> CliError {
    CliError::usage(
        "--newline and --no-newline cannot be used together. Run: tyr item get --help".to_owned(),
    )
}

/// `--newline` or `--no-newline` was given with `--json`.
#[must_use]
pub fn newline_with_json() -> CliError {
    CliError::usage(
        "--newline and --no-newline cannot be used with --json. Run: tyr item get --help"
            .to_owned(),
    )
}

/// `--newline` or `--no-newline` was given to `item get` without `--field`.
#[must_use]
pub fn newline_without_field() -> CliError {
    CliError::usage("--newline and --no-newline need --field. Run: tyr item get --help".to_owned())
}

/// A request the generator cannot satisfy; the sentence is `tyr`'s own and names no value.
#[must_use]
pub fn generator(error: tyr_generator::GeneratorError) -> CliError {
    use tyr_generator::GeneratorError;
    let sentence = match error {
        GeneratorError::NoClass => {
            "at least one character class must stay on. Run: tyr password generate --help"
        }
        GeneratorError::TooShort => {
            "the length is below the number of enabled classes: turn a class off with --no-lowercase, --no-uppercase, --no-digits or --no-symbols, or lengthen the value. Run: tyr password generate --help"
        }
        GeneratorError::OutOfRange => {
            "--length is at most 128 and --words is 3 to 20. Run: tyr password generate --help"
        }
        GeneratorError::Source(_) => return CliError::internal(),
    };
    CliError::usage(sentence.to_owned())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::error::ErrorCode;

    #[test]
    fn every_kind_but_help_and_version_is_a_usage_error() {
        for kind in [
            ErrorKind::InvalidValue,
            ErrorKind::UnknownArgument,
            ErrorKind::InvalidSubcommand,
            ErrorKind::MissingRequiredArgument,
            ErrorKind::MissingSubcommand,
            ErrorKind::DisplayHelpOnMissingArgumentOrSubcommand,
            ErrorKind::ArgumentConflict,
            ErrorKind::Io,
            ErrorKind::Format,
        ] {
            let error = from_kind(kind);
            assert_eq!(error.code(), ErrorCode::Usage, "{kind:?}");
            assert_eq!(error.exit_code(), 2);
        }
        for error in [
            field_with_json(),
            newline_conflict(),
            newline_with_json(),
            newline_without_field(),
        ] {
            assert_eq!(error.code(), ErrorCode::Usage);
            assert_eq!(error.exit_code(), 2);
        }
        assert!(is_display(ErrorKind::DisplayHelp));
        assert!(is_display(ErrorKind::DisplayVersion));
        assert!(!is_display(ErrorKind::UnknownArgument));
    }
}
