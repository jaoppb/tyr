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
        assert!(is_display(ErrorKind::DisplayHelp));
        assert!(is_display(ErrorKind::DisplayVersion));
        assert!(!is_display(ErrorKind::UnknownArgument));
    }
}
