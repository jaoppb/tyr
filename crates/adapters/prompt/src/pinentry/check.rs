//! The check of the program before every start (`pinentry-protocol.md` section 3.1,
//! `TM-ACTOR-8`): the rule is `tyr-hardening`'s, the errors are the prompt's.

use std::path::{Path, PathBuf};

use tyr_hardening::{ProgramError, check_program};

use crate::PromptError;

/// Resolve `program` to a canonical path and check it and its directory.
///
/// # Errors
///
/// [`PromptError::PinentryFailed`] when the path does not exist, cannot be read or is not a file;
/// [`PromptError::PinentryUnsafe`] when the ownership or the permissions of the file or of its
/// directory fail the rule.
pub fn resolve(program: &Path) -> Result<PathBuf, PromptError> {
    check_program(program).map_err(|error| match error {
        ProgramError::Unusable => PromptError::PinentryFailed,
        ProgramError::Unsafe => {
            tracing::debug!("the pinentry program or its directory is unsafe");
            PromptError::PinentryUnsafe
        }
    })
}
