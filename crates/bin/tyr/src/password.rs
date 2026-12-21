//! `tyr password generate` (`cli-surface.md` section 3.17).
//!
//! Needs no account, no agent, no network, no state and no configuration file. The value is
//! SECRET (`TM-LEAK-6`, `TM-MEM-12`): it goes to stdout only, is never logged, and is wiped after
//! it is written. The random bytes come from the OS through `tyr-random`.

use std::io::Write;

use tyr_generator::{
    ByteSource, PassphraseOptions, PasswordOptions, SourceFailed, generate_passphrase,
    generate_password,
};

use crate::error::CliError;
use crate::globals::Globals;
use crate::item::Ending;
use crate::output::{write_password_json, write_value};
use crate::usage;

/// What to generate.
#[derive(Debug)]
pub enum Mode {
    /// A password.
    Password(PasswordOptions),
    /// A passphrase.
    Passphrase(PassphraseOptions),
}

/// The OS random source as the generator's byte source.
struct OsRandom;

impl ByteSource for OsRandom {
    fn fill(&mut self, buffer: &mut [u8]) -> Result<(), SourceFailed> {
        tyr_random::fill(buffer).map_err(|_| SourceFailed)
    }
}

/// Run `password generate`.
///
/// # Errors
///
/// `usage` for a request that cannot be satisfied (no class, a length below the number of enabled
/// classes, a value out of range); `internal` when the random source or stdout fails, with
/// nothing printed for a failed source.
pub fn password_generate(
    globals: Globals,
    mode: &Mode,
    ending: Ending,
    stdout: &mut impl Write,
) -> Result<(), CliError> {
    let value = match mode {
        Mode::Password(options) => generate_password(options, &mut OsRandom),
        Mode::Passphrase(options) => generate_passphrase(options, &mut OsRandom),
    }
    .map_err(|error| {
        tracing::debug!(%error, "cannot generate");
        usage::generator(error)
    })?;
    let written = if globals.json {
        write_password_json(&value, stdout)
    } else {
        write_value(
            value.as_bytes(),
            ending.flag,
            ending.stdout_is_terminal,
            stdout,
        )
    };
    written.map_err(|error| {
        tracing::debug!(kind = ?error.kind(), "cannot write stdout");
        CliError::internal()
    })
}
