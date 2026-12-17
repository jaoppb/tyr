//! `tyr config list`, `get`, `set`, `unset` and `path`, and the load of every other command.
//!
//! See `cli-surface.md` sections 3.12 to 3.16 and 13. Nothing here needs the agent, the account,
//! the state directory or the network. The path and the values read from the file are PRIVATE
//! (`TM-LEAK-2`): only `config path` prints the path, and no message carries a value.

use std::io::Write;
use std::path::PathBuf;

use tyr_config::{Effective, KEYS, Key, Loaded};

use crate::error::{CliError, from_config_error, from_config_write_error};
use crate::globals::Globals;
use crate::output::{
    ConfigEntry, ConfigPath, ConfigSet, ConfigUnset, printable, warn, write_config_list,
};
use crate::usage;

fn write_failed(error: &std::io::Error) -> CliError {
    tracing::debug!(kind = ?error.kind(), "cannot write stdout");
    CliError::internal()
}

fn path() -> Result<PathBuf, CliError> {
    tyr_config::path_from_env().map_err(from_config_error)
}

/// What an environment variable holds, when it is set to Unicode.
fn env(key: Key) -> Option<String> {
    let name = key.env_var()?;
    // Unset, or not Unicode: no value.
    // arch-lint: allow(no-silent-result-drop)
    std::env::var(name).ok()
}

/// Load the file for an ordinary command, with one warning per unknown key. An unsafe or
/// invalid file is the error of the command: there is no fallback to the defaults.
///
/// # Errors
///
/// `config_unsafe`, `config_invalid`, or `internal` for another I/O failure.
pub fn load(json: bool, stderr: &mut impl Write) -> Result<Loaded, CliError> {
    let path = path()?;
    tracing::debug!(path = %path.display(), "loading the configuration");
    let loaded = tyr_config::load(&path).map_err(from_config_error)?;
    for name in &loaded.unknown {
        warn(
            &format!("unknown configuration key {}", printable(name)),
            json,
            stderr,
        );
    }
    Ok(loaded)
}

fn effective(loaded: &Loaded, key: Key) -> Effective {
    loaded.effective(key, env(key).as_deref())
}

/// The key the user typed, or the usage error.
fn known(name: &str) -> Result<Key, CliError> {
    Key::parse(name).ok_or_else(usage::unknown_config_key)
}

/// Run `config list`.
///
/// # Errors
///
/// `config_unsafe`, `config_invalid`; `internal` when stdout fails.
pub fn config_list(
    globals: Globals,
    stdout: &mut impl Write,
    stderr: &mut impl Write,
) -> Result<(), CliError> {
    let loaded = load(globals.json, stderr)?;
    let loaded = &loaded;
    let entries: Vec<ConfigEntry> = KEYS
        .into_iter()
        .map(|key| ConfigEntry::new(&effective(loaded, key)))
        .collect();
    write_config_list(&entries, globals.json, stdout).map_err(|error| write_failed(&error))
}

/// Run `config get <key>`.
///
/// # Errors
///
/// `usage` for an unknown key (checked before the file is read); `config_unsafe`,
/// `config_invalid`; `internal` when stdout fails.
pub fn config_get(
    globals: Globals,
    name: &str,
    stdout: &mut impl Write,
    stderr: &mut impl Write,
) -> Result<(), CliError> {
    let key = known(name)?;
    let loaded = load(globals.json, stderr)?;
    ConfigEntry::new(&effective(&loaded, key))
        .write_get(globals.json, stdout)
        .map_err(|error| write_failed(&error))
}

/// Run `config set <key> <value>`.
///
/// # Errors
///
/// `usage` for an unknown key or a value outside its set; `config_unsafe` for a file `tyr`
/// must not rewrite; `config_invalid`; `internal`.
pub fn config_set(
    globals: Globals,
    name: &str,
    value: &str,
    stdout: &mut impl Write,
    stderr: &mut impl Write,
) -> Result<(), CliError> {
    let key = known(name)?;
    if !key.accepts(value) {
        return Err(usage::invalid_config_value(key));
    }
    tyr_config::set(&path()?, key, value).map_err(from_config_write_error)?;
    if let Some(variable) = key
        .env_var()
        .filter(|name| std::env::var_os(name).is_some())
    {
        warn(
            &format!("{variable} is set and overrides the configuration file"),
            globals.json,
            stderr,
        );
    }
    ConfigSet::new(key.name(), value)
        .write(globals.json, stdout)
        .map_err(|error| write_failed(&error))
}

/// Run `config unset <key>`.
///
/// # Errors
///
/// As [`config_set`] for the key and the file.
pub fn config_unset(globals: Globals, name: &str, stdout: &mut impl Write) -> Result<(), CliError> {
    let key = known(name)?;
    tyr_config::unset(&path()?, key).map_err(from_config_write_error)?;
    ConfigUnset::new(key.name())
        .write(globals.json, stdout)
        .map_err(|error| write_failed(&error))
}

/// Run `config path`: it never reads the file.
///
/// # Errors
///
/// `config_invalid` when no location is usable; `internal` when stdout fails.
pub fn config_path(globals: Globals, stdout: &mut impl Write) -> Result<(), CliError> {
    let path = path()?;
    let exists = tyr_config::exists(&path);
    ConfigPath::new(&path, exists)
        .write(globals.json, stdout)
        .map_err(|error| write_failed(&error))
}
