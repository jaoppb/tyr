//! `tyr config list`, `get`, `set`, `unset` and `path`, and the load of every other command.
//!
//! See `cli-surface.md` sections 3.12 to 3.16 and 13. Nothing here needs the agent, the account,
//! the state directory or the network. The path and the values read from the file are PRIVATE
//! (`TM-LEAK-2`): only `config path` prints the path, and no message carries a value.

use std::io::Write;
use std::path::PathBuf;

use tyr_config::{Effective, KEYS, Key, Loaded, Target, Value};

use crate::error::{CliError, from_config_error, from_config_write_error};
use crate::globals::{Globals, Picker, PinentrySettings};
use crate::model::DefaultMatch;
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
pub fn load(json: bool, color: bool, stderr: &mut impl Write) -> Result<Loaded, CliError> {
    let path = path()?;
    tracing::debug!(path = %path.display(), "loading the configuration");
    let loaded = tyr_config::load(&path).map_err(from_config_error)?;
    for name in &loaded.unknown {
        warn(
            &format!("unknown configuration key {}", printable(name)),
            // No hint, and the key is the file's own text.
            None,
            json,
            color,
            stderr,
        );
    }
    Ok(loaded)
}

/// The pinentry the file configures: `pinentry.program` when it is set and not empty, with
/// `pinentry.args`.
#[must_use]
pub fn pinentry_settings(loaded: &Loaded) -> Option<PinentrySettings> {
    let program = loaded.values.get(&Key::PinentryProgram)?.as_text()?;
    if program.is_empty() {
        return None;
    }
    let args = loaded
        .values
        .get(&Key::PinentryArgs)
        .and_then(Value::as_list)
        .map_or_else(Vec::new, <[String]>::to_vec);
    Some(PinentrySettings {
        program: PathBuf::from(program),
        args,
    })
}

/// The rule of a URI that has none: `cli.default_uri_match` (`cli-surface.md` section 13.2). A
/// value the key does not accept cannot be in a loaded file, so it reads as the default.
#[must_use]
pub fn default_match(loaded: &Loaded, profile: &str) -> DefaultMatch {
    match effective(loaded, profile, Key::CliDefaultUriMatch)
        .value
        .as_text()
    {
        Some("host") => DefaultMatch::Host,
        Some("starts_with") => DefaultMatch::StartsWith,
        Some("exact") => DefaultMatch::Exact,
        Some("never") => DefaultMatch::Never,
        _ => DefaultMatch::Domain,
    }
}

/// What the picker may offer: `cli.picker`, and then `cli.fuzzy_match`.
#[must_use]
pub fn picker(loaded: &Loaded, profile: &str) -> Picker {
    let on = |key| effective(loaded, profile, key).value.as_bool() == Some(true);
    match (on(Key::CliPicker), on(Key::CliFuzzyMatch)) {
        (false, _) => Picker::Off,
        (true, false) => Picker::Exact,
        (true, true) => Picker::Fuzzy,
    }
}

fn effective(loaded: &Loaded, profile: &str, key: Key) -> Effective {
    loaded.effective_for(Some(profile), key, env(key).as_deref())
}

/// The key the user typed, or the usage error.
fn known(name: &str) -> Result<Target, CliError> {
    Target::parse(name).ok_or_else(usage::unknown_config_key)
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
    let loaded = load(globals.json, globals.colors.err, stderr)?;
    let loaded = &loaded;
    let entries: Vec<ConfigEntry> = KEYS
        .into_iter()
        .map(|key| {
            let value = effective(loaded, globals.profile_name(), key);
            ConfigEntry::new(key.name(), &value)
        })
        .collect();
    write_config_list(&entries, globals.json, globals.colors.out, stdout)
        .map_err(|error| write_failed(&error))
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
    let target = known(name)?;
    let loaded = load(globals.json, globals.colors.err, stderr)?;
    // A key of a profile's table is asked for that profile; any other for the selected one.
    let profile = target
        .profile
        .as_deref()
        // arch-lint: allow(no-silent-result-drop)
        .unwrap_or_else(|| globals.profile_name());
    let value = effective(&loaded, profile, target.key);
    ConfigEntry::new(&target.name(), &value)
        .write_get(globals.json, stdout)
        .map_err(|error| write_failed(&error))
}

/// The warning after a write of a key the agent reads: it reads the file once, at start.
fn warn_restart(key: Key, globals: Globals, stderr: &mut impl Write) {
    if matches!(key, Key::Agent(_)) {
        warn(
            "restart tyr-agent for this to take effect",
            globals.selected(),
            globals.json,
            globals.colors.err,
            stderr,
        );
    }
}

/// Run `config set <key> <value>`.
///
/// # Errors
///
/// `usage` for an unknown key, a wrong number of values or a value the key does not accept;
/// `config_unsafe` for a file `tyr` must not rewrite; `config_invalid`; `internal`.
pub fn config_set(
    globals: Globals,
    name: &str,
    values: &[String],
    stdout: &mut impl Write,
    stderr: &mut impl Write,
) -> Result<(), CliError> {
    let target = known(name)?;
    let key = target.key;
    if !key.is_list() && values.len() != 1 {
        return Err(usage::config_value_count(key));
    }
    if !key.accepts_values(values) {
        return Err(usage::invalid_config_value(key));
    }
    let full_name = target.name();
    tyr_config::set_values(&path()?, target, values).map_err(from_config_write_error)?;
    if let Some(variable) = key
        .env_var()
        .filter(|name| std::env::var_os(name).is_some())
    {
        warn(
            &format!("{variable} is set and overrides the configuration file"),
            globals.selected(),
            globals.json,
            globals.colors.err,
            stderr,
        );
    }
    warn_restart(key, globals, stderr);
    let written = if key.is_list() {
        Value::List(values.to_vec())
    } else if key.is_bool() {
        Value::Bool(values.first().is_some_and(|value| value == "true"))
    } else {
        Value::Text(match values {
            [only] => only.clone(),
            _ => String::new(),
        })
    };
    ConfigSet::new(&full_name, &written)
        .write(globals.json, globals.colors.out, stdout)
        .map_err(|error| write_failed(&error))
}

/// Run `config unset <key>`.
///
/// # Errors
///
/// As [`config_set`] for the key and the file.
pub fn config_unset(
    globals: Globals,
    name: &str,
    stdout: &mut impl Write,
    stderr: &mut impl Write,
) -> Result<(), CliError> {
    let target = known(name)?;
    let key = target.key;
    let full_name = target.name();
    tyr_config::unset(&path()?, target).map_err(from_config_write_error)?;
    warn_restart(key, globals, stderr);
    ConfigUnset::new(&full_name)
        .write(globals.json, globals.colors.out, stdout)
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
