//! `tyr-config`: the user-edited configuration file of `docs/architecture/cli-surface.md`
//! section 13.
//!
//! Reading follows symbolic links and checks the target (`TM-DISK-10`); writing refuses them and
//! is atomic (`TM-DISK-6`). The path and the values are PRIVATE: errors carry neither, and the
//! path is logged at debug level only (`TM-LEAK-2`). The environment is read by the caller, which
//! passes what it needs: this crate reads none.

mod keys;

use std::collections::BTreeMap;
use std::ffi::OsStr;
use std::fs::File;
use std::io::Write;
use std::os::fd::OwnedFd;
use std::path::{Path, PathBuf};

use rustix::fs::{AtFlags, Mode, OFlags, RawMode};
use rustix::io::Errno;
use toml_edit::{DocumentMut, InlineTable, Item, Table, TableLike};
use tyr_config_file::agent::{self, TableError};
use tyr_config_file::file::{self, FileError, kind_of, open_dir, parent_of, read_bytes, user};

pub use keys::{ALL as KEYS, BOOLS, Key, LOG_LEVELS, MAX_ARGS, Target, URI_MATCHES};
pub use tyr_config_file::agent::{AgentKey, MAX_PROFILE_TABLES, is_profile_name};
pub use tyr_config_file::file::{
    EntryKind, MAX_FILE_LEN, holder_readable, readable, resolve_path, writable,
};

/// Why the configuration could not be used. No variant carries a path or a value.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum ConfigError {
    /// Ownership, permissions or the kind of an entry fail `TM-DISK-10`, or a write was refused.
    #[error("the configuration file or its directory is unsafe")]
    Unsafe,
    /// The file is not valid, or no location is usable.
    #[error("the configuration file is not valid")]
    Invalid,
    /// An I/O failure other than the above.
    #[error("the configuration file could not be read or written")]
    Io,
    /// The write would leave this `retry.min` above its `retry.max`; the file is as it was.
    #[error("a retry minimum would be above its maximum")]
    RetryOrder(AgentKey),
    /// The write would give a ninth profile an `agent` table; the file is as it was.
    #[error("too many profiles would have an agent table")]
    TooManyProfiles,
}

impl From<FileError> for ConfigError {
    fn from(error: FileError) -> Self {
        match error {
            FileError::Unsafe => Self::Unsafe,
            FileError::Invalid => Self::Invalid,
            FileError::Io => Self::Io,
        }
    }
}

/// The path the environment names.
///
/// # Errors
///
/// [`ConfigError::Invalid`] when neither `XDG_CONFIG_HOME` nor `HOME` is usable.
pub fn path_from_env() -> Result<PathBuf, ConfigError> {
    resolve_path(
        std::env::var_os("XDG_CONFIG_HOME").as_deref(),
        std::env::var_os("HOME").as_deref(),
    )
    .ok_or(ConfigError::Invalid)
}

/// The value of a key: a string, a boolean, or an array of strings.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Value {
    /// A string.
    Text(String),
    /// A boolean.
    Bool(bool),
    /// An array of strings.
    List(Vec<String>),
}

impl Value {
    /// The string, when it is one.
    #[must_use]
    pub fn as_text(&self) -> Option<&str> {
        match self {
            Self::Text(text) => Some(text),
            Self::Bool(_) | Self::List(_) => None,
        }
    }

    /// The items, when it is an array.
    #[must_use]
    pub fn as_list(&self) -> Option<&[String]> {
        match self {
            Self::Text(_) | Self::Bool(_) => None,
            Self::List(items) => Some(items),
        }
    }

    /// The boolean, when it is one.
    #[must_use]
    pub const fn as_bool(&self) -> Option<bool> {
        match self {
            Self::Bool(value) => Some(*value),
            Self::Text(_) | Self::List(_) => None,
        }
    }

    /// The human form: a string as it is, an array space-joined.
    #[must_use]
    pub fn display(&self) -> String {
        match self {
            Self::Text(text) => text.clone(),
            Self::Bool(value) => value.to_string(),
            Self::List(items) => items.join(" "),
        }
    }
}

impl PartialEq<str> for Value {
    fn eq(&self, other: &str) -> bool {
        self.as_text() == Some(other)
    }
}

impl PartialEq<&str> for Value {
    fn eq(&self, other: &&str) -> bool {
        self.as_text() == Some(*other)
    }
}

/// What the file holds.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Loaded {
    /// The known keys the file sets.
    pub values: BTreeMap<Key, Value>,
    /// The keys the tables of each profile set.
    pub profiles: BTreeMap<String, BTreeMap<Key, Value>>,
    /// The unknown keys, dotted; for an unknown table, the table name.
    pub unknown: Vec<String>,
    /// Whether the file exists.
    pub exists: bool,
}

/// Where an effective value comes from.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Source {
    /// The built-in default.
    Default,
    /// The file.
    File,
    /// The table of the selected profile.
    Profile,
    /// The environment variable.
    Env,
}

impl Source {
    /// The word of the `--json` documents.
    #[must_use]
    pub const fn word(self) -> &'static str {
        match self {
            Self::Default => "default",
            Self::File => "file",
            Self::Profile => "profile",
            Self::Env => "env",
        }
    }
}

/// A key with the value `tyr` uses.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Effective {
    /// The key.
    pub key: Key,
    /// The value in use.
    pub value: Value,
    /// Where it comes from.
    pub source: Source,
}

impl Loaded {
    /// The effective value of `key`: the environment (when `env` is a value the key accepts),
    /// then the file, then the default.
    #[must_use]
    pub fn effective(&self, key: Key, env: Option<&str>) -> Effective {
        self.effective_for(None, key, env)
    }

    /// [`Loaded::effective`] for a profile: the environment, then the table of the profile, then
    /// the file's own table, then the default.
    #[must_use]
    pub fn effective_for(&self, profile: Option<&str>, key: Key, env: Option<&str>) -> Effective {
        if let Some(value) = env.filter(|value| key.accepts(value)) {
            return Effective {
                key,
                value: Value::Text(value.to_owned()),
                source: Source::Env,
            };
        }
        if let Some(value) = profile
            .and_then(|name| self.profiles.get(name))
            .and_then(|own| own.get(&key))
        {
            return Effective {
                key,
                value: value.clone(),
                source: Source::Profile,
            };
        }
        self.values.get(&key).map_or_else(
            || Effective {
                key,
                value: key.default_value(),
                source: Source::Default,
            },
            |value| Effective {
                key,
                value: value.clone(),
                source: Source::File,
            },
        )
    }
}

/// Read and parse the file at `path` under the rule `TM-DISK-10`.
///
/// # Errors
///
/// [`ConfigError::Unsafe`] when the directory or the file fails the rule; [`ConfigError::Invalid`]
/// when the file is not valid; [`ConfigError::Io`] for another I/O failure. An absent directory
/// or file is not an error: it is an empty [`Loaded`].
pub fn load(path: &Path) -> Result<Loaded, ConfigError> {
    file::read(path)?.map_or_else(|| Ok(Loaded::default()), |document| interpret(&document))
}

/// The value of `entry` in the shape `key` wants, or invalid.
fn read_value(key: Key, entry: &Item) -> Result<Value, ConfigError> {
    if key.is_list() {
        let array = entry.as_array().ok_or(ConfigError::Invalid)?;
        let mut items = Vec::new();
        for item in array {
            items.push(item.as_str().ok_or(ConfigError::Invalid)?.to_owned());
        }
        return Ok(Value::List(items));
    }
    if key.is_bool() {
        return Ok(Value::Bool(entry.as_bool().ok_or(ConfigError::Invalid)?));
    }
    Ok(Value::Text(
        entry.as_str().ok_or(ConfigError::Invalid)?.to_owned(),
    ))
}

fn agent_value(key: AgentKey, text: &str) -> Value {
    if key.is_bool() {
        Value::Bool(text == "true")
    } else {
        Value::Text(text.to_owned())
    }
}

/// One entry of the `cli` table of the file or of a profile, checked.
fn read_entry(key: Key, entry: &Item) -> Result<Value, ConfigError> {
    let value = read_value(key, entry)?;
    let values = match &value {
        Value::Text(text) => vec![text.clone()],
        Value::Bool(value) => vec![value.to_string()],
        Value::List(items) => items.clone(),
    };
    if key.accepts_values(&values) {
        Ok(value)
    } else {
        Err(ConfigError::Invalid)
    }
}

/// The `agent` and `cli` tables of every profile (13.9), over the file's `agent` table.
fn read_profiles(
    item: &Item,
    base: &agent::AgentTable,
    loaded: &mut Loaded,
) -> Result<(), ConfigError> {
    let tables = agent::read_profiles(item, base).map_err(table_error)?;
    for (name, table) in &tables.agent {
        let own = loaded.profiles.entry(name.clone()).or_default();
        own.extend(
            table
                .values
                .iter()
                .map(|(key, text)| (Key::Agent(*key), agent_value(*key, text))),
        );
    }
    loaded.unknown.extend(tables.unknown);
    // `read_profiles` checked the shape of `profile` and of each of its tables.
    let profiles = item.as_table_like().ok_or(ConfigError::Invalid)?;
    for (name, profile) in profiles.iter() {
        let profile = profile.as_table_like().ok_or(ConfigError::Invalid)?;
        let Some(cli) = profile.get("cli") else {
            continue;
        };
        let cli = cli.as_table_like().ok_or(ConfigError::Invalid)?;
        for (entry_name, entry) in cli.iter() {
            let known = KEYS
                .into_iter()
                .find(|key| key.per_profile() && key.path() == ["cli", entry_name]);
            let Some(key) = known else {
                loaded
                    .unknown
                    .push(format!("profile.{name}.cli.{entry_name}"));
                continue;
            };
            let value = read_entry(key, entry)?;
            loaded
                .profiles
                .entry(name.to_owned())
                .or_default()
                .insert(key, value);
        }
    }
    // A `pinentry` table of a profile is unknown, and `read_profiles` leaves it to the readers
    // that know it.
    for (name, profile) in profiles.iter() {
        if profile
            .as_table_like()
            .is_some_and(|profile| profile.contains_key("pinentry"))
        {
            loaded.unknown.push(format!("profile.{name}.pinentry"));
        }
    }
    Ok(())
}

const fn table_error(error: TableError) -> ConfigError {
    match error {
        TableError::Invalid => ConfigError::Invalid,
        TableError::TooManyProfiles => ConfigError::TooManyProfiles,
        TableError::RetryOrder(key) => ConfigError::RetryOrder(key),
    }
}

fn interpret(document: &DocumentMut) -> Result<Loaded, ConfigError> {
    let mut loaded = Loaded {
        exists: true,
        ..Loaded::default()
    };
    let mut base = agent::AgentTable::default();
    let mut profile = None;
    for (table_name, item) in document.as_table() {
        if table_name == "agent" {
            let table = agent::read_table(item).map_err(|_| ConfigError::Invalid)?;
            loaded.values.extend(
                table
                    .values
                    .iter()
                    .map(|(key, text)| (Key::Agent(*key), agent_value(*key, text))),
            );
            loaded.unknown.extend(table.unknown.iter().cloned());
            base = table;
            continue;
        }
        if table_name == "profile" {
            profile = Some(item);
            continue;
        }
        if !keys::is_known_table(table_name) {
            loaded.unknown.push(table_name.to_owned());
            continue;
        }
        let table = item.as_table_like().ok_or(ConfigError::Invalid)?;
        for (name, entry) in table.iter() {
            let known = KEYS
                .into_iter()
                .find(|key| key.path() == [table_name, name]);
            let Some(key) = known else {
                loaded.unknown.push(format!("{table_name}.{name}"));
                continue;
            };
            loaded.values.insert(key, read_entry(key, entry)?);
        }
    }
    if let Some(item) = profile {
        // A file that stops the agent is invalid for every reader (G1).
        read_profiles(item, &base, &mut loaded).map_err(|error| match error {
            ConfigError::RetryOrder(_) | ConfigError::TooManyProfiles => ConfigError::Invalid,
            other => other,
        })?;
    }
    Ok(loaded)
}

/// A directory the write rule accepts, created `0700` when absent.
fn open_dir_for_write(dir: &Path) -> Result<OwnedFd, ConfigError> {
    let fd = if let Some(fd) = open_dir(dir, false)? {
        fd
    } else {
        if let Some(parent) = dir.parent() {
            make_parents(parent)?;
        }
        match rustix::fs::mkdir(dir, Mode::from_raw_mode(0o700)) {
            // The umask can only clear bits; the directory we create is exactly 0700.
            Ok(()) => {
                rustix::fs::chmod(dir, Mode::from_raw_mode(0o700)).map_err(|_| ConfigError::Io)?;
            }
            Err(Errno::EXIST) => {}
            Err(_) => return Err(ConfigError::Io),
        }
        open_dir(dir, false)?.ok_or(ConfigError::Io)?
    };
    let stat = rustix::fs::fstat(&fd).map_err(|_| ConfigError::Io)?;
    if !writable(
        kind_of(stat.st_mode),
        EntryKind::Directory,
        stat.st_uid,
        stat.st_mode,
        user(),
    ) {
        return Err(ConfigError::Unsafe);
    }
    Ok(fd)
}

/// Create `dir` and the missing parents, each with the default mode.
fn make_parents(dir: &Path) -> Result<(), ConfigError> {
    match rustix::fs::mkdir(dir, Mode::from_raw_mode(0o777)) {
        Ok(()) | Err(Errno::EXIST) => Ok(()),
        Err(Errno::NOENT) => {
            if let Some(parent) = dir.parent() {
                make_parents(parent)?;
            }
            match rustix::fs::mkdir(dir, Mode::from_raw_mode(0o777)) {
                Ok(()) | Err(Errno::EXIST) => Ok(()),
                Err(_) => Err(ConfigError::Io),
            }
        }
        Err(_) => Err(ConfigError::Io),
    }
}

/// Whether anything, a dangling symbolic link included, is at `path`.
#[must_use]
pub fn exists(path: &Path) -> bool {
    rustix::fs::lstat(path).is_ok()
}

/// What `set` and `unset` do to the document.
enum Edit<'a> {
    Set(&'a Target, &'a [String]),
    Unset(&'a Target),
}

/// The table that holds the key at `parents`, creating the missing ones when `create`. A table
/// inside an inline table is inline too.
fn holder<'a>(
    document: &'a mut DocumentMut,
    parents: &[&str],
    create: bool,
) -> Option<&'a mut dyn TableLike> {
    let mut table: &'a mut dyn TableLike = document.as_table_mut();
    let mut inline = false;
    for name in parents {
        if create && !table.contains_key(name) {
            let new = if inline {
                Item::Value(InlineTable::new().into())
            } else {
                let mut new = Table::new();
                new.set_implicit(true);
                Item::Table(new)
            };
            table.insert(name, new);
        }
        let item = table.get_mut(name)?;
        inline = item.is_inline_table();
        table = item.as_table_like_mut()?;
    }
    Some(table)
}

fn apply(document: &mut DocumentMut, edit: &Edit<'_>) {
    match edit {
        Edit::Set(target, values) => {
            let key = target.key;
            let path = target.path();
            let Some((name, parents)) = path.split_last() else {
                return;
            };
            if let Some(table) = holder(document, parents, true) {
                // A replaced value keeps its key and the comments and spacing around both.
                let mut new = if key.is_list() {
                    values
                        .iter()
                        .map(String::as_str)
                        .collect::<toml_edit::Array>()
                        .into()
                } else if key.is_bool() {
                    toml_edit::Value::from(values.first().is_some_and(|value| value == "true"))
                } else {
                    toml_edit::Value::from(values.first().map_or("", String::as_str))
                };
                match table.get_mut(name).and_then(Item::as_value_mut) {
                    Some(old) => {
                        *new.decor_mut() = old.decor().clone();
                        *old = new;
                    }
                    None => {
                        table.insert(name, Item::Value(new));
                    }
                }
            }
        }
        Edit::Unset(target) => {
            if let Some((name, parents)) = target.path().split_last()
                && let Some(table) = holder(document, parents, false)
            {
                table.remove(name);
            }
        }
    }
}

/// An edit may not leave a `retry.min` above its `retry.max` in the base table or in any profile,
/// nor give a ninth profile an `agent` table.
fn check_edit(document: &DocumentMut) -> Result<(), ConfigError> {
    let base = document
        .as_table()
        .get("agent")
        .map(agent::read_table)
        .transpose()
        .map_err(table_error)?
        // No table is the table of the defaults.
        // arch-lint: allow(no-silent-result-drop)
        .unwrap_or_default();
    if let Some(item) = document.as_table().get("profile") {
        agent::read_profiles(item, &base).map_err(table_error)?;
    }
    Ok(())
}

/// Write `key = value` to the file at `path`.
///
/// # Errors
///
/// [`ConfigError::Unsafe`] when the directory or the file is a symbolic link, is not owned by the
/// user or has a group or other write bit; [`ConfigError::Invalid`] when the file exists and is
/// not valid (it is never rewritten); [`ConfigError::Io`] for another failure, with the old file
/// untouched. The caller validates `value` against [`Key::accepts`].
pub fn set(path: &Path, key: impl Into<Target>, value: &str) -> Result<(), ConfigError> {
    write(path, &Edit::Set(&key.into(), &[value.to_owned()]))
}

/// Write `key = values` to the file at `path`: one string for a scalar key, an array for
/// `pinentry.args`.
///
/// # Errors
///
/// As [`set`]. The caller validates `values` against [`Key::accepts_values`].
pub fn set_values(
    path: &Path,
    key: impl Into<Target>,
    values: &[String],
) -> Result<(), ConfigError> {
    write(path, &Edit::Set(&key.into(), values))
}

/// Remove `key` from the file at `path`. Nothing is written, and it succeeds, when the file is
/// absent or does not set the key.
///
/// # Errors
///
/// As [`set`].
pub fn unset(path: &Path, key: impl Into<Target>) -> Result<(), ConfigError> {
    let target = key.into();
    // The read rule first: an invalid file is reported, and an absent key writes nothing.
    let loaded = load(path)?;
    let set = match &target.profile {
        None => loaded.values.contains_key(&target.key),
        Some(name) => loaded
            .profiles
            .get(name)
            .is_some_and(|own| own.contains_key(&target.key)),
    };
    if !set {
        return Ok(());
    }
    write(path, &Edit::Unset(&target))
}

fn write(path: &Path, edit: &Edit<'_>) -> Result<(), ConfigError> {
    let dir = open_dir_for_write(parent_of(path)?)?;
    let name = path.file_name().ok_or(ConfigError::Invalid)?;
    let existing = open_existing(&dir, name)?;
    let (mut document, mode) = match existing {
        Some((fd, mode)) => {
            let size = rustix::fs::fstat(&fd).map_err(|_| ConfigError::Io)?.st_size;
            let bytes = read_bytes(fd, size.unsigned_abs())?;
            let document = file::parse(bytes)?;
            interpret(&document)?;
            (document, mode)
        }
        None => (DocumentMut::new(), 0o600),
    };
    apply(&mut document, edit);
    check_edit(&document)?;
    let temporary = format!(".{}.tmp.{}", name.to_string_lossy(), std::process::id());
    // A leftover of an earlier process with this id is ours to replace.
    match rustix::fs::unlinkat(&dir, &temporary, AtFlags::empty()) {
        Ok(()) | Err(Errno::NOENT) => {}
        Err(_) => return Err(ConfigError::Io),
    }
    let result =
        write_temporary(&dir, &temporary, mode, document.to_string().as_bytes()).and_then(|()| {
            rustix::fs::renameat(&dir, &temporary, &dir, name).map_err(|_| ConfigError::Io)
        });
    if result.is_err() {
        // Nothing more can be done when the removal fails too.
        // arch-lint: allow(no-silent-result-drop)
        rustix::fs::unlinkat(&dir, &temporary, AtFlags::empty()).ok();
        return result;
    }
    // Best effort: the rename is already done.
    // arch-lint: allow(no-silent-result-drop)
    rustix::fs::fsync(&dir).ok();
    Ok(())
}

/// The existing file and its permission bits, checked for writing; `None` when absent.
fn open_existing(dir: &OwnedFd, name: &OsStr) -> Result<Option<(OwnedFd, RawMode)>, ConfigError> {
    let flags = OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::CLOEXEC;
    let fd = match rustix::fs::openat(dir, name, flags, Mode::empty()) {
        Ok(fd) => fd,
        Err(Errno::NOENT) => return Ok(None),
        Err(Errno::LOOP) => return Err(ConfigError::Unsafe),
        Err(Errno::ACCESS) => return Err(ConfigError::Invalid),
        Err(_) => return Err(ConfigError::Io),
    };
    let stat = rustix::fs::fstat(&fd).map_err(|_| ConfigError::Io)?;
    if !writable(
        kind_of(stat.st_mode),
        EntryKind::File,
        stat.st_uid,
        stat.st_mode,
        user(),
    ) {
        return Err(ConfigError::Unsafe);
    }
    Ok(Some((fd, stat.st_mode & 0o7777)))
}

fn write_temporary(
    dir: &OwnedFd,
    name: &str,
    mode: RawMode,
    contents: &[u8],
) -> Result<(), ConfigError> {
    let fd = rustix::fs::openat(
        dir,
        name,
        OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::from_raw_mode(0o600),
    )
    .map_err(|_| ConfigError::Io)?;
    // The file we create keeps the mode of the one it replaces, whatever the umask.
    rustix::fs::fchmod(&fd, Mode::from_raw_mode(mode)).map_err(|_| ConfigError::Io)?;
    let mut file = File::from(fd);
    file.write_all(contents).map_err(|_| ConfigError::Io)?;
    file.sync_all().map_err(|_| ConfigError::Io)
}
