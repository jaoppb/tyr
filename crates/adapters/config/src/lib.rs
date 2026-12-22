//! `tyr-config`: the user-edited configuration file of `docs/architecture/cli-surface.md`
//! section 13.
//!
//! Reading follows symbolic links and checks the target (`TM-DISK-10`); writing refuses them and
//! is atomic (`TM-DISK-6`). The path and the values are PRIVATE: errors carry neither, and the
//! path is logged at debug level only (`TM-LEAK-2`). The environment is read by the caller, which
//! passes what it needs: this crate reads none.

mod check;
mod keys;

use std::collections::BTreeMap;
use std::ffi::OsStr;
use std::fs::File;
use std::io::{Read, Write};
use std::os::fd::OwnedFd;
use std::path::{Path, PathBuf};

use rustix::fs::{AtFlags, FileType, Mode, OFlags, RawMode};
use rustix::io::Errno;
use toml_edit::{DocumentMut, Item};

pub use check::{EntryKind, holder_readable, readable, writable};
pub use keys::{ALL as KEYS, BOOLS, Key, LOG_LEVELS, MAX_ARGS, URI_MATCHES};

/// The most the file may hold.
pub const MAX_FILE_LEN: usize = 64 * 1024;

const FILE: &str = "config.toml";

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
}

/// The path of the file for the given `XDG_CONFIG_HOME` and `HOME`, or `None` when neither is
/// usable. An empty or relative value counts as unset.
#[must_use]
pub fn resolve_path(xdg_config_home: Option<&OsStr>, home: Option<&OsStr>) -> Option<PathBuf> {
    let usable = |value: Option<&OsStr>| {
        value
            .filter(|v| !v.is_empty() && Path::new(v).is_absolute())
            .map(PathBuf::from)
    };
    usable(xdg_config_home)
        .map(|base| base.join("tyr").join(FILE))
        .or_else(|| usable(home).map(|base| base.join(".config").join("tyr").join(FILE)))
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
        if let Some(value) = env.filter(|value| key.accepts(value)) {
            return Effective {
                key,
                value: Value::Text(value.to_owned()),
                source: Source::Env,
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

fn user() -> u32 {
    rustix::process::geteuid().as_raw()
}

const fn kind_of(mode: rustix::fs::RawMode) -> EntryKind {
    match FileType::from_raw_mode(mode) {
        FileType::Directory => EntryKind::Directory,
        FileType::RegularFile => EntryKind::File,
        _ => EntryKind::Other,
    }
}

/// Open the directory of `path` (following symbolic links), or `None` when it is absent.
fn open_dir(dir: &Path, follow: bool) -> Result<Option<OwnedFd>, ConfigError> {
    let mut flags = OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC;
    if !follow {
        flags |= OFlags::NOFOLLOW;
    }
    match rustix::fs::open(dir, flags, Mode::empty()) {
        Ok(fd) => Ok(Some(fd)),
        Err(Errno::NOENT) => Ok(None),
        Err(Errno::LOOP | Errno::NOTDIR) if !follow => Err(ConfigError::Unsafe),
        // Not a directory after following, or a loop of links: not usable as the file's place.
        Err(Errno::NOTDIR | Errno::LOOP) => Err(ConfigError::Unsafe),
        Err(Errno::ACCESS) => Err(ConfigError::Invalid),
        Err(_) => Err(ConfigError::Io),
    }
}

fn parent_of(path: &Path) -> Result<&Path, ConfigError> {
    path.parent().ok_or(ConfigError::Invalid)
}

fn read_bytes(fd: OwnedFd, size: u64) -> Result<Vec<u8>, ConfigError> {
    if size > MAX_FILE_LEN as u64 {
        return Err(ConfigError::Invalid);
    }
    let mut buffer = Vec::new();
    File::from(fd)
        .take(MAX_FILE_LEN as u64 + 1)
        .read_to_end(&mut buffer)
        .map_err(|_| ConfigError::Invalid)?;
    if buffer.len() > MAX_FILE_LEN {
        return Err(ConfigError::Invalid);
    }
    Ok(buffer)
}

/// Read and parse the file at `path` under the rule `TM-DISK-10`.
///
/// # Errors
///
/// [`ConfigError::Unsafe`] when the directory or the file fails the rule; [`ConfigError::Invalid`]
/// when the file is not valid; [`ConfigError::Io`] for another I/O failure. An absent directory
/// or file is not an error: it is an empty [`Loaded`].
pub fn load(path: &Path) -> Result<Loaded, ConfigError> {
    Ok(read_document(path)?.map_or_else(Loaded::default, |(_, loaded)| loaded))
}

/// The directory that holds `resolved` must pass [`holder_readable`] (`TM-DISK-10`).
fn holder_safe(resolved: &Path) -> Result<(), ConfigError> {
    let holder = resolved.parent().ok_or(ConfigError::Unsafe)?;
    let fd = open_dir(holder, true)?.ok_or(ConfigError::Unsafe)?;
    let stat = rustix::fs::fstat(&fd).map_err(|_| ConfigError::Io)?;
    if holder_readable(kind_of(stat.st_mode), stat.st_uid, stat.st_mode, user()) {
        Ok(())
    } else {
        tracing::debug!("the directory of a link target is unsafe");
        Err(ConfigError::Unsafe)
    }
}

/// Whether `path` itself is a symbolic link.
fn is_link(path: &Path) -> bool {
    rustix::fs::lstat(path)
        .is_ok_and(|stat| FileType::from_raw_mode(stat.st_mode) == FileType::Symlink)
}

fn read_document(path: &Path) -> Result<Option<(DocumentMut, Loaded)>, ConfigError> {
    let dir_path = parent_of(path)?;
    let Some(dir) = open_dir(dir_path, true)? else {
        return Ok(None);
    };
    if is_link(dir_path) {
        // A short blocking call in a blocking CLI adapter.
        // arch-lint: allow(no-sync-io) reason="blocking CLI adapter"
        holder_safe(&std::fs::canonicalize(dir_path).map_err(|_| ConfigError::Io)?)?;
    }
    let stat = rustix::fs::fstat(&dir).map_err(|_| ConfigError::Io)?;
    if !readable(
        kind_of(stat.st_mode),
        EntryKind::Directory,
        stat.st_uid,
        stat.st_mode,
        user(),
    ) {
        tracing::debug!("the configuration directory is unsafe");
        return Err(ConfigError::Unsafe);
    }
    let name = path.file_name().ok_or(ConfigError::Invalid)?;
    let fd = match rustix::fs::openat(&dir, name, OFlags::RDONLY | OFlags::CLOEXEC, Mode::empty()) {
        Ok(fd) => fd,
        Err(Errno::NOENT) => return Ok(None),
        Err(Errno::ACCESS) => return Err(ConfigError::Invalid),
        Err(_) => return Err(ConfigError::Io),
    };
    if is_link(path) {
        // arch-lint: allow(no-sync-io) reason="blocking CLI adapter"
        holder_safe(&std::fs::canonicalize(path).map_err(|_| ConfigError::Io)?)?;
    }
    let stat = rustix::fs::fstat(&fd).map_err(|_| ConfigError::Io)?;
    if !readable(
        kind_of(stat.st_mode),
        EntryKind::File,
        stat.st_uid,
        stat.st_mode,
        user(),
    ) {
        tracing::debug!("the configuration file is unsafe");
        return Err(ConfigError::Unsafe);
    }
    let bytes = read_bytes(fd, stat.st_size.unsigned_abs())?;
    let text = String::from_utf8(bytes).map_err(|_| ConfigError::Invalid)?;
    parse(&text).map(Some)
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

fn parse(text: &str) -> Result<(DocumentMut, Loaded), ConfigError> {
    let document: DocumentMut = text.parse().map_err(|_| ConfigError::Invalid)?;
    let mut loaded = Loaded {
        exists: true,
        ..Loaded::default()
    };
    for (table_name, item) in document.as_table() {
        if !keys::is_known_table(table_name) {
            loaded.unknown.push(table_name.to_owned());
            continue;
        }
        let table = item.as_table_like().ok_or(ConfigError::Invalid)?;
        for (name, entry) in table.iter() {
            let known = KEYS
                .into_iter()
                .find(|key| key.path() == (table_name, name));
            let Some(key) = known else {
                loaded.unknown.push(format!("{table_name}.{name}"));
                continue;
            };
            let value = read_value(key, entry)?;
            let values = match &value {
                Value::Text(text) => vec![text.clone()],
                Value::Bool(value) => vec![value.to_string()],
                Value::List(items) => items.clone(),
            };
            if !key.accepts_values(&values) {
                return Err(ConfigError::Invalid);
            }
            loaded.values.insert(key, value);
        }
    }
    Ok((document, loaded))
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
    Set(Key, &'a [String]),
    Unset(Key),
}

fn apply(document: &mut DocumentMut, edit: &Edit<'_>) {
    match edit {
        Edit::Set(key, values) => {
            let (table_name, name) = key.path();
            let item = document.entry(table_name).or_insert_with(toml_edit::table);
            if let Some(table) = item.as_table_like_mut() {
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
        Edit::Unset(key) => {
            let (table_name, name) = key.path();
            if let Some(table) = document
                .get_mut(table_name)
                .and_then(Item::as_table_like_mut)
            {
                table.remove(name);
            }
        }
    }
}

/// Write `key = value` to the file at `path`.
///
/// # Errors
///
/// [`ConfigError::Unsafe`] when the directory or the file is a symbolic link, is not owned by the
/// user or has a group or other write bit; [`ConfigError::Invalid`] when the file exists and is
/// not valid (it is never rewritten); [`ConfigError::Io`] for another failure, with the old file
/// untouched. The caller validates `value` against [`Key::accepts`].
pub fn set(path: &Path, key: Key, value: &str) -> Result<(), ConfigError> {
    write(path, &Edit::Set(key, &[value.to_owned()]))
}

/// Write `key = values` to the file at `path`: one string for a scalar key, an array for
/// `pinentry.args`.
///
/// # Errors
///
/// As [`set`]. The caller validates `values` against [`Key::accepts_values`].
pub fn set_values(path: &Path, key: Key, values: &[String]) -> Result<(), ConfigError> {
    write(path, &Edit::Set(key, values))
}

/// Remove `key` from the file at `path`. Nothing is written, and it succeeds, when the file is
/// absent or does not set the key.
///
/// # Errors
///
/// As [`set`].
pub fn unset(path: &Path, key: Key) -> Result<(), ConfigError> {
    // The read rule first: an invalid file is reported, and an absent key writes nothing.
    match read_document(path)? {
        Some((_, loaded)) if loaded.values.contains_key(&key) => {}
        _ => return Ok(()),
    }
    write(path, &Edit::Unset(key))
}

fn write(path: &Path, edit: &Edit<'_>) -> Result<(), ConfigError> {
    let dir = open_dir_for_write(parent_of(path)?)?;
    let name = path.file_name().ok_or(ConfigError::Invalid)?;
    let existing = open_existing(&dir, name)?;
    let (mut document, mode) = match existing {
        Some((fd, mode)) => {
            let size = rustix::fs::fstat(&fd).map_err(|_| ConfigError::Io)?.st_size;
            let bytes = read_bytes(fd, size.unsigned_abs())?;
            let text = String::from_utf8(bytes).map_err(|_| ConfigError::Invalid)?;
            (parse(&text)?.0, mode)
        }
        None => (DocumentMut::new(), 0o600),
    };
    apply(&mut document, edit);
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
