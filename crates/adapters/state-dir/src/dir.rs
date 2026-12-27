//! The levels of the state directory: the location rule, and the directories opened and created
//! without following a symbolic link, each one checked (`local-state.md` sections 2 and 5).

use std::ffi::{CString, OsStr};
use std::os::fd::{AsFd, OwnedFd};
use std::path::{Path, PathBuf};

use rustix::fs::{AtFlags, Dir, FileType, Mode, OFlags};
use rustix::io::Errno;

use crate::{Error, check_entry, kind_of};

/// The file of the account.
pub const ACCOUNT: &str = "account.json";
/// The file of the session.
pub const SESSION: &str = "session.json";
/// The file of the vault.
pub const VAULT: &str = "vault.json";

/// The directory of the named profiles, in the state directory.
pub const PROFILES: &str = "profiles";
/// The profile whose files are in the state directory itself.
pub const DEFAULT_PROFILE: &str = "default";

/// The state directory rule of `local-state.md` section 2, as a pure function.
///
/// Returns the directory for the given `XDG_STATE_HOME` and `HOME`, or `None` when neither is
/// usable. An empty or relative value counts as unset.
#[must_use]
pub fn resolve_state_dir(xdg_state_home: Option<&OsStr>, home: Option<&OsStr>) -> Option<PathBuf> {
    let usable = |value: Option<&OsStr>| {
        value
            .filter(|v| !v.is_empty() && Path::new(v).is_absolute())
            .map(PathBuf::from)
    };
    usable(xdg_state_home)
        .map(|base| base.join("tyr"))
        .or_else(|| usable(home).map(|base| base.join(".local").join("state").join("tyr")))
}

/// The state directory itself.
#[derive(Debug, Clone)]
pub struct StateRoot {
    path: PathBuf,
}

impl StateRoot {
    /// A state directory at `path`, which is the directory itself.
    #[must_use]
    pub const fn at(path: PathBuf) -> Self {
        Self { path }
    }

    /// The directory the environment names.
    ///
    /// # Errors
    ///
    /// [`Error::Unreadable`] when neither `XDG_STATE_HOME` nor `HOME` is usable.
    pub fn from_env() -> Result<Self, Error> {
        resolve_state_dir(
            std::env::var_os("XDG_STATE_HOME").as_deref(),
            std::env::var_os("HOME").as_deref(),
        )
        .map(Self::at)
        .ok_or(Error::Unreadable)
    }

    /// Open the directory of the named profile `profiles/<name>`, or the state directory itself
    /// for `None`, checking each level. `None` when one is absent. The caller checks that the name
    /// follows the rule of a profile name.
    ///
    /// # Errors
    ///
    /// [`Error`] when a level is unsafe or cannot be opened.
    pub fn open_dir(&self, profile: Option<&str>) -> Result<Option<OwnedFd>, Error> {
        let Some(root) = self.open_root()? else {
            return Ok(None);
        };
        let Some(name) = profile else {
            return Ok(Some(root));
        };
        let Some(profiles) = open_below(&root, PROFILES)? else {
            return Ok(None);
        };
        open_below(&profiles, name)
    }

    /// [`StateRoot::open_dir`], creating each level with `0700` when it is absent.
    ///
    /// # Errors
    ///
    /// [`Error`] when a level is unsafe or cannot be created.
    pub fn open_or_create_dir(&self, profile: Option<&str>) -> Result<OwnedFd, Error> {
        let root = self.open_or_create_root()?;
        let Some(name) = profile else {
            return Ok(root);
        };
        let profiles = create_below(&root, PROFILES)?;
        create_below(&profiles, name)
    }

    /// Whether `account.json` of the profile `profiles/<name>` exists, as any kind of entry.
    /// Nothing is opened for reading.
    ///
    /// # Errors
    ///
    /// [`Error`] when a level is unsafe or the file cannot be looked for.
    pub fn account_exists(&self, name: &str) -> Result<bool, Error> {
        self.open_dir(Some(name))?
            .map_or(Ok(false), |dir| exists(&dir, ACCOUNT))
    }

    /// Remove the temporary files that a killed process left in the directory of the profile
    /// (`local-state.md` section 8.1). The caller owns the directory. A missing one holds none.
    ///
    /// # Errors
    ///
    /// [`Error`] when the directory is unsafe or a file cannot be removed.
    pub fn sweep(&self, profile: Option<&str>) -> Result<(), Error> {
        let Some(dir) = self.open_dir(profile)? else {
            return Ok(());
        };
        let prefixes = [ACCOUNT, SESSION, VAULT].map(|name| format!(".{name}.tmp."));
        let leftovers: Vec<CString> = Dir::read_from(dir.as_fd())
            .map_err(|_| Error::Io)?
            .filter_map(Result::ok)
            .map(|entry| entry.file_name().to_owned())
            .filter(|entry| {
                prefixes
                    .iter()
                    .any(|prefix| entry.to_bytes().starts_with(prefix.as_bytes()))
            })
            .collect();
        for name in leftovers {
            match rustix::fs::unlinkat(&dir, name.as_c_str(), AtFlags::empty()) {
                Ok(()) | Err(Errno::NOENT) => {}
                Err(_) => return Err(Error::Io),
            }
        }
        Ok(())
    }

    /// The names of the directories in `profiles`, sorted. Whether a name is a profile's is for the
    /// caller to say; an entry that is not a directory is left out, and nothing is ever removed.
    ///
    /// # Errors
    ///
    /// [`Error`] when the state directory or `profiles` is unsafe or cannot be read.
    pub fn profile_names(&self) -> Result<Vec<String>, Error> {
        let Some(root) = self.open_root()? else {
            return Ok(Vec::new());
        };
        let Some(profiles) = open_below(&root, PROFILES)? else {
            return Ok(Vec::new());
        };
        let mut names = Vec::new();
        for entry in Dir::read_from(profiles.as_fd()).map_err(|_| Error::Io)? {
            let entry = entry.map_err(|_| Error::Io)?;
            let Ok(name) = entry.file_name().to_str() else {
                continue;
            };
            if name == "." || name == ".." {
                continue;
            }
            // The entry's type is asked of the file system, without following a link.
            let stat = match rustix::fs::statat(&profiles, name, AtFlags::SYMLINK_NOFOLLOW) {
                Ok(stat) => stat,
                Err(Errno::NOENT) => continue,
                Err(_) => return Err(Error::Io),
            };
            if FileType::from_raw_mode(stat.st_mode) == FileType::Directory {
                names.push(name.to_owned());
            }
        }
        names.sort_unstable();
        Ok(names)
    }

    /// Open the state directory without following a symbolic link and check it. `None` when
    /// absent.
    pub(crate) fn open_root(&self) -> Result<Option<OwnedFd>, Error> {
        let flags = OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC;
        let fd = match rustix::fs::open(&self.path, flags, Mode::empty()) {
            Ok(fd) => fd,
            Err(Errno::NOENT) => return Ok(None),
            Err(Errno::LOOP | Errno::NOTDIR) => {
                tracing::debug!(path = %self.path.display(), "the state directory is not a real directory");
                return Err(Error::Unsafe);
            }
            Err(error) => {
                tracing::debug!(path = %self.path.display(), %error, "cannot open the state directory");
                return Err(Error::Io);
            }
        };
        check_directory(&fd).inspect_err(|_| {
            tracing::debug!(path = %self.path.display(), "the state directory is unsafe");
        })?;
        Ok(Some(fd))
    }

    /// Open the state directory, creating its last level with `0700` when it is absent.
    pub(crate) fn open_or_create_root(&self) -> Result<OwnedFd, Error> {
        if let Some(fd) = self.open_root()? {
            return Ok(fd);
        }
        if let Some(parent) = self.path.parent() {
            make_parents(parent)?;
        }
        match rustix::fs::mkdir(&self.path, Mode::from_raw_mode(0o700)) {
            // The umask can only clear bits; make the mode of the directory we created exactly
            // 0700 whatever it was. An existing directory is never repaired.
            Ok(()) => {
                rustix::fs::chmod(&self.path, Mode::from_raw_mode(0o700)).map_err(|_| Error::Io)?;
            }
            Err(Errno::EXIST) => {}
            Err(_) => return Err(Error::Io),
        }
        self.open_root()?.ok_or(Error::Io)
    }
}

fn check_directory(fd: &OwnedFd) -> Result<(), Error> {
    let stat = rustix::fs::fstat(fd).map_err(|_| Error::Io)?;
    check_entry(
        kind_of(stat.st_mode),
        stat.st_uid,
        stat.st_mode,
        rustix::process::geteuid().as_raw(),
    )
}

/// Whether `dir` has an entry `name`, a symbolic link included.
pub fn exists(dir: &OwnedFd, name: &str) -> Result<bool, Error> {
    match rustix::fs::statat(dir, name, AtFlags::SYMLINK_NOFOLLOW) {
        Ok(_) => Ok(true),
        Err(Errno::NOENT) => Ok(false),
        Err(_) => Err(Error::Io),
    }
}

/// Open the directory `name` of `parent` without following a symbolic link and check it. `None`
/// when absent.
pub fn open_below(parent: &OwnedFd, name: &str) -> Result<Option<OwnedFd>, Error> {
    let flags = OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC;
    let fd = match rustix::fs::openat(parent, name, flags, Mode::empty()) {
        Ok(fd) => fd,
        Err(Errno::NOENT) => return Ok(None),
        Err(Errno::LOOP | Errno::NOTDIR) => {
            tracing::debug!(entry = name, "a profile directory is not a real directory");
            return Err(Error::Unsafe);
        }
        Err(_) => return Err(Error::Io),
    };
    check_directory(&fd)
        .inspect_err(|_| tracing::debug!(entry = name, "a profile directory is unsafe"))?;
    Ok(Some(fd))
}

/// [`open_below`], after creating the directory with `0700` when it is absent.
pub fn create_below(parent: &OwnedFd, name: &str) -> Result<OwnedFd, Error> {
    match rustix::fs::mkdirat(parent, name, Mode::from_raw_mode(0o700)) {
        // As for the state directory: exactly 0700 whatever the umask, and only when created.
        Ok(()) => rustix::fs::chmodat(parent, name, Mode::from_raw_mode(0o700), AtFlags::empty())
            .map_err(|_| Error::Io)?,
        Err(Errno::EXIST) => {}
        Err(_) => return Err(Error::Io),
    }
    open_below(parent, name)?.ok_or(Error::Io)
}

/// Create `path` and its missing ancestors with the default mode (the umask applies).
fn make_parents(path: &Path) -> Result<(), Error> {
    let mut chain: Vec<&Path> = path
        .ancestors()
        .filter(|ancestor| !ancestor.as_os_str().is_empty())
        .collect();
    chain.reverse();
    for directory in chain {
        match rustix::fs::mkdir(directory, Mode::from_raw_mode(0o777)) {
            Ok(()) | Err(Errno::EXIST) => {}
            Err(_) => return Err(Error::Io),
        }
    }
    Ok(())
}
