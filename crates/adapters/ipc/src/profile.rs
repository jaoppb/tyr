//! The name of a profile, and the variable that selects one (`ipc-contract.md` section 6.1).
//! Every client reads the selection the same way, so that none opens another account in place
//! of the one that was meant.

use std::ffi::OsStr;
use std::fmt;

use crate::is_profile_name;

/// The variable that selects the profile a client acts on.
pub const PROFILE_VARIABLE: &str = "TYR_PROFILE";

/// The profile that no selection means.
pub const DEFAULT_PROFILE: &str = "default";

/// The name of a profile: text that [`is_profile_name`] accepts.
#[derive(Clone, PartialEq, Eq, Hash, PartialOrd, Ord, Debug)]
pub struct ProfileName(String);

/// A text that is no profile name. It is not kept: what was typed is never echoed.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct NotAProfileName;

impl ProfileName {
    /// The profile `name` names.
    ///
    /// # Errors
    ///
    /// [`NotAProfileName`].
    pub fn new(name: &str) -> Result<Self, NotAProfileName> {
        if is_profile_name(name) {
            Ok(Self(name.to_owned()))
        } else {
            Err(NotAProfileName)
        }
    }

    /// The profile the value of [`PROFILE_VARIABLE`] selects: none when it is unset or empty,
    /// which means [`DEFAULT_PROFILE`].
    ///
    /// # Errors
    ///
    /// [`NotAProfileName`], also for a value that is not text.
    pub fn from_variable(value: Option<&OsStr>) -> Result<Option<Self>, NotAProfileName> {
        value
            .filter(|value| !value.is_empty())
            .map(|value| value.to_str().ok_or(NotAProfileName).and_then(Self::new))
            .transpose()
    }

    /// The name, as a request carries it.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// The name, owned.
    #[must_use]
    pub fn into_string(self) -> String {
        self.0
    }

    /// Whether this names [`DEFAULT_PROFILE`], which a request also means by naming none.
    #[must_use]
    pub fn is_default(&self) -> bool {
        self.0 == DEFAULT_PROFILE
    }
}

impl fmt::Display for ProfileName {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_name_is_kept_only_when_it_is_a_profile_name() {
        assert_eq!(
            ProfileName::new("work").map(ProfileName::into_string),
            Ok("work".to_owned())
        );
        for refused in ["", "Work", "-work", "a b", &"a".repeat(33)] {
            assert_eq!(ProfileName::new(refused), Err(NotAProfileName), "{refused}");
        }
    }

    #[test]
    fn the_variable_selects_nothing_when_unset_or_empty_and_a_bad_value_selects_no_profile() {
        let of = |value: &str| ProfileName::from_variable(Some(OsStr::new(value)));
        assert_eq!(ProfileName::from_variable(None), Ok(None));
        assert_eq!(of(""), Ok(None));
        assert_eq!(
            of("work").map(|name| name.map(ProfileName::into_string)),
            Ok(Some("work".to_owned()))
        );
        assert_eq!(of("Work"), Err(NotAProfileName));
    }

    #[cfg(unix)]
    #[test]
    fn a_value_that_is_not_text_selects_no_profile() {
        use std::os::unix::ffi::OsStrExt;
        let value = OsStr::from_bytes(&[b'w', 0xff]);
        assert_eq!(
            ProfileName::from_variable(Some(value)),
            Err(NotAProfileName)
        );
    }

    #[test]
    fn only_the_default_name_means_what_no_name_means() {
        assert_eq!(
            ProfileName::new("default").map(|name| name.is_default()),
            Ok(true)
        );
        assert_eq!(
            ProfileName::new("work").map(|name| name.is_default()),
            Ok(false)
        );
    }
}
