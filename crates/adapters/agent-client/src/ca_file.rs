//! The path of a CA file, as a `sign-in` carries it (`ipc-contract.md` section 6.7): text, and
//! absolute, because the agent reads the file from its own directory.

use std::path::Path;

/// A path that cannot name a CA file in a request. The path is not kept (`TM-LEAK-2`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NotACaFilePath;

/// `path` as a `sign-in` carries it: made absolute against the directory of the client, without
/// reading the file. Whether it is a PEM file with a certificate is for the agent to say.
///
/// # Errors
///
/// [`NotACaFilePath`] for an empty path, one that is not text, or a relative one where the
/// client has no directory.
pub fn ca_file_path(path: &Path) -> Result<String, NotACaFilePath> {
    std::path::absolute(path)
        .map_err(|_| NotACaFilePath)?
        .into_os_string()
        .into_string()
        .map_err(|_| NotACaFilePath)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_absolute_path_crosses_as_it_is() {
        assert_eq!(
            ca_file_path(Path::new("/etc/example/ca.pem")),
            Ok("/etc/example/ca.pem".to_owned())
        );
    }

    #[test]
    fn a_relative_path_is_made_absolute_against_the_directory_of_the_client() {
        let path = ca_file_path(Path::new("ca.pem"));
        assert!(path.is_ok_and(|path| Path::new(&path).is_absolute() && path.ends_with("/ca.pem")));
    }

    #[test]
    fn an_empty_path_names_no_file() {
        assert_eq!(ca_file_path(Path::new("")), Err(NotACaFilePath));
    }

    #[cfg(unix)]
    #[test]
    fn a_path_that_is_not_text_cannot_cross() {
        use std::ffi::OsStr;
        use std::os::unix::ffi::OsStrExt;
        let path = Path::new(OsStr::from_bytes(b"/tmp/\xff.pem"));
        assert_eq!(ca_file_path(path), Err(NotACaFilePath));
    }
}
