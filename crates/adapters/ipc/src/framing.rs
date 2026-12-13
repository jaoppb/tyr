//! Bounded line framing: NDJSON with a hard limit on the line length.

/// Maximum line length in bytes, newline included (`ipc-contract.md` section 4).
pub const MAX_LINE_BYTES: usize = 1_048_576;

/// What [`extend_line`] found in the bytes it was given.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Fragment {
    /// No newline yet; call again with more bytes.
    NeedMore,
    /// A complete line is in the buffer, without its newline.
    Line,
    /// The line passed [`MAX_LINE_BYTES`]. The caller answers `too_large` and closes.
    TooLong,
}

/// Move bytes from `available` into `line` up to the next newline.
///
/// Returns how many bytes of `available` were consumed and what that produced. The buffer never
/// grows past the limit, so a peer cannot make the reader hold more than 1 MiB per connection.
pub fn extend_line(line: &mut Vec<u8>, available: &[u8]) -> (usize, Fragment) {
    match available.iter().position(|&b| b == b'\n') {
        Some(at) => {
            if line.len() + at + 1 > MAX_LINE_BYTES {
                return (at + 1, Fragment::TooLong);
            }
            line.extend_from_slice(&available[..at]);
            (at + 1, Fragment::Line)
        }
        None => {
            if line.len() + available.len() >= MAX_LINE_BYTES {
                return (available.len(), Fragment::TooLong);
            }
            line.extend_from_slice(available);
            (available.len(), Fragment::NeedMore)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn splits_a_line_across_chunks() {
        let mut line = Vec::new();
        assert_eq!(extend_line(&mut line, b"abc"), (3, Fragment::NeedMore));
        assert_eq!(extend_line(&mut line, b"def\nrest"), (4, Fragment::Line));
        assert_eq!(line, b"abcdef");
    }

    #[test]
    fn accepts_a_line_of_exactly_the_limit() {
        let mut line = vec![b'a'; MAX_LINE_BYTES - 1];
        assert_eq!(extend_line(&mut line, b"\n"), (1, Fragment::Line));
        assert_eq!(line.len(), MAX_LINE_BYTES - 1);
    }

    #[test]
    fn rejects_a_line_one_byte_over_the_limit() {
        let mut line = vec![b'a'; MAX_LINE_BYTES];
        assert_eq!(extend_line(&mut line, b"\n").1, Fragment::TooLong);
    }

    #[test]
    fn stops_buffering_without_a_newline() {
        let mut line = vec![b'a'; MAX_LINE_BYTES - 2];
        assert_eq!(extend_line(&mut line, b"bb").1, Fragment::TooLong);
        assert!(line.len() <= MAX_LINE_BYTES);
    }
}
