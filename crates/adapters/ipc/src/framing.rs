//! Bounded line framing: NDJSON with a hard limit on the line length, in buffers that wipe
//! themselves (`TM-MEM-12`, `TM-SOCK-7`).

use std::io;

use base64ct::{Base64, Encoding};
use thiserror::Error;
use zeroize::{Zeroize, Zeroizing};

/// Maximum line length in bytes, newline included (`ipc-contract.md` section 4).
pub const MAX_LINE_BYTES: usize = 1_048_576;

const INITIAL_CAPACITY: usize = 256;
const CHUNK_BYTES: usize = 8192;

/// An encoded line would pass [`MAX_LINE_BYTES`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
#[error("the line would exceed the maximum length")]
pub struct LineTooLong;

/// A line under construction or just read. It never holds more than [`MAX_LINE_BYTES`], wipes the
/// old allocation whenever it grows, and wipes on [`LineBuffer::clear`] and on drop.
pub struct LineBuffer {
    bytes: Zeroizing<Vec<u8>>,
}

impl LineBuffer {
    /// An empty buffer.
    #[must_use]
    pub fn new() -> Self {
        Self {
            bytes: Zeroizing::new(Vec::new()),
        }
    }

    /// The bytes held.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8] {
        &self.bytes
    }

    /// How many bytes are held.
    #[must_use]
    pub fn len(&self) -> usize {
        self.bytes.len()
    }

    /// Whether the buffer is empty.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.bytes.is_empty()
    }

    /// Wipe the whole allocation and empty the buffer.
    pub fn clear(&mut self) {
        self.bytes.zeroize();
    }

    fn reserve(&mut self, extra: usize) -> Result<(), LineTooLong> {
        let needed = self
            .bytes
            .len()
            .checked_add(extra)
            .filter(|needed| *needed <= MAX_LINE_BYTES)
            .ok_or(LineTooLong)?;
        let capacity = self.bytes.capacity();
        if needed > capacity {
            let grown = needed
                .max(capacity.saturating_mul(2))
                .clamp(INITIAL_CAPACITY, MAX_LINE_BYTES);
            let mut bigger = Zeroizing::new(Vec::with_capacity(grown));
            bigger.extend_from_slice(&self.bytes);
            // The old allocation is wiped as it drops here.
            self.bytes = bigger;
        }
        Ok(())
    }

    /// Append bytes.
    ///
    /// # Errors
    ///
    /// [`LineTooLong`] when the buffer would pass the limit.
    pub fn push_slice(&mut self, data: &[u8]) -> Result<(), LineTooLong> {
        self.reserve(data.len())?;
        self.bytes.extend_from_slice(data);
        Ok(())
    }

    /// Append the standard padded base64 of `data`, encoded straight into the buffer.
    ///
    /// # Errors
    ///
    /// [`LineTooLong`] when the buffer would pass the limit.
    pub fn push_base64(&mut self, data: &[u8]) -> Result<(), LineTooLong> {
        let encoded = data.len().div_ceil(3).checked_mul(4).ok_or(LineTooLong)?;
        self.reserve(encoded)?;
        let start = self.bytes.len();
        self.bytes.resize(start + encoded, 0);
        let written = Base64::encode(data, &mut self.bytes[start..])
            .map_err(|_| LineTooLong)?
            .len();
        self.bytes.truncate(start + written);
        Ok(())
    }

    /// Append the closing newline.
    ///
    /// # Errors
    ///
    /// [`LineTooLong`] when the newline does not fit.
    pub fn finish(&mut self) -> Result<(), LineTooLong> {
        self.push_slice(b"\n")
    }
}

impl Default for LineBuffer {
    fn default() -> Self {
        Self::new()
    }
}

impl io::Write for LineBuffer {
    fn write(&mut self, data: &[u8]) -> io::Result<usize> {
        self.push_slice(data)
            .map_err(|_| io::Error::from(io::ErrorKind::OutOfMemory))?;
        Ok(data.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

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
pub fn extend_line(line: &mut LineBuffer, available: &[u8]) -> (usize, Fragment) {
    if let Some(at) = available.iter().position(|&b| b == b'\n') {
        if line.len() + at + 1 > MAX_LINE_BYTES {
            return (at + 1, Fragment::TooLong);
        }
        if line.push_slice(&available[..at]).is_err() {
            return (at + 1, Fragment::TooLong);
        }
        (at + 1, Fragment::Line)
    } else {
        if line.len() + available.len() >= MAX_LINE_BYTES || line.push_slice(available).is_err() {
            return (available.len(), Fragment::TooLong);
        }
        (available.len(), Fragment::NeedMore)
    }
}

/// What [`LineReader::advance`] needs next.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Step {
    /// A complete line is in [`LineReader::line`].
    Line,
    /// The chunk is drained: read into [`LineReader::spare`], then call [`LineReader::filled`].
    NeedBytes,
    /// The line passed [`MAX_LINE_BYTES`]; close the connection.
    TooLong,
}

/// The reading side of a connection, without a runtime.
///
/// One zeroizing chunk buffer feeds one [`LineBuffer`]. Pipelined bytes stay in the chunk for the
/// next line, and consumed bytes are wiped at once. The caller reads from the socket into
/// [`LineReader::spare`].
pub struct LineReader {
    chunk: Zeroizing<Vec<u8>>,
    start: usize,
    end: usize,
    line: LineBuffer,
}

impl LineReader {
    /// A reader with an empty chunk and no line.
    #[must_use]
    pub fn new() -> Self {
        Self {
            chunk: Zeroizing::new(vec![0; CHUNK_BYTES]),
            start: 0,
            end: 0,
            line: LineBuffer::new(),
        }
    }

    /// Consume buffered bytes towards the next line.
    pub fn advance(&mut self) -> Step {
        if self.start == self.end {
            self.start = 0;
            self.end = 0;
            return Step::NeedBytes;
        }
        let (used, fragment) = extend_line(&mut self.line, &self.chunk[self.start..self.end]);
        self.chunk[self.start..self.start + used].zeroize();
        self.start += used;
        match fragment {
            Fragment::Line => Step::Line,
            Fragment::TooLong => Step::TooLong,
            Fragment::NeedMore => self.advance(),
        }
    }

    /// The buffer to read socket bytes into. Only valid after [`Step::NeedBytes`].
    pub fn spare(&mut self) -> &mut [u8] {
        &mut self.chunk[..]
    }

    /// Record that `count` bytes were read into [`LineReader::spare`].
    pub fn filled(&mut self, count: usize) {
        self.start = 0;
        self.end = count.min(self.chunk.len());
    }

    /// The line found by the last [`Step::Line`], without its newline.
    #[must_use]
    pub fn line(&self) -> &[u8] {
        self.line.as_bytes()
    }

    /// Wipe the line after it was handled.
    pub fn finish_line(&mut self) {
        self.line.clear();
    }
}

impl Default for LineReader {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn filled(bytes: &[u8]) -> LineBuffer {
        let mut line = LineBuffer::new();
        line.push_slice(bytes).unwrap();
        line
    }

    #[test]
    fn splits_a_line_across_chunks() {
        let mut line = LineBuffer::new();
        assert_eq!(extend_line(&mut line, b"abc"), (3, Fragment::NeedMore));
        assert_eq!(extend_line(&mut line, b"def\nrest"), (4, Fragment::Line));
        assert_eq!(line.as_bytes(), b"abcdef");
    }

    #[test]
    fn accepts_a_line_of_exactly_the_limit() {
        let mut line = filled(&vec![b'a'; MAX_LINE_BYTES - 1]);
        assert_eq!(extend_line(&mut line, b"\n"), (1, Fragment::Line));
        assert_eq!(line.len(), MAX_LINE_BYTES - 1);
    }

    #[test]
    fn rejects_a_line_one_byte_over_the_limit() {
        let mut line = filled(&vec![b'a'; MAX_LINE_BYTES]);
        assert_eq!(extend_line(&mut line, b"\n").1, Fragment::TooLong);
    }

    #[test]
    fn stops_buffering_without_a_newline() {
        let mut line = filled(&vec![b'a'; MAX_LINE_BYTES - 2]);
        assert_eq!(extend_line(&mut line, b"bb").1, Fragment::TooLong);
        assert!(line.len() <= MAX_LINE_BYTES);
    }

    #[test]
    fn grows_by_replacing_and_never_passes_the_limit() {
        let mut line = LineBuffer::new();
        for _ in 0..(MAX_LINE_BYTES / 1000) {
            line.push_slice(&[b'x'; 1000]).unwrap();
        }
        assert!(line.len() <= MAX_LINE_BYTES);
        assert_eq!(line.push_slice(&[b'x'; 1000]), Err(LineTooLong));
        assert!(line.bytes.capacity() <= MAX_LINE_BYTES);
    }

    #[test]
    fn clear_empties_the_buffer_and_keeps_it_usable() {
        let mut line = filled(b"secret");
        line.clear();
        assert!(line.is_empty());
        line.push_slice(b"again").unwrap();
        assert_eq!(line.as_bytes(), b"again");
    }

    #[test]
    fn encodes_base64_into_the_buffer() {
        let mut line = LineBuffer::new();
        line.push_base64(b"example").unwrap();
        assert_eq!(line.as_bytes(), b"ZXhhbXBsZQ==");
        let mut empty = LineBuffer::new();
        empty.push_base64(b"").unwrap();
        assert!(empty.is_empty());
    }

    #[test]
    fn the_newline_counts_towards_the_limit() {
        let mut line = filled(&vec![b'a'; MAX_LINE_BYTES]);
        assert_eq!(line.finish(), Err(LineTooLong));
    }

    #[test]
    fn the_reader_keeps_pipelined_lines() {
        let mut reader = LineReader::new();
        assert_eq!(reader.advance(), Step::NeedBytes);
        let input = b"one\ntwo\nthr";
        reader.spare()[..input.len()].copy_from_slice(input);
        reader.filled(input.len());
        assert_eq!(reader.advance(), Step::Line);
        assert_eq!(reader.line(), b"one");
        reader.finish_line();
        assert_eq!(reader.advance(), Step::Line);
        assert_eq!(reader.line(), b"two");
        reader.finish_line();
        assert_eq!(reader.advance(), Step::NeedBytes);
        let rest = b"ee\n";
        reader.spare()[..rest.len()].copy_from_slice(rest);
        reader.filled(rest.len());
        assert_eq!(reader.advance(), Step::Line);
        assert_eq!(reader.line(), b"three");
    }

    #[test]
    fn the_reader_reports_a_line_over_the_limit() {
        let mut reader = LineReader::new();
        let mut total = 0;
        loop {
            match reader.advance() {
                Step::TooLong => break,
                Step::NeedBytes => {
                    reader.spare().fill(b'a');
                    reader.filled(CHUNK_BYTES);
                    total += CHUNK_BYTES;
                    assert!(total <= MAX_LINE_BYTES + CHUNK_BYTES);
                }
                Step::Line => panic!("no newline was sent"),
            }
        }
    }
}
