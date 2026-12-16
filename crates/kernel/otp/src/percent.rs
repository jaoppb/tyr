//! Percent decoding (RFC 3986 section 2.1), hand written.

use zeroize::Zeroizing;

const fn hex(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        b'A'..=b'F' => Some(byte - b'A' + 10),
        _ => None,
    }
}

/// Decode `%XX` escapes. `None` for a `%` not followed by two hex digits.
pub fn decode(text: &[u8]) -> Option<Zeroizing<Vec<u8>>> {
    let mut out = Zeroizing::new(Vec::with_capacity(text.len()));
    let mut index = 0;
    while let Some(byte) = text.get(index) {
        if *byte == b'%' {
            let high = hex(*text.get(index + 1)?)?;
            let low = hex(*text.get(index + 2)?)?;
            out.push((high << 4) | low);
            index += 3;
        } else {
            out.push(*byte);
            index += 1;
        }
    }
    Some(out)
}
