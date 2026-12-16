//! RFC 4648 Base32 (section 6), hand written: letters of either case, ASCII spaces and `-`
//! removed, optional trailing `=` padding.

use zeroize::Zeroizing;

const fn value(byte: u8) -> Option<u8> {
    match byte {
        b'A'..=b'Z' => Some(byte - b'A'),
        b'a'..=b'z' => Some(byte - b'a'),
        b'2'..=b'7' => Some(byte - b'2' + 26),
        _ => None,
    }
}

/// Decode a Base32 key. `None` for a character outside the alphabet, padding that is not trailing
/// or the wrong length, a length no byte string encodes to, or a key of zero bytes.
pub fn decode(text: &[u8]) -> Option<Zeroizing<Vec<u8>>> {
    let cleaned: Zeroizing<Vec<u8>> = Zeroizing::new(
        text.iter()
            .copied()
            .filter(|byte| *byte != b' ' && *byte != b'-')
            .collect(),
    );
    let data_end = cleaned
        .iter()
        .rposition(|byte| *byte != b'=')
        .map_or(0, |index| index + 1);
    let (data, padding) = cleaned.split_at(data_end);
    // The characters of the last group: 0, 2, 4, 5 or 7 of 8 (1, 3 and 6 cannot be encoded).
    let remainder = data.len() % 8;
    if !matches!(remainder, 0 | 2 | 4 | 5 | 7) {
        return None;
    }
    if !padding.is_empty() && padding.len() != (8 - remainder) % 8 {
        return None;
    }
    let mut out = Zeroizing::new(Vec::with_capacity(data.len() * 5 / 8));
    let mut buffer: u32 = 0;
    let mut bits: u32 = 0;
    for byte in data {
        buffer = (buffer << 5) | u32::from(value(*byte)?);
        bits += 5;
        if bits >= 8 {
            bits -= 8;
            let Ok(byte) = u8::try_from((buffer >> bits) & 0xff) else {
                return None;
            };
            out.push(byte);
            buffer &= (1 << bits) - 1;
        }
    }
    if out.is_empty() {
        return None;
    }
    Some(out)
}
