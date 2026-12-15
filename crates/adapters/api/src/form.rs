//! An `application/x-www-form-urlencoded` encoder that builds the body in a zeroizing buffer
//! (`TM-MEM-12`): the master password hash and the tokens pass through it.

use zeroize::Zeroizing;

/// A form body under construction. Its capacity is fixed up front, so the buffer never
/// reallocates and leaves no unwiped copy behind.
pub struct Form {
    body: Zeroizing<Vec<u8>>,
}

/// The longest encoding of `len` bytes: every byte becomes `%XX`.
const fn encoded_max(len: usize) -> usize {
    len * 3
}

impl Form {
    /// A form of at most `capacity` encoded bytes: the sum of [`Form::field_len`] of its fields.
    #[must_use]
    pub fn with_capacity(capacity: usize) -> Self {
        Self {
            body: Zeroizing::new(Vec::with_capacity(capacity)),
        }
    }

    /// The bytes `name=value` needs at most, with its `&`.
    #[must_use]
    pub const fn field_len(name: &str, value: &str) -> usize {
        encoded_max(name.len()) + 1 + encoded_max(value.len()) + 1
    }

    /// Append `name=value`, percent-encoded.
    pub fn field(&mut self, name: &str, value: &str) {
        if !self.body.is_empty() {
            self.body.push(b'&');
        }
        encode(name.as_bytes(), &mut self.body);
        self.body.push(b'=');
        encode(value.as_bytes(), &mut self.body);
    }

    /// The body.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8] {
        &self.body
    }
}

const HEX: &[u8; 16] = b"0123456789ABCDEF";

fn encode(input: &[u8], out: &mut Vec<u8>) {
    for &byte in input {
        match byte {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'*' | b'-' | b'.' | b'_' => out.push(byte),
            b' ' => out.push(b'+'),
            _ => {
                out.push(b'%');
                out.push(HEX[usize::from(byte >> 4)]);
                out.push(HEX[usize::from(byte & 0x0f)]);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fields_are_joined_and_percent_encoded() {
        let mut form =
            Form::with_capacity(Form::field_len("a b", "x&y=z") + Form::field_len("k", "é+/="));
        form.field("a b", "x&y=z");
        form.field("k", "é+/=");
        assert_eq!(
            std::str::from_utf8(form.as_bytes()).unwrap(),
            "a+b=x%26y%3Dz&k=%C3%A9%2B%2F%3D"
        );
    }

    #[test]
    fn the_buffer_never_reallocates() {
        let mut form = Form::with_capacity(Form::field_len("n", "\u{0}\u{0}"));
        let before = form.body.as_ptr();
        form.field("n", "\u{0}\u{0}");
        assert_eq!(before, form.body.as_ptr());
    }
}
