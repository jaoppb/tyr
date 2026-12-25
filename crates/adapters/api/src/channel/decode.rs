//! The reader of a notification message: the ``SignalR`` framing and a small strict `MessagePack`
//! reader (`bitwarden-contracts.md` sections 23.2, 23.3, 23.8 and 23.9). It allocates nothing,
//! whatever length a message declares, bounds its nesting depth and never panics.

/// The deepest nesting read; the deepest value observed is four (section 23.9).
const MAX_DEPTH: u32 = 8;

/// What a binary WebSocket message said.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Outcome {
    /// Nothing `tyr` uses.
    Nothing,
    /// The vault changed.
    Changed,
    /// Only writes of this device.
    OwnChange,
    /// The message cannot be trusted to be framed as it says, or is over a limit.
    Close,
}

/// Why a value could not be read.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Fault {
    /// Not `MessagePack`.
    Invalid,
    /// Nested past [`MAX_DEPTH`].
    TooDeep,
}

#[derive(Debug, Clone, Copy)]
enum Value<'a> {
    Int(i128),
    Str(&'a [u8]),
    /// The number of elements that follow.
    Array(u32),
    /// The number of pairs that follow.
    Map(u32),
    Other,
}

struct Reader<'a> {
    rest: &'a [u8],
}

impl<'a> Reader<'a> {
    fn take(&mut self, count: usize) -> Result<&'a [u8], Fault> {
        let (head, tail) = self.rest.split_at_checked(count).ok_or(Fault::Invalid)?;
        self.rest = tail;
        Ok(head)
    }

    fn byte(&mut self) -> Result<u8, Fault> {
        Ok(self.take(1)?[0])
    }

    /// An unsigned big-endian number of `count` bytes, at most 8.
    fn number(&mut self, count: usize) -> Result<u64, Fault> {
        Ok(self
            .take(count)?
            .iter()
            .fold(0, |value, byte| (value << 8) | u64::from(*byte)))
    }

    fn length(&mut self, count: usize) -> Result<usize, Fault> {
        usize::try_from(self.number(count)?).map_err(|_| Fault::Invalid)
    }

    /// A signed big-endian number of `count` bytes.
    fn signed(&mut self, count: usize) -> Result<i128, Fault> {
        let value = i128::from(self.number(count)?);
        let bits = count * 8;
        Ok(if value >= 1 << (bits - 1) {
            value - (1 << bits)
        } else {
            value
        })
    }

    fn string(&mut self, length: usize) -> Result<Value<'a>, Fault> {
        Ok(Value::Str(self.take(length)?))
    }

    /// Bytes that are passed over.
    fn skipped(&mut self, length: usize) -> Result<Value<'a>, Fault> {
        self.take(length)?;
        Ok(Value::Other)
    }

    fn count(&mut self, bytes: usize) -> Result<u32, Fault> {
        u32::try_from(self.number(bytes)?).map_err(|_| Fault::Invalid)
    }

    /// The head of the next value; of an array or a map only the head is read.
    fn head(&mut self) -> Result<Value<'a>, Fault> {
        let first = self.byte()?;
        Ok(match first {
            0x00..=0x7f => Value::Int(i128::from(first)),
            0x80..=0x8f => Value::Map(u32::from(first & 0x0f)),
            0x90..=0x9f => Value::Array(u32::from(first & 0x0f)),
            0xa0..=0xbf => self.string(usize::from(first & 0x1f))?,
            0xc0 | 0xc2 | 0xc3 => Value::Other,
            0xc1 => return Err(Fault::Invalid),
            0xc4..=0xc6 => {
                let length = self.length(1 << (first - 0xc4))?;
                self.skipped(length)?
            }
            0xc7..=0xc9 => {
                let length = self.length(1 << (first - 0xc7))?;
                self.byte()?;
                self.skipped(length)?
            }
            0xca => self.skipped(4)?,
            0xcb => self.skipped(8)?,
            0xcc..=0xcf => Value::Int(i128::from(self.number(1 << (first - 0xcc))?)),
            0xd0..=0xd3 => Value::Int(self.signed(1 << (first - 0xd0))?),
            0xd4..=0xd8 => {
                self.byte()?;
                self.skipped(1 << (first - 0xd4))?
            }
            0xd9..=0xdb => {
                let length = self.length(1 << (first - 0xd9))?;
                self.string(length)?
            }
            0xdc => Value::Array(self.count(2)?),
            0xdd => Value::Array(self.count(4)?),
            0xde => Value::Map(self.count(2)?),
            0xdf => Value::Map(self.count(4)?),
            0xe0..=0xff => Value::Int(i128::from(first) - 0x100),
        })
    }

    /// Pass over `count` values at `depth`.
    fn skip(&mut self, count: u64, depth: u32) -> Result<(), Fault> {
        for _ in 0..count {
            let head = self.head()?;
            self.skip_inside(head, depth)?;
        }
        Ok(())
    }

    /// Pass over what `head`, a value at `depth`, holds.
    fn skip_inside(&mut self, head: Value<'_>, depth: u32) -> Result<(), Fault> {
        let inner = match head {
            Value::Array(count) => u64::from(count),
            Value::Map(pairs) => 2 * u64::from(pairs),
            Value::Int(_) | Value::Str(_) | Value::Other => return Ok(()),
        };
        if depth > MAX_DEPTH {
            return Err(Fault::TooDeep);
        }
        self.skip(inner, depth + 1)
    }
}

/// The `Type` and `ContextId` of an invocation of `ReceiveMessage`.
struct Notification<'a> {
    kind: i128,
    context: Option<&'a [u8]>,
}

/// The notification of a message that was validated as a whole, when it is one.
fn notification(message: &[u8]) -> Option<Notification<'_>> {
    let mut reader = Reader { rest: message };
    // A value that does not fit what is expected is not a notification.
    // arch-lint: allow(no-silent-result-drop)
    let mut head = || reader.head().ok();
    let Value::Array(elements) = head()? else {
        return None;
    };
    if elements < 5 || !matches!(head()?, Value::Int(1)) {
        return None;
    }
    // The headers and the invocation id.
    // arch-lint: allow(no-silent-result-drop)
    reader.skip(2, 2).ok()?;
    // arch-lint: allow(no-silent-result-drop)
    let target = reader.head().ok()?;
    if !matches!(target, Value::Str(b"ReceiveMessage")) {
        return None;
    }
    // arch-lint: allow(no-silent-result-drop)
    let Value::Array(1..) = reader.head().ok()? else {
        return None;
    };
    // arch-lint: allow(no-silent-result-drop)
    let Value::Map(pairs) = reader.head().ok()? else {
        return None;
    };
    let mut kind = None;
    let mut context = None;
    for _ in 0..pairs {
        // arch-lint: allow(no-silent-result-drop)
        let key = reader.head().ok()?;
        // arch-lint: allow(no-silent-result-drop)
        reader.skip_inside(key, 4).ok()?;
        // arch-lint: allow(no-silent-result-drop)
        let value = reader.head().ok()?;
        match (key, value) {
            (Value::Str(b"Type"), Value::Int(number)) => kind = Some(number),
            (Value::Str(b"ContextId"), Value::Str(text)) => context = Some(text),
            (_, value) => {
                // arch-lint: allow(no-silent-result-drop)
                reader.skip_inside(value, 4).ok()?;
            }
        }
    }
    Some(Notification {
        kind: kind?,
        context,
    })
}

/// What one ``SignalR`` message says to the device `device`.
fn one(message: &[u8], device: &str) -> Outcome {
    let mut reader = Reader { rest: message };
    match reader.skip(1, 1) {
        Err(Fault::TooDeep) => return Outcome::Close,
        Err(Fault::Invalid) => return Outcome::Nothing,
        Ok(()) if !reader.rest.is_empty() => return Outcome::Nothing,
        Ok(()) => {}
    }
    let Some(notification) = notification(message) else {
        return Outcome::Nothing;
    };
    tracing::debug!(kind = %notification.kind, "notification");
    match notification.kind {
        // The sync types of section 23.3; a write of this device is told apart (23.4).
        0..=5 | 7..=10 => {
            if notification.context == Some(device.as_bytes()) {
                Outcome::OwnChange
            } else {
                Outcome::Changed
            }
        }
        // A logout schedules a sync, whoever made it.
        11 => Outcome::Changed,
        _ => Outcome::Nothing,
    }
}

/// The length prefix of a ``SignalR`` message, a base-128 number, low group first, and what follows
/// it.
fn prefixed(bytes: &[u8]) -> Option<(&[u8], &[u8])> {
    let mut length = 0_usize;
    for (shift, (index, byte)) in (0_u32..).step_by(7).zip(bytes.iter().take(5).enumerate()) {
        length |= usize::from(byte & 0x7f).checked_shl(shift)?;
        if byte & 0x80 == 0 {
            return bytes[index + 1..].split_at_checked(length);
        }
    }
    None
}

/// Every ``SignalR`` message of one binary WebSocket message.
pub fn read(mut bytes: &[u8], device: &str) -> Outcome {
    let mut outcome = Outcome::Nothing;
    while !bytes.is_empty() {
        let Some((message, rest)) = prefixed(bytes) else {
            return Outcome::Close;
        };
        bytes = rest;
        outcome = match (one(message, device), outcome) {
            (Outcome::Close, _) => return Outcome::Close,
            (Outcome::Changed, _) | (_, Outcome::Changed) => Outcome::Changed,
            (Outcome::OwnChange, _) | (_, Outcome::OwnChange) => Outcome::OwnChange,
            _ => Outcome::Nothing,
        };
    }
    outcome
}

#[cfg(test)]
mod tests;
