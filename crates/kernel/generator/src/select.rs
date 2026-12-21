//! Unbiased choice: rejection sampling over a masked draw.

use crate::{ByteSource, SourceFailed};

/// A uniform number in `0..bound` (`bound` is at most 65536): draw 16 bits, keep the bits that
/// cover `bound`, and draw again when the result is not below it. A bound of one needs no draw.
pub(crate) fn below(source: &mut impl ByteSource, bound: usize) -> Result<usize, SourceFailed> {
    if bound <= 1 {
        return Ok(0);
    }
    let mask = bound.next_power_of_two() - 1;
    loop {
        let mut pair = [0_u8; 2];
        source.fill(&mut pair)?;
        let draw = usize::from(u16::from_be_bytes(pair)) & mask;
        if draw < bound {
            return Ok(draw);
        }
    }
}
