//! The padding rule of section 22.6: the last byte says how many bytes to remove.

use crate::BlobError;

/// `bytes` without their padding.
///
/// # Errors
///
/// [`BlobError::Padding`] when the input is empty or the last byte is zero or longer than it.
pub fn unpad(bytes: &[u8]) -> Result<&[u8], BlobError> {
    let count = usize::from(*bytes.last().ok_or(BlobError::Padding)?);
    bytes
        .len()
        .checked_sub(count)
        .filter(|_| count > 0)
        .and_then(|length| bytes.get(..length))
        .ok_or(BlobError::Padding)
}
