//! The page arithmetic of [`crate::protect_pages`].

/// The page-aligned range that covers `len` bytes at `address`: its start and its length, both
/// multiples of `page_size` (a power of two). A zero `len` covers no page.
#[must_use]
pub const fn page_range(address: usize, len: usize, page_size: usize) -> (usize, usize) {
    if len == 0 {
        return (address & !(page_size - 1), 0);
    }
    let start = address & !(page_size - 1);
    let end = address.saturating_add(len).saturating_add(page_size - 1) & !(page_size - 1);
    (start, end - start)
}
