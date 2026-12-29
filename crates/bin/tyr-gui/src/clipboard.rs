//! What the window puts on the clipboard, and takes off it again (`TM-LEAK-8`).

use std::time::Duration;

use gpui::{App, ClipboardItem, Global};
use zeroize::Zeroizing;

/// How long a copied value stays on the clipboard.
pub const HOLDS: Duration = Duration::from_secs(30);

/// How long until the clipboard is cleared again when a clear did not take.
const AGAIN: Duration = Duration::from_secs(1);

/// What this window put on the clipboard and has not taken off it.
#[derive(Default)]
struct Copies {
    /// The number of the last copy, which is the only one cleared, or a number no copy has once
    /// that one is cleared or seen to be gone: what waits to clear it then clears nothing.
    count: u64,
    /// The last value copied, until it is cleared or seen to be gone.
    held: Option<Zeroizing<String>>,
}

impl Global for Copies {}

/// Puts `value` on the clipboard and clears the clipboard after [`HOLDS`], unless something else
/// was copied since. The clear waits for nothing of the window: a page that is gone does not
/// keep the value there. [`forget`] clears it sooner.
///
/// No text is nothing to copy, and is how the clipboard is cleared: it is not written.
pub fn copy(value: Zeroizing<String>, cx: &mut App) {
    if value.is_empty() {
        return;
    }
    let copies = cx.default_global::<Copies>();
    copies.count += 1;
    copies.held = Some(value.clone());
    let copy = copies.count;
    cx.write_to_clipboard(ClipboardItem::new_string(value.as_str().to_owned()));
    clear_after(HOLDS, copy, value, cx);
}

/// Clears the clipboard at once if it still holds what this window copied: for a lock, a
/// log-out, another account and the end of the window. Best effort, as the clear after
/// [`HOLDS`] is (`TM-LEAK-8`).
pub fn forget(cx: &mut App) {
    let copies = cx.default_global::<Copies>();
    let Some(value) = copies.held.clone() else {
        return;
    };
    let copy = copies.count;
    if clear(copy, &value, cx) {
        clear_after(AGAIN, copy, value, cx);
    }
}

/// Clears the copy numbered `copy` once `wait` is over. On Wayland a window that is not in front
/// cannot set the clipboard, and gpui says nothing of it: the clear is tried again until it
/// takes.
fn clear_after(wait: Duration, copy: u64, value: Zeroizing<String>, cx: &App) {
    cx.spawn(async move |cx| {
        cx.background_executor().timer(wait).await;
        let mut told = false;
        while cx.update(|cx| clear(copy, &value, cx)) {
            if !std::mem::replace(&mut told, true) {
                tracing::warn!("the clipboard was not cleared; trying again until it is");
            }
            cx.background_executor().timer(AGAIN).await;
        }
    })
    .detach();
}

fn holds(value: &str, cx: &App) -> bool {
    cx.read_from_clipboard()
        .and_then(|item| item.text())
        .map(Zeroizing::new)
        .is_some_and(|text| text.as_str() == value)
}

/// Clears the clipboard if it still holds `value`, the copy numbered `copy`. Says whether the
/// value is still there afterwards.
fn clear(copy: u64, value: &str, cx: &mut App) -> bool {
    if cx.default_global::<Copies>().count != copy {
        return false;
    }
    if holds(value, cx) {
        cx.write_to_clipboard(ClipboardItem::new_string(String::new()));
    }
    let still = holds(value, cx);
    if !still {
        // The clipboard is not this window's any more: the same text copied elsewhere later is
        // left alone by the clear that still waits for this copy.
        let copies = cx.default_global::<Copies>();
        copies.held = None;
        copies.count += 1;
    }
    still
}

#[cfg(test)]
mod tests {
    use gpui::TestAppContext;

    use super::*;

    fn put(value: &str, cx: &TestAppContext) {
        cx.update(|cx| copy(Zeroizing::new(value.to_owned()), cx));
    }

    fn held(cx: &TestAppContext) -> Option<String> {
        cx.read_from_clipboard().and_then(|item| item.text())
    }

    fn wait(time: Duration, cx: &TestAppContext) {
        cx.executor().advance_clock(time);
        cx.run_until_parked();
    }

    #[gpui::test]
    fn a_copied_value_is_on_the_clipboard_until_its_time_is_over(cx: &TestAppContext) {
        put("example-value-1", cx);
        wait(Duration::from_secs(29), cx);
        assert_eq!(held(cx).as_deref(), Some("example-value-1"));
        wait(Duration::from_secs(1), cx);
        assert_eq!(held(cx), None);
    }

    #[gpui::test]
    fn what_the_window_copied_is_taken_off_the_clipboard_at_once_when_asked(cx: &TestAppContext) {
        put("example-value-1", cx);
        cx.update(forget);
        assert_eq!(held(cx), None);
    }

    #[gpui::test]
    fn what_was_copied_elsewhere_is_not_taken_off_the_clipboard_when_asked(cx: &TestAppContext) {
        cx.update(forget);
        put("example-value-1", cx);
        cx.write_to_clipboard(ClipboardItem::new_string("from another program".to_owned()));
        cx.update(forget);
        assert_eq!(held(cx).as_deref(), Some("from another program"));
        // And what was copied there after the clear of this window is not its own either.
        put("example-value-2", cx);
        cx.update(forget);
        cx.write_to_clipboard(ClipboardItem::new_string("example-value-2".to_owned()));
        cx.update(forget);
        assert_eq!(held(cx).as_deref(), Some("example-value-2"));
        // Nor is it when the time of the copy that was cleared is over.
        wait(HOLDS, cx);
        assert_eq!(held(cx).as_deref(), Some("example-value-2"));
    }

    #[gpui::test]
    fn no_text_is_not_copied_and_leaves_the_clipboard_as_it_was(cx: &TestAppContext) {
        cx.write_to_clipboard(ClipboardItem::new_string("from another program".to_owned()));
        put("", cx);
        assert_eq!(held(cx).as_deref(), Some("from another program"));
    }

    #[gpui::test]
    fn the_end_of_the_program_takes_what_was_copied_off_the_clipboard(cx: &TestAppContext) {
        cx.update(crate::init);
        put("example-value-1", cx);
        cx.quit();
        assert_eq!(held(cx), None);
    }

    #[gpui::test]
    fn what_was_copied_elsewhere_since_is_left_on_the_clipboard(cx: &TestAppContext) {
        put("example-value-1", cx);
        cx.write_to_clipboard(ClipboardItem::new_string("from another program".to_owned()));
        wait(HOLDS, cx);
        assert_eq!(held(cx).as_deref(), Some("from another program"));
    }

    #[gpui::test]
    fn a_value_copied_again_stays_for_the_whole_time_of_the_second_copy(cx: &TestAppContext) {
        put("example-value-1", cx);
        wait(Duration::from_secs(20), cx);
        put("example-value-1", cx);
        wait(Duration::from_secs(20), cx);
        assert_eq!(held(cx).as_deref(), Some("example-value-1"));
        wait(Duration::from_secs(10), cx);
        assert_eq!(held(cx), None);
    }
}
