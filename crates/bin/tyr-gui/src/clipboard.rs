//! What the window puts on the clipboard, and takes off it again (`TM-LEAK-8`).

use std::time::Duration;

use gpui::{App, ClipboardItem, Global};
use zeroize::Zeroizing;

/// How long a copied value stays on the clipboard.
pub const HOLDS: Duration = Duration::from_secs(30);

/// How long until the clipboard is cleared again when a clear did not take.
const AGAIN: Duration = Duration::from_secs(1);

/// How many values were copied. Only the last one is cleared by its timer.
#[derive(Default)]
struct Copies(u64);

impl Global for Copies {}

/// Puts `value` on the clipboard and clears the clipboard after [`HOLDS`], unless something else
/// was copied since. The clear waits for nothing of the window: a page that is gone, a vault that
/// is locked, do not keep the value there.
pub fn copy(value: Zeroizing<String>, cx: &mut App) {
    let copies = cx.default_global::<Copies>();
    copies.0 += 1;
    let copy = copies.0;
    cx.write_to_clipboard(ClipboardItem::new_string(value.as_str().to_owned()));
    cx.spawn(async move |cx| {
        cx.background_executor().timer(HOLDS).await;
        // On Wayland a window that is not in front cannot set the clipboard, and gpui says
        // nothing of it: the clear is tried again until it takes.
        while cx.update(|cx| clear(copy, &value, cx)) {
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
    if cx.default_global::<Copies>().0 != copy || !holds(value, cx) {
        return false;
    }
    cx.write_to_clipboard(ClipboardItem::new_string(String::new()));
    holds(value, cx)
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
