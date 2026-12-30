//! What the window puts on the clipboard, and takes off it again (`TM-LEAK-8`).

use std::time::Duration;

use gpui::{App, ClipboardItem, Global, Task};
use zeroize::Zeroizing;

/// How long a copied value stays on the clipboard.
pub const HOLDS: Duration = Duration::from_secs(30);

/// How long until the clipboard is cleared again when a clear did not take.
const AGAIN: Duration = Duration::from_secs(1);

/// What this window put on the clipboard and has not taken off it.
#[derive(Default)]
struct Copies {
    /// The last value copied, until it is cleared or seen to be gone, and with it the ones before
    /// it while it is not known which of them the clipboard has. They are held here alone: what
    /// waits to clear them holds no copy, so the next copy and [`forget`] wipe them at once.
    held: Vec<Zeroizing<String>>,
    /// What waits to clear them. Another one takes its place and so ends it: one time only is
    /// waited for, that of the first value held.
    clearing: Option<Task<()>>,
}

impl Global for Copies {}

/// Puts `value` on the clipboard and clears the clipboard after [`HOLDS`], unless something else
/// was copied since. The clear waits for nothing of the window: a page that is gone does not
/// keep the value there. [`forget`] clears it sooner.
///
/// No text is nothing to copy, and is how the clipboard is cleared: it is not written.
///
/// Says `false` when the copy before it can still be read, so that the clipboard may not have
/// taken the value. On Wayland that is no proof: what another program copied, which may be the
/// same text, can be read for a moment after a write that took. Both are held then, and the one
/// that is there is cleared when the time of the first is over.
pub fn copy(value: Zeroizing<String>, cx: &mut App) -> bool {
    if value.is_empty() {
        return true;
    }
    write(value.as_str().to_owned(), cx);
    let mut held = std::mem::take(&mut cx.default_global::<Copies>().held);
    held.retain(|last| *last != value);
    if holds_any(&held, cx) {
        held.push(value);
        cx.default_global::<Copies>().held = held;
        return false;
    }
    let clearing = clear_after(HOLDS, cx);
    let copies = cx.default_global::<Copies>();
    copies.held = vec![value];
    copies.clearing = Some(clearing);
    true
}

/// Clears the clipboard at once if it still holds what this window copied: for a lock, a
/// log-out, another account and the end of the window. Best effort, as the clear after
/// [`HOLDS`] is (`TM-LEAK-8`).
pub fn forget(cx: &mut App) {
    let clearing = clear(cx).then(|| clear_after(AGAIN, cx));
    cx.default_global::<Copies>().clearing = clearing;
}

/// Clears what is held once `wait` is over. On Wayland a window that is not in front cannot set
/// the clipboard, and gpui says nothing of it: the clear is tried again until it takes.
fn clear_after(wait: Duration, cx: &App) -> Task<()> {
    cx.spawn(async move |cx| {
        cx.background_executor().timer(wait).await;
        let mut told = false;
        while cx.update(clear) {
            if !std::mem::replace(&mut told, true) {
                tracing::warn!("the clipboard was not cleared; trying again until it is");
            }
            cx.background_executor().timer(AGAIN).await;
        }
    })
}

/// Whether the clipboard has one of `values`. With none to look for it is not read: a read waits
/// for the program that copied last.
fn holds_any(values: &[Zeroizing<String>], cx: &App) -> bool {
    !values.is_empty()
        && read(cx)
            .map(Zeroizing::new)
            .is_some_and(|text| values.contains(&text))
}

fn read(cx: &App) -> Option<String> {
    #[cfg(test)]
    if let Some(tests::Reads(count)) = cx.try_global() {
        count.set(count.get() + 1);
    }
    #[cfg(test)]
    if let Some(tests::Late(text)) = cx.try_global() {
        return Some((*text).to_owned());
    }
    cx.read_from_clipboard().and_then(|item| item.text())
}

fn write(text: String, cx: &App) {
    #[cfg(test)]
    if cx.has_global::<tests::Behind>() {
        return;
    }
    cx.write_to_clipboard(ClipboardItem::new_string(text));
}

/// Clears the clipboard if it still holds what was copied. Says whether the value is still there
/// afterwards. Once it is not, the clipboard is not this window's any more: the same text copied
/// elsewhere later is left alone.
fn clear(cx: &mut App) -> bool {
    let held = std::mem::take(&mut cx.default_global::<Copies>().held);
    if !holds_any(&held, cx) {
        return false;
    }
    write(String::new(), cx);
    let still = holds_any(&held, cx);
    if still {
        cx.default_global::<Copies>().held = held;
    }
    still
}

#[cfg(test)]
pub mod tests {
    use std::cell::Cell;

    use gpui::TestAppContext;

    use super::*;

    /// The window is behind another one, as a window of Wayland that cannot set the clipboard.
    pub struct Behind;

    impl Global for Behind {}

    /// What is read of the clipboard is this text of another program, whatever was written since,
    /// as on Wayland until the compositor tells of the write.
    pub struct Late(pub &'static str);

    impl Global for Late {}

    /// How many times the clipboard was read.
    pub struct Reads(pub Cell<usize>);

    impl Global for Reads {}

    fn is_held(cx: &TestAppContext) -> bool {
        cx.update(|cx| !cx.default_global::<Copies>().held.is_empty())
    }

    fn put(value: &str, cx: &TestAppContext) -> bool {
        cx.update(|cx| copy(Zeroizing::new(value.to_owned()), cx))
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
        assert!(!is_held(cx), "the value is kept after it was cleared");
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

    /// A read asks another program for what it copied, and the window waits for the answer.
    #[gpui::test]
    fn the_clipboard_is_read_only_while_something_of_this_window_may_be_on_it(cx: &TestAppContext) {
        cx.update(|cx| cx.set_global(Reads(Cell::new(0))));
        let reads = || cx.read_global(|Reads(count), _| count.get());
        cx.update(forget);
        put("example-value-1", cx);
        put("example-value-1", cx);
        assert_eq!(reads(), 0, "read with nothing of this window to look for");
        cx.write_to_clipboard(ClipboardItem::new_string("from another program".to_owned()));
        cx.update(forget);
        assert_eq!(reads(), 1, "read again after the value was seen to be gone");
        cx.update(forget);
        assert_eq!(reads(), 1, "read for a value that is not held any more");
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

    #[gpui::test]
    fn the_time_of_a_copy_does_not_clear_the_one_that_took_its_place(cx: &TestAppContext) {
        put("example-value-1", cx);
        wait(Duration::from_secs(20), cx);
        put("example-value-2", cx);
        wait(Duration::from_secs(20), cx);
        assert_eq!(held(cx).as_deref(), Some("example-value-2"));
        wait(Duration::from_secs(10), cx);
        assert_eq!(held(cx), None);
        assert!(!is_held(cx), "the value is kept after it was cleared");
    }

    #[gpui::test]
    fn a_copy_that_did_not_take_leaves_the_one_before_it_to_its_own_time(cx: &TestAppContext) {
        assert!(put("example-value-1", cx));
        wait(Duration::from_secs(20), cx);
        cx.update(|cx| cx.set_global(Behind));
        assert!(!put("example-value-2", cx));
        cx.update(|cx| {
            cx.remove_global::<Behind>();
        });
        assert_eq!(held(cx).as_deref(), Some("example-value-1"));
        wait(Duration::from_secs(10), cx);
        assert_eq!(held(cx), None);
    }

    #[gpui::test]
    fn a_copy_that_took_is_cleared_also_when_the_one_before_it_was_read_after_it(
        cx: &TestAppContext,
    ) {
        for by_a_lock in [false, true] {
            put("example-value-1", cx);
            cx.update(|cx| cx.set_global(Late("example-value-1")));
            assert!(!put("example-value-2", cx));
            cx.update(|cx| {
                cx.remove_global::<Late>();
            });
            assert_eq!(held(cx).as_deref(), Some("example-value-2"));
            if by_a_lock {
                cx.update(forget);
            } else {
                wait(HOLDS, cx);
            }
            assert_eq!(held(cx), None);
            assert!(!is_held(cx), "a value is kept after it was cleared");
        }
    }

    #[gpui::test]
    fn a_clear_at_once_that_did_not_take_does_not_wait_for_the_time_of_the_copy(
        cx: &TestAppContext,
    ) {
        put("example-value-1", cx);
        cx.update(|cx| cx.set_global(Behind));
        cx.update(forget);
        cx.update(|cx| {
            cx.remove_global::<Behind>();
        });
        assert_eq!(held(cx).as_deref(), Some("example-value-1"));
        wait(AGAIN, cx);
        assert_eq!(held(cx), None);
    }

    #[gpui::test]
    fn a_clear_that_did_not_take_is_tried_again_until_it_does(cx: &TestAppContext) {
        put("example-value-1", cx);
        cx.update(|cx| cx.set_global(Behind));
        wait(HOLDS, cx);
        assert_eq!(held(cx).as_deref(), Some("example-value-1"));
        cx.update(forget);
        wait(AGAIN * 3, cx);
        assert_eq!(held(cx).as_deref(), Some("example-value-1"));
        cx.update(|cx| {
            cx.remove_global::<Behind>();
        });
        wait(AGAIN, cx);
        assert_eq!(held(cx), None);
        assert!(!is_held(cx), "the value is kept after it was cleared");
    }
}
