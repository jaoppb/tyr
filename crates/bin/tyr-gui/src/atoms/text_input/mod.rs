//! The single-line text field. gpui ships none, so this is the view, the element that draws its
//! line ([`element`]) and the editing rules ([`edit`]).

mod edit;
mod element;

use std::ops::Range;

use gpui::{
    App, Bounds, ClipboardItem, Context, CursorStyle, EntityInputHandler, EventEmitter,
    FocusHandle, Focusable, InteractiveElement, IntoElement, KeyBinding, MouseButton,
    MouseDownEvent, MouseMoveEvent, MouseUpEvent, ParentElement, Pixels, Point, Render, ShapedLine,
    SharedString, Styled, UTF16Selection, Window, div, point, prelude::FluentBuilder, px,
};

use zeroize::Zeroizing;

use crate::clipboard;
use crate::theme;
use edit::Editor;
use element::TextElement;

unit_actions!(
    text_input,
    [
        /// Deletes the selection, or the grapheme before the cursor.
        Backspace,
        /// Deletes the selection, or the grapheme after the cursor.
        Delete,
        /// Moves the cursor one grapheme left.
        Left,
        /// Moves the cursor one grapheme right.
        Right,
        /// Extends the selection one grapheme left.
        SelectLeft,
        /// Extends the selection one grapheme right.
        SelectRight,
        /// Selects the whole text.
        SelectAll,
        /// Moves the cursor to the start.
        Home,
        /// Moves the cursor to the end.
        End,
        /// Replaces the selection with the text of the clipboard.
        Paste,
        /// Moves the selection to the clipboard.
        Cut,
        /// Copies the selection to the clipboard.
        CopySelection,
        /// Reports that the person is done with the field.
        Submit
    ]
);

const KEY_CONTEXT: &str = "TextInput";

/// Binds the editing keys of every field.
pub fn bind_keys(cx: &mut App) {
    let context = Some(KEY_CONTEXT);
    let (select_all, paste, copy, cut) = if cfg!(target_os = "macos") {
        ("cmd-a", "cmd-v", "cmd-c", "cmd-x")
    } else {
        ("ctrl-a", "ctrl-v", "ctrl-c", "ctrl-x")
    };
    cx.bind_keys([
        KeyBinding::new("backspace", Backspace, context),
        KeyBinding::new("delete", Delete, context),
        KeyBinding::new("left", Left, context),
        KeyBinding::new("right", Right, context),
        KeyBinding::new("shift-left", SelectLeft, context),
        KeyBinding::new("shift-right", SelectRight, context),
        KeyBinding::new("home", Home, context),
        KeyBinding::new("end", End, context),
        KeyBinding::new("enter", Submit, context),
        KeyBinding::new(select_all, SelectAll, context),
        KeyBinding::new(paste, Paste, context),
        KeyBinding::new(copy, CopySelection, context),
        KeyBinding::new(cut, Cut, context),
    ]);
}

/// What a field tells whoever subscribed to it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TextInputEvent {
    /// The text changed.
    Changed,
    /// Enter was pressed.
    Submitted,
}

/// What a field holds, which decides what leaves it.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Mode {
    /// What is typed and is no secret: a server, an email, a search.
    Plain,
    /// A secret that is typed and read on the screen, as the code of a second factor. It is not
    /// given to the input method, and what is copied from it leaves the clipboard by itself.
    Sensitive,
    /// A secret that is typed blind, as a password: one mask per grapheme, and nothing of it
    /// for the clipboard or the input method.
    Concealed,
    /// A value that is read and not edited.
    Shown,
}

/// A single-line text field. Whatever it holds, its buffer is wiped on every edit and when it
/// is dropped.
///
/// A concealed field ([`TextInput::concealed`]) draws one mask per grapheme and gives its text
/// to neither the clipboard nor the input method. A sensitive one ([`TextInput::sensitive`])
/// shows its text and gives it to no input method; its selection is copied as a secret is
/// (`TM-LEAK-8`).
///
/// A shown text ([`TextInput::shown`]) is a value that is read: it can be selected and its
/// selection copied, and nothing edits it.
pub struct TextInput {
    focus_handle: FocusHandle,
    editor: Editor,
    placeholder: SharedString,
    mode: Mode,
    /// The last painted line, with the revision of the text it was shaped from.
    last_layout: Option<(u64, ShapedLine)>,
    last_bounds: Option<Bounds<Pixels>>,
    scroll: Pixels,
    selecting: bool,
}

impl EventEmitter<TextInputEvent> for TextInput {}

impl TextInput {
    /// An empty field that Tab stops at.
    #[must_use]
    pub fn new(cx: &mut Context<Self>) -> Self {
        Self {
            focus_handle: cx.focus_handle().tab_stop(true),
            editor: Editor::new(),
            placeholder: SharedString::default(),
            mode: Mode::Plain,
            last_layout: None,
            last_bounds: None,
            scroll: px(0.0),
            selecting: false,
        }
    }

    /// `text` as a value that is read and not edited, drawn as a line of text with no box. A
    /// click selects in it, two select all of it, and the selection is copied as a field of an
    /// item is: it leaves the clipboard by itself (`TM-LEAK-8`). Tab does not stop at it.
    #[must_use]
    pub fn shown(text: &str, cx: &mut Context<Self>) -> Self {
        let mut input = Self::new(cx);
        input.focus_handle = cx.focus_handle();
        input.mode = Mode::Shown;
        input.editor.replace(None, text);
        // The line starts at the start of the text, not where an edit would go on.
        input.editor.move_to(0);
        input
    }

    /// Sets what an empty field shows.
    #[must_use]
    pub fn placeholder(mut self, text: impl Into<SharedString>) -> Self {
        self.placeholder = text.into();
        self
    }

    /// Makes the field hide its text, as for a password.
    #[must_use]
    pub const fn concealed(mut self) -> Self {
        self.mode = Mode::Concealed;
        self
    }

    /// Makes the field one of a secret that is read while it is typed, as a one-time code.
    #[must_use]
    pub const fn sensitive(mut self) -> Self {
        self.mode = Mode::Sensitive;
        self
    }

    const fn masked(&self) -> bool {
        matches!(self.mode, Mode::Concealed)
    }

    const fn read_only(&self) -> bool {
        matches!(self.mode, Mode::Shown)
    }

    /// The text of the field.
    #[must_use]
    pub fn text(&self) -> &str {
        self.editor.text()
    }

    /// Whether the field has no text.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.editor.text().is_empty()
    }

    /// Replaces the whole text and puts the cursor at its end. The field holds one line: a line
    /// break of `text` becomes a space, as when it is pasted.
    pub fn set_text(&mut self, text: &str, cx: &mut Context<Self>) {
        self.editor.clear();
        self.editor.replace(None, text);
        self.last_layout = None;
        Self::changed(cx);
    }

    /// Empties the field. The line that was drawn of it goes at once, and not with the next frame.
    pub fn clear(&mut self, cx: &mut Context<Self>) {
        self.editor.clear();
        self.last_layout = None;
        Self::changed(cx);
    }

    fn changed(cx: &mut Context<Self>) {
        cx.emit(TextInputEvent::Changed);
        cx.notify();
    }

    fn moved(&self, window: &Window, cx: &mut Context<Self>) {
        window.notify_text_selection_changed(&self.focus_handle);
        cx.notify();
    }

    fn edited(&self, window: &Window, cx: &mut Context<Self>) {
        window.notify_text_input_changed(&self.focus_handle);
        Self::changed(cx);
    }

    fn backspace(&mut self, _: &Backspace, window: &mut Window, cx: &mut Context<Self>) {
        if !self.read_only() && self.editor.delete_backward() {
            self.edited(window, cx);
        }
    }

    fn delete(&mut self, _: &Delete, window: &mut Window, cx: &mut Context<Self>) {
        if !self.read_only() && self.editor.delete_forward() {
            self.edited(window, cx);
        }
    }

    fn left(&mut self, _: &Left, window: &mut Window, cx: &mut Context<Self>) {
        let selected = self.editor.selected();
        let target = if selected.is_empty() {
            self.editor.previous_boundary(selected.start)
        } else {
            selected.start
        };
        self.editor.move_to(target);
        self.moved(window, cx);
    }

    fn right(&mut self, _: &Right, window: &mut Window, cx: &mut Context<Self>) {
        let selected = self.editor.selected();
        let target = if selected.is_empty() {
            self.editor.next_boundary(selected.end)
        } else {
            selected.end
        };
        self.editor.move_to(target);
        self.moved(window, cx);
    }

    fn select_left(&mut self, _: &SelectLeft, window: &mut Window, cx: &mut Context<Self>) {
        let target = self.editor.previous_boundary(self.editor.cursor());
        self.editor.select_to(target);
        self.moved(window, cx);
    }

    fn select_right(&mut self, _: &SelectRight, window: &mut Window, cx: &mut Context<Self>) {
        let target = self.editor.next_boundary(self.editor.cursor());
        self.editor.select_to(target);
        self.moved(window, cx);
    }

    fn select_all(&mut self, _: &SelectAll, window: &mut Window, cx: &mut Context<Self>) {
        self.editor.select_all();
        self.moved(window, cx);
    }

    fn home(&mut self, _: &Home, window: &mut Window, cx: &mut Context<Self>) {
        self.editor.move_to(0);
        self.moved(window, cx);
    }

    fn end(&mut self, _: &End, window: &mut Window, cx: &mut Context<Self>) {
        self.editor.move_to(self.editor.text().len());
        self.moved(window, cx);
    }

    fn paste(&mut self, _: &Paste, window: &mut Window, cx: &mut Context<Self>) {
        if self.read_only() {
            return;
        }
        let Some(text) = cx.read_from_clipboard().and_then(|item| item.text()) else {
            return;
        };
        self.editor.replace(None, &Zeroizing::new(text));
        self.edited(window, cx);
    }

    fn copy(&mut self, _: &CopySelection, _: &mut Window, cx: &mut Context<Self>) {
        self.copy_selected(cx);
    }

    /// Puts the selection on the clipboard, unless the field gives nothing to it. Only what a
    /// plain field holds stays there: anything else leaves the clipboard by itself. Says
    /// whether something was copied.
    fn copy_selected(&self, cx: &mut Context<Self>) -> bool {
        if self.masked() || self.editor.selected().is_empty() {
            return false;
        }
        let selected = self.editor.selected_text().to_owned();
        if self.mode == Mode::Plain {
            cx.write_to_clipboard(ClipboardItem::new_string(selected));
            true
        } else {
            clipboard::copy(Zeroizing::new(selected), cx)
        }
    }

    fn cut(&mut self, _: &Cut, window: &mut Window, cx: &mut Context<Self>) {
        if self.read_only() || !self.copy_selected(cx) {
            return;
        }
        self.editor.replace(None, "");
        self.edited(window, cx);
    }

    fn on_mouse_down(
        &mut self,
        event: &MouseDownEvent,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        self.selecting = true;
        window.focus(&self.focus_handle, cx);
        let offset = self.offset_at(event.position);
        if self.read_only() && event.click_count > 1 {
            self.selecting = false;
            self.editor.select_all();
        } else if event.modifiers.shift {
            self.editor.select_to(offset);
        } else {
            self.editor.move_to(offset);
        }
        self.moved(window, cx);
    }

    const fn on_mouse_up(&mut self, _: &MouseUpEvent, _: &mut Window, _: &mut Context<Self>) {
        self.selecting = false;
    }

    fn on_mouse_move(
        &mut self,
        event: &MouseMoveEvent,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        if self.selecting {
            let offset = self.offset_at(event.position);
            self.editor.select_to(offset);
            self.moved(window, cx);
        }
    }

    /// The offset in the text of a position in the window. Until a changed text is drawn again
    /// the line on screen is of another text, and a click on it moves nothing.
    fn offset_at(&self, position: Point<Pixels>) -> usize {
        let (Some(bounds), Some(line)) = (self.last_bounds, self.current_layout()) else {
            return self.editor.cursor();
        };
        let shown = line.closest_index_for_x(position.x - bounds.left() + self.scroll);
        self.editor.text_offset(shown, self.masked())
    }

    /// The last painted line, when it still shows the current text. The line of an empty field
    /// is its placeholder, which is no text of the field.
    fn current_layout(&self) -> Option<&ShapedLine> {
        self.last_layout
            .as_ref()
            .filter(|(revision, _)| {
                *revision == self.editor.revision() && !self.editor.text().is_empty()
            })
            .map(|(_, line)| line)
    }

    fn x_of(&self, line: &ShapedLine, offset: usize) -> Pixels {
        line.x_for_index(self.editor.display_offset(offset, self.masked())) - self.scroll
    }
}

impl EntityInputHandler for TextInput {
    fn text_for_range(
        &mut self,
        range_utf16: Range<usize>,
        actual_range: &mut Option<Range<usize>>,
        _window: &mut Window,
        _cx: &mut Context<Self>,
    ) -> Option<String> {
        // Only what is no secret is read back by an input method, which may keep or send it.
        if self.mode != Mode::Plain {
            return None;
        }
        let range = self.editor.range_from_utf16(&range_utf16);
        actual_range.replace(self.editor.range_to_utf16(&range));
        Some(self.editor.text()[range].to_owned())
    }

    fn selected_text_range(
        &mut self,
        _ignore_disabled_input: bool,
        _window: &mut Window,
        _cx: &mut Context<Self>,
    ) -> Option<UTF16Selection> {
        Some(UTF16Selection {
            range: self.editor.range_to_utf16(&self.editor.selected()),
            reversed: self.editor.reversed(),
        })
    }

    fn set_selected_text_range(
        &mut self,
        range_utf16: Range<usize>,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let range = self.editor.range_from_utf16(&range_utf16);
        self.editor.set_selected(range);
        self.moved(window, cx);
    }

    fn text_length_utf16(
        &mut self,
        _window: &mut Window,
        _cx: &mut Context<Self>,
    ) -> Option<usize> {
        Some(self.editor.len_utf16())
    }

    fn marked_text_range(
        &self,
        _window: &mut Window,
        _cx: &mut Context<Self>,
    ) -> Option<Range<usize>> {
        self.editor
            .marked()
            .map(|range| self.editor.range_to_utf16(&range))
    }

    fn unmark_text(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        self.editor.unmark();
        window.notify_text_input_changed(&self.focus_handle);
        cx.notify();
    }

    fn replace_text_in_range(
        &mut self,
        range_utf16: Option<Range<usize>>,
        new_text: &str,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let range = range_utf16.map(|range| self.editor.range_from_utf16(&range));
        self.editor.replace(range, new_text);
        self.edited(window, cx);
    }

    fn replace_and_mark_text_in_range(
        &mut self,
        range_utf16: Option<Range<usize>>,
        new_text: &str,
        new_selected_range_utf16: Option<Range<usize>>,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let range = range_utf16.map(|range| self.editor.range_from_utf16(&range));
        self.editor
            .replace_and_mark(range, new_text, new_selected_range_utf16);
        self.edited(window, cx);
    }

    fn bounds_for_range(
        &mut self,
        range_utf16: Range<usize>,
        bounds: Bounds<Pixels>,
        _window: &mut Window,
        _cx: &mut Context<Self>,
    ) -> Option<Bounds<Pixels>> {
        let line = self.current_layout()?;
        let range = self.editor.range_from_utf16(&range_utf16);
        Some(Bounds::from_corners(
            point(bounds.left() + self.x_of(line, range.start), bounds.top()),
            point(bounds.left() + self.x_of(line, range.end), bounds.bottom()),
        ))
    }

    fn selection_bounds_for_range(
        &mut self,
        range_utf16: Range<usize>,
        bounds: Bounds<Pixels>,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) -> Vec<Bounds<Pixels>> {
        self.bounds_for_range(range_utf16, bounds, window, cx)
            .into_iter()
            .collect()
    }

    fn character_index_for_point(
        &mut self,
        point: Point<Pixels>,
        _window: &mut Window,
        _cx: &mut Context<Self>,
    ) -> Option<usize> {
        let local = self.last_bounds?.localize(&point)?;
        let line = self.current_layout()?;
        let shown = line.closest_index_for_x(local.x + self.scroll);
        let offset = self.editor.text_offset(shown, self.masked());
        Some(self.editor.offset_to_utf16(offset))
    }
}

impl Focusable for TextInput {
    fn focus_handle(&self, _: &App) -> FocusHandle {
        self.focus_handle.clone()
    }
}

impl Render for TextInput {
    fn render(&mut self, window: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        let border = if self.focus_handle.is_focused(window) {
            theme::FOCUS
        } else {
            theme::BORDER
        };
        div()
            .key_context(KEY_CONTEXT)
            .track_focus(&self.focus_handle)
            .cursor(CursorStyle::IBeam)
            .on_action(cx.listener(Self::backspace))
            .on_action(cx.listener(Self::delete))
            .on_action(cx.listener(Self::left))
            .on_action(cx.listener(Self::right))
            .on_action(cx.listener(Self::select_left))
            .on_action(cx.listener(Self::select_right))
            .on_action(cx.listener(Self::select_all))
            .on_action(cx.listener(Self::home))
            .on_action(cx.listener(Self::end))
            .on_action(cx.listener(Self::paste))
            .on_action(cx.listener(Self::cut))
            .on_action(cx.listener(Self::copy))
            .on_action(cx.listener(|_, _: &Submit, _, cx| cx.emit(TextInputEvent::Submitted)))
            .on_mouse_down(MouseButton::Left, cx.listener(Self::on_mouse_down))
            .on_mouse_up(MouseButton::Left, cx.listener(Self::on_mouse_up))
            .on_mouse_up_out(MouseButton::Left, cx.listener(Self::on_mouse_up))
            .on_mouse_move(cx.listener(Self::on_mouse_move))
            .w_full()
            .when(!self.read_only(), |field| {
                field
                    .h(px(theme::CONTROL_HEIGHT))
                    .px_2()
                    .flex()
                    .items_center()
                    .rounded_md()
                    .border_1()
                    .border_color(border)
                    .bg(theme::SURFACE)
            })
            .text_sm()
            .text_color(theme::TEXT)
            .line_height(px(20.0))
            .child(TextElement { input: cx.entity() })
    }
}

#[cfg(test)]
mod tests {
    use gpui::{Entity, TestAppContext, VisualTestContext};

    use super::*;

    fn focused_field(
        cx: &mut TestAppContext,
        concealed: bool,
    ) -> (Entity<TextInput>, &mut VisualTestContext) {
        let mode = if concealed {
            Mode::Concealed
        } else {
            Mode::Plain
        };
        field_of(mode, cx)
    }

    fn field_of(
        mode: Mode,
        cx: &mut TestAppContext,
    ) -> (Entity<TextInput>, &mut VisualTestContext) {
        cx.update(crate::init);
        let (input, cx) = cx.add_window_view(|_, cx| {
            let input = TextInput::new(cx);
            match mode {
                Mode::Concealed => input.concealed(),
                Mode::Sensitive => input.sensitive(),
                Mode::Plain | Mode::Shown => input,
            }
        });
        input.update_in(cx, |input, window, cx| {
            window.focus(&input.focus_handle, cx);
        });
        (input, cx)
    }

    fn text(input: &Entity<TextInput>, cx: &VisualTestContext) -> String {
        input.read_with(cx, |input, _| input.text().to_owned())
    }

    fn clipboard(cx: &VisualTestContext) -> Option<String> {
        cx.read_from_clipboard().and_then(|item| item.text())
    }

    #[gpui::test]
    fn a_click_on_a_line_that_shows_a_longer_text_than_the_field_holds_moves_nothing(
        cx: &mut TestAppContext,
    ) {
        let (input, cx) = focused_field(cx, false);
        let long = "a text much longer than the one that follows it";
        cx.simulate_input(long);
        input.update_in(cx, |input, window, cx| {
            let end = input.last_bounds.expect("the field was drawn").top_right();
            // Before the next frame, as a click that comes between an edit and its drawing.
            input.replace_text_in_range(Some(0..long.len()), "short", window, cx);
            let click = MouseDownEvent {
                position: end,
                ..MouseDownEvent::default()
            };
            input.on_mouse_down(&click, window, cx);
        });
        cx.simulate_input("er");
        assert_eq!(text(&input, cx), "shorter");
    }

    #[gpui::test]
    fn a_text_that_is_cleared_or_replaced_leaves_no_line_that_was_drawn_of_it(
        cx: &mut TestAppContext,
    ) {
        let (input, cx) = field_of(Mode::Sensitive, cx);
        let replace = |input: &mut TextInput, cx: &mut Context<TextInput>| input.set_text("", cx);
        for forget in [TextInput::clear, replace] {
            cx.simulate_input("123456");
            input.update(cx, |input, cx| {
                assert!(input.last_layout.is_some(), "the field was not drawn");
                forget(input, cx);
                assert!(input.last_layout.is_none(), "the line is kept");
            });
        }
    }

    #[gpui::test]
    fn typing_and_backspace_edit_the_field_and_each_edit_is_reported(cx: &mut TestAppContext) {
        let (input, cx) = focused_field(cx, false);
        let mut events = cx.events(&input);
        cx.simulate_input("hé");
        assert_eq!(text(&input, cx), "hé");
        cx.simulate_keystrokes("backspace");
        assert_eq!(text(&input, cx), "h");
        let mut changes = 0;
        while let Ok(event) = events.try_recv() {
            assert_eq!(event, TextInputEvent::Changed);
            changes += 1;
        }
        assert_eq!(changes, 3);
    }

    #[gpui::test]
    fn enter_reports_that_the_person_is_done_and_changes_nothing(cx: &mut TestAppContext) {
        let (input, cx) = focused_field(cx, false);
        cx.simulate_input("a");
        let mut events = cx.events(&input);
        cx.simulate_keystrokes("enter");
        assert_eq!(events.try_recv().ok(), Some(TextInputEvent::Submitted));
        assert_eq!(text(&input, cx), "a");
    }

    fn shown_text<'a>(
        text: &'static str,
        cx: &'a mut TestAppContext,
    ) -> (Entity<TextInput>, &'a mut VisualTestContext) {
        cx.update(crate::init);
        let (input, cx) = cx.add_window_view(|_, cx| TextInput::shown(text, cx));
        input.update_in(cx, |input, window, cx| {
            window.focus(&input.focus_handle, cx);
        });
        (input, cx)
    }

    #[gpui::test]
    fn a_shown_text_is_selected_and_copied_and_nothing_edits_it(cx: &mut TestAppContext) {
        let (input, cx) = shown_text("alice@example.test", cx);
        cx.write_to_clipboard(ClipboardItem::new_string("pasted".to_owned()));
        cx.simulate_input("typed");
        // Each from where it would take a character away.
        cx.simulate_keystrokes("end backspace home delete");
        cx.dispatch_action(Paste);
        cx.dispatch_action(SelectAll);
        cx.dispatch_action(Cut);
        assert_eq!(text(&input, cx), "alice@example.test");
        assert_eq!(clipboard(cx).as_deref(), Some("pasted"));
        cx.dispatch_action(CopySelection);
        assert_eq!(clipboard(cx).as_deref(), Some("alice@example.test"));
    }

    #[gpui::test]
    fn what_is_copied_from_a_shown_text_leaves_the_clipboard_by_itself(cx: &mut TestAppContext) {
        let (_, cx) = shown_text("alice@example.test", cx);
        cx.simulate_keystrokes("shift-right shift-right");
        cx.dispatch_action(CopySelection);
        assert_eq!(clipboard(cx).as_deref(), Some("al"));
        cx.executor().advance_clock(clipboard::HOLDS);
        cx.run_until_parked();
        assert_eq!(clipboard(cx), None);
    }

    #[gpui::test]
    fn two_clicks_on_a_shown_text_select_all_of_it(cx: &mut TestAppContext) {
        let (input, cx) = shown_text("alice@example.test", cx);
        input.update_in(cx, |input, window, cx| {
            let click = MouseDownEvent {
                click_count: 2,
                ..MouseDownEvent::default()
            };
            input.on_mouse_down(&click, window, cx);
        });
        cx.dispatch_action(CopySelection);
        assert_eq!(clipboard(cx).as_deref(), Some("alice@example.test"));
    }

    #[gpui::test]
    fn a_plain_field_copies_and_cuts_its_selection(cx: &mut TestAppContext) {
        let (input, cx) = focused_field(cx, false);
        cx.simulate_input("public");
        cx.dispatch_action(SelectAll);
        cx.dispatch_action(CopySelection);
        assert_eq!(clipboard(cx).as_deref(), Some("public"));
        cx.dispatch_action(Cut);
        assert_eq!(text(&input, cx), "");
    }

    #[gpui::test]
    fn a_concealed_field_gives_its_text_to_no_clipboard(cx: &mut TestAppContext) {
        let (input, cx) = focused_field(cx, true);
        cx.simulate_input("secret");
        cx.dispatch_action(SelectAll);
        cx.dispatch_action(CopySelection);
        assert_eq!(clipboard(cx), None);
        cx.dispatch_action(Cut);
        assert_eq!(clipboard(cx), None);
        assert_eq!(text(&input, cx), "secret");
    }

    #[gpui::test]
    fn a_concealed_field_gives_its_text_to_no_input_method(cx: &mut TestAppContext) {
        let (concealed, cx) = focused_field(cx, true);
        cx.simulate_input("secret");
        let read = concealed.update_in(cx, |input, window, cx| {
            input.text_for_range(0..6, &mut None, window, cx)
        });
        assert_eq!(read, None);
    }

    #[gpui::test]
    fn a_sensitive_field_is_read_by_no_input_method_and_its_copy_leaves_the_clipboard(
        cx: &mut TestAppContext,
    ) {
        let (input, cx) = field_of(Mode::Sensitive, cx);
        cx.simulate_input("123456");
        let read = input.update_in(cx, |input, window, cx| {
            input.text_for_range(0..6, &mut None, window, cx)
        });
        assert_eq!(read, None);
        cx.dispatch_action(SelectAll);
        cx.dispatch_action(CopySelection);
        assert_eq!(clipboard(cx).as_deref(), Some("123456"));
        cx.executor().advance_clock(clipboard::HOLDS);
        cx.run_until_parked();
        assert_eq!(clipboard(cx), None);
        cx.dispatch_action(Cut);
        assert_eq!(text(&input, cx), "");
        assert_eq!(clipboard(cx).as_deref(), Some("123456"));
        cx.executor().advance_clock(clipboard::HOLDS);
        cx.run_until_parked();
        assert_eq!(clipboard(cx), None);
    }

    #[gpui::test]
    fn a_cut_the_clipboard_may_not_have_taken_leaves_the_text_in_a_sensitive_field(
        cx: &mut TestAppContext,
    ) {
        let (input, cx) = field_of(Mode::Sensitive, cx);
        cx.simulate_input("123456");
        cx.dispatch_action(SelectAll);
        cx.dispatch_action(CopySelection);
        cx.simulate_input("654321");
        cx.dispatch_action(SelectAll);
        cx.update(|_, cx| cx.set_global(clipboard::tests::Behind));
        cx.dispatch_action(Cut);
        assert_eq!(clipboard(cx).as_deref(), Some("123456"));
        assert_eq!(text(&input, cx), "654321");
    }

    #[gpui::test]
    fn what_a_plain_field_copies_stays_on_the_clipboard(cx: &mut TestAppContext) {
        let (_, cx) = focused_field(cx, false);
        cx.simulate_input("public");
        cx.dispatch_action(SelectAll);
        cx.dispatch_action(CopySelection);
        cx.executor().advance_clock(clipboard::HOLDS);
        cx.run_until_parked();
        assert_eq!(clipboard(cx).as_deref(), Some("public"));
    }

    #[gpui::test]
    fn a_click_on_the_placeholder_of_an_empty_field_moves_nothing(cx: &mut TestAppContext) {
        cx.update(crate::init);
        let (input, cx) = cx.add_window_view(|_, cx| {
            TextInput::new(cx).placeholder("a placeholder longer than what is typed")
        });
        cx.run_until_parked();
        input.update_in(cx, |input, window, cx| {
            let end = input.last_bounds.expect("the field was drawn").top_right();
            let click = MouseDownEvent {
                position: end,
                ..MouseDownEvent::default()
            };
            input.on_mouse_down(&click, window, cx);
        });
        cx.simulate_input("ab");
        assert_eq!(text(&input, cx), "ab");
    }

    #[gpui::test]
    fn a_plain_field_gives_the_input_method_the_text_it_asks_for(cx: &mut TestAppContext) {
        let (plain, cx) = focused_field(cx, false);
        cx.simulate_input("public");
        let read = plain.update_in(cx, |input, window, cx| {
            input.text_for_range(0..3, &mut None, window, cx)
        });
        assert_eq!(read.as_deref(), Some("pub"));
    }

    #[gpui::test]
    fn pasting_several_lines_keeps_the_field_on_one_line(cx: &mut TestAppContext) {
        let (input, cx) = focused_field(cx, false);
        cx.write_to_clipboard(ClipboardItem::new_string("one\r\ntwo".to_owned()));
        cx.dispatch_action(Paste);
        assert_eq!(text(&input, cx), "one  two");
    }
}
