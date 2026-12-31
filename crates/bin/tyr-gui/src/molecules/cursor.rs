//! The row of a list that the keyboard is on.

use std::cell::Cell;
use std::rc::Rc;

use gpui::{App, FocusHandle, InteractiveElement, Window};

use crate::{RowChoose, RowDown, RowUp};

/// Where the keyboard is in a list. The list is one stop of Tab: Up and Down move from a row to
/// the next, as far as the first and the last, and Enter or Space chooses the row.
///
/// A list keeps nothing between two frames, so whoever keeps what it shows keeps its cursor. A
/// stop of Tab on each row would leave out the rows a long list does not build, the ones out of
/// view, and gpui brings no row into view for the focus it takes.
///
/// `Scroll` is what scrolls the list: a `ScrollHandle` for one that builds every row, and a
/// `UniformListScrollHandle` for one that builds only the rows in view.
#[derive(Clone)]
pub struct Cursor<Scroll> {
    focus: FocusHandle,
    row: Rc<Cell<usize>>,
    /// Whether the list had the focus when it was last drawn.
    focused: Rc<Cell<bool>>,
    /// The scroll of the list.
    pub scroll: Scroll,
}

impl<Scroll: Clone + Default + 'static> Cursor<Scroll> {
    /// A cursor on the first row of a list.
    #[must_use]
    pub fn new(cx: &App) -> Self {
        Self {
            // The stop of Tab of an element that tracks a handle is the one of the handle.
            focus: cx.focus_handle().tab_stop(true),
            row: Rc::default(),
            focused: Rc::default(),
            scroll: Scroll::default(),
        }
    }

    /// Puts the focus on the list.
    pub fn focus(&self, window: &mut Window, cx: &mut App) {
        window.focus(&self.focus, cx);
    }

    /// The focus of the list, for what stands in for its rows and has to keep it.
    #[must_use]
    pub fn handle(&self) -> FocusHandle {
        self.focus.clone()
    }

    /// The row the cursor is on.
    #[must_use]
    pub fn row(&self) -> usize {
        self.row.get()
    }

    /// Puts the cursor on `row`: for a row that was clicked, and for a list that changed.
    pub fn set(&self, row: usize) {
        self.row.set(row);
    }

    /// Whether `row` is drawn as the one the keyboard is on. A list that the pointer is used in
    /// shows no cursor.
    #[must_use]
    pub fn is_on(&self, row: usize, window: &Window) -> bool {
        self.row() == row && self.focus.is_focused(window) && window.last_input_was_keyboard()
    }

    /// Makes `list` the stop of Tab of its `count` rows. `reveal` brings a row into view, and
    /// `choose` runs for the row Enter or Space is pressed on.
    ///
    /// The row the cursor is on is brought into view when the keyboard comes to the list and
    /// for each key the list answers: the pointer may have scrolled it away.
    #[must_use]
    pub fn over<E: InteractiveElement>(
        &self,
        list: E,
        count: usize,
        window: &Window,
        reveal: impl Fn(usize) + 'static,
        choose: impl Fn(usize, &mut Window, &mut App) + 'static,
    ) -> E {
        let end = count.saturating_sub(1);
        // The list may be shorter than it was when the cursor was last moved.
        self.set(self.row().min(end));
        let focused = self.focus.is_focused(window);
        let was_focused = self.focused.replace(focused);
        if focused && !was_focused && window.last_input_was_keyboard() {
            reveal(self.row());
        }
        let reveal = Rc::new(reveal);
        let moved = |to: fn(usize, usize) -> usize| {
            let cursor = self.clone();
            let reveal = reveal.clone();
            move |window: &mut Window| {
                let row = to(cursor.row(), end);
                cursor.set(row);
                reveal(row);
                window.refresh();
            }
        };
        let down = moved(|row, end| row.saturating_add(1).min(end));
        let up = moved(|row, _| row.saturating_sub(1));
        let stay = moved(|row, _| row);
        let cursor = self.clone();
        list.track_focus(&self.focus)
            .key_context(crate::ROWS_CONTEXT)
            .on_action(move |_: &RowDown, window, _| down(window))
            .on_action(move |_: &RowUp, window, _| up(window))
            .on_action(move |_: &RowChoose, window, cx| {
                stay(window);
                choose(cursor.row(), window, cx);
            })
    }
}
