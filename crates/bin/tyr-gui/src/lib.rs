//! `tyr_gui`: the graphical client, in the layers of atomic design. An atom is one control, a
//! molecule joins a few atoms into one part of a form or a list, and an organism is a whole region
//! of a window. None of these talks to the agent: each draws what it is given and reports what the
//! person did. A template places organisms in a window, and a page fills one and asks the agent,
//! through [`backend`], for what the person wants.

/// Declares unit actions as `gpui::actions!` does. That macro derives `PartialEq` without `Eq`,
/// which the lints of this workspace refuse.
macro_rules! unit_actions {
    ($namespace:path, [ $( $(#[$attr:meta])* $name:ident ),* $(,)? ]) => {
        $(
            #[derive(Clone, PartialEq, Eq, Default, Debug, gpui::Action)]
            #[action(namespace = $namespace)]
            $(#[$attr])*
            pub struct $name;
        )*
    };
}

pub mod atoms;
pub mod backend;
mod clipboard;
mod launcher;
pub mod molecules;
pub mod organisms;
pub mod pages;
pub mod templates;
pub mod theme;

use std::rc::Rc;

use gpui::{App, InteractiveElement, KeyBinding, Window};

/// What a component runs when the person did something, with what was done.
pub(crate) type Handler<T> = Rc<dyn Fn(&T, &mut Window, &mut App)>;

unit_actions!(
    tyr_gui,
    [
        /// Moves the focus to the next control.
        FocusNext,
        /// Moves the focus to the previous control.
        FocusPrev,
        /// Leaves what is open over the page without choosing in it: a list, a question.
        Dismiss,
        /// Moves the cursor of a list to the row under it.
        RowDown,
        /// Moves the cursor of a list to the row over it.
        RowUp,
        /// Chooses the row the cursor of a list is on.
        RowChoose
    ]
);

/// The key context of a list while the focus is on it: where its cursor answers the keys
/// (`molecules::Cursor`).
pub(crate) const ROWS_CONTEXT: &str = "Rows";

/// Binds the keys of the components. Call it once, before the first window opens.
pub fn init(cx: &mut App) {
    cx.bind_keys([
        KeyBinding::new("tab", FocusNext, None),
        KeyBinding::new("shift-tab", FocusPrev, None),
        KeyBinding::new("down", RowDown, Some(ROWS_CONTEXT)),
        KeyBinding::new("up", RowUp, Some(ROWS_CONTEXT)),
        KeyBinding::new("enter", RowChoose, Some(ROWS_CONTEXT)),
        KeyBinding::new("space", RowChoose, Some(ROWS_CONTEXT)),
        KeyBinding::new("escape", Dismiss, None),
    ]);
    atoms::bind_keys(cx);
    // The clipboard of the system outlives the program, and the timer of a copy does not.
    cx.on_app_quit(|cx| {
        clipboard::forget(cx);
        async {}
    })
    .detach();
}

/// Makes `root` answer Tab and Shift-Tab by moving the focus through the controls under it.
///
/// The keys reach `root` only while the focus is on it or under it: a window in which nothing
/// may be focused has to track a focus of its own on `root`.
#[must_use]
pub fn focus_cycle<E: InteractiveElement>(root: E) -> E {
    root.on_action(|_: &FocusNext, window, cx| window.focus_next(cx))
        .on_action(|_: &FocusPrev, window, cx| window.focus_prev(cx))
}
