//! A select: one choice out of a list that opens under it.

use std::rc::Rc;

use gpui::{
    Anchor, App, ClickEvent, Div, ElementId, FocusHandle, InteractiveElement, IntoElement,
    MouseButton, ParentElement, RenderOnce, Role, ScrollHandle, SharedString, Stateful,
    StatefulInteractiveElement, Styled, Window, anchored, deferred, div, prelude::FluentBuilder,
    px,
};

use crate::atoms::{Icon, IconName};
use crate::molecules::{Cursor, ListRow};
use crate::{Dismiss, FocusNext, FocusPrev, Handler, theme};

/// Where the focus of a select goes: kept by whoever keeps whether it is open, since a select
/// keeps nothing between two frames.
///
/// The list is drawn over the page, after everything else, and so Tab would reach it last. The
/// focus is put in it when it opens, and back on the select when it closes.
#[derive(Clone)]
pub struct SelectFocus {
    /// The select itself, closed or open.
    pub trigger: FocusHandle,
    /// Where the keyboard is in the open list.
    pub menu: Cursor<ScrollHandle>,
}

impl SelectFocus {
    /// The focus of one select.
    #[must_use]
    pub fn new(cx: &App) -> Self {
        Self {
            trigger: cx.focus_handle(),
            menu: Cursor::new(cx),
        }
    }

    /// Puts the focus where a select that has just been opened, or closed, has it.
    pub fn follow(&self, open: bool, window: &mut Window, cx: &mut App) {
        if open {
            self.menu.focus(window, cx);
        } else {
            window.focus(&self.trigger, cx);
        }
    }
}

/// The width of the open list, in pixels.
const MENU_WIDTH: f32 = 240.0;
/// The height the open list scrolls beyond, in pixels.
const MENU_MAX_HEIGHT: f32 = 240.0;

/// One thing that can be chosen.
#[derive(Clone)]
pub struct Choice {
    /// What a selection reports. Unique among the choices.
    pub id: SharedString,
    /// What the choice shows.
    pub label: SharedString,
}

/// A select. It keeps no state: it draws `selected` and `open`, and reports what a click asks
/// for. The first row of its list chooses nothing, and reads as the placeholder.
///
/// With a [`SelectFocus`], in the open list Up and Down move between the rows, Enter or Space
/// chooses the one the keyboard is on, and Escape and Tab ask to close the list.
#[derive(IntoElement)]
pub struct Select {
    id: ElementId,
    choices: Vec<Choice>,
    selected: Option<SharedString>,
    placeholder: SharedString,
    open: bool,
    menu_width: f32,
    focus: Option<SelectFocus>,
    on_toggle: Option<Handler<bool>>,
    on_pick: Option<Handler<Option<SharedString>>>,
}

impl Select {
    /// A closed select with nothing chosen. `id` must be unique among its siblings.
    #[must_use]
    pub fn new(
        id: impl Into<ElementId>,
        choices: Vec<Choice>,
        placeholder: impl Into<SharedString>,
    ) -> Self {
        Self {
            id: id.into(),
            choices,
            selected: None,
            placeholder: placeholder.into(),
            open: false,
            menu_width: MENU_WIDTH,
            focus: None,
            on_toggle: None,
            on_pick: None,
        }
    }

    /// Marks the choice with this id.
    #[must_use]
    pub fn selected(mut self, id: Option<SharedString>) -> Self {
        self.selected = id;
        self
    }

    /// Sets the width of the open list, in pixels, for choices longer than its own holds.
    #[must_use]
    pub const fn menu_width(mut self, width: f32) -> Self {
        self.menu_width = width;
        self
    }

    /// Draws the list under the select.
    #[must_use]
    pub const fn open(mut self, open: bool) -> Self {
        self.open = open;
        self
    }

    /// Sets where the focus of the select is, for [`SelectFocus::follow`] to move it.
    #[must_use]
    pub fn focus(mut self, focus: SelectFocus) -> Self {
        self.focus = Some(focus);
        self
    }

    /// Sets what runs when the person asks to open the list (`true`) or to close it (`false`).
    #[must_use]
    pub fn on_toggle(mut self, action: impl Fn(&bool, &mut Window, &mut App) + 'static) -> Self {
        self.on_toggle = Some(Rc::new(action));
        self
    }

    /// Sets what runs on a click in the list, with the id of the choice, or `None` for the row
    /// that chooses nothing. The list stays open until `open` says otherwise.
    #[must_use]
    pub fn on_select(
        mut self,
        action: impl Fn(&Option<SharedString>, &mut Window, &mut App) + 'static,
    ) -> Self {
        self.on_pick = Some(Rc::new(action));
        self
    }
}

/// The select as it is drawn closed: what is chosen, and the arrow that opens the list.
fn trigger(
    shown: SharedString,
    color: theme::Rgb,
    open: bool,
    on_trigger: Option<FocusHandle>,
    on_toggle: Option<Handler<bool>>,
) -> impl IntoElement {
    div()
        .id("trigger")
        .debug_selector(|| "select".to_owned())
        // The tab stop of an element that tracks a handle is the one of the handle.
        .when_some(on_trigger, |trigger, handle| {
            trigger.track_focus(&handle.tab_stop(true))
        })
        .role(Role::ComboBox)
        .aria_expanded(open)
        .tab_index(0)
        .h(px(theme::CONTROL_HEIGHT))
        .w_full()
        .px_2()
        .flex()
        .items_center()
        .justify_between()
        .gap_2()
        .rounded_md()
        .border_1()
        .border_color(theme::BORDER)
        .bg(theme::SURFACE)
        .cursor_pointer()
        .focus_visible(|style| style.border_color(theme::FOCUS))
        .child(
            div()
                .flex_1()
                .min_w_0()
                .truncate()
                .text_sm()
                .text_color(color)
                .child(shown),
        )
        .child(Icon::new(IconName::ChevronDown).muted())
        .when_some(on_toggle, |trigger, action| {
            let press = action.clone();
            trigger
                // A press on the select while its list is open is a press outside the list,
                // which closes it. The press opens a closed one only, or it would open it again.
                .on_mouse_down(MouseButton::Left, move |_, window, cx| {
                    if !open {
                        // The focus is put by whoever keeps the select, not left on it.
                        window.prevent_default();
                        press(&true, window, cx);
                    }
                })
                .on_click(move |event: &ClickEvent, window, cx| {
                    if event.is_keyboard() {
                        action(&!open, window, cx);
                    }
                })
        })
}

/// The open list: its rows in a box that scrolls, and that asks to close for a press outside
/// it and for Tab.
fn menu(rows: Vec<ListRow>, width: f32, on_toggle: Option<Handler<bool>>) -> Stateful<Div> {
    div()
        .id("menu")
        .occlude()
        .w(px(width))
        .max_h(px(MENU_MAX_HEIGHT))
        .mt_1()
        .p_1()
        .flex()
        .flex_col()
        .gap_1()
        .overflow_y_scroll()
        .rounded_md()
        .border_1()
        .border_color(theme::BORDER)
        .bg(theme::SURFACE)
        .shadow_lg()
        .children(rows)
        .when_some(on_toggle, |menu, action| {
            let leave = action.clone();
            let back = action.clone();
            menu.on_mouse_down_out(move |_, window, cx| action(&false, window, cx))
                // Tab leaves the list, which does not stay open behind the focus.
                .on_action(move |_: &FocusNext, window, cx| leave(&false, window, cx))
                .on_action(move |_: &FocusPrev, window, cx| back(&false, window, cx))
        })
}

impl RenderOnce for Select {
    fn render(self, window: &mut Window, _cx: &mut App) -> impl IntoElement {
        let open = self.open;
        let chosen = self
            .choices
            .iter()
            .find(|choice| Some(&choice.id) == self.selected.as_ref())
            .map(|choice| choice.label.clone());
        let (shown, color) = chosen.map_or_else(
            || (self.placeholder.clone(), theme::TEXT_MUTED),
            |label| (label, theme::TEXT),
        );
        let nothing = Choice {
            id: SharedString::default(),
            label: self.placeholder,
        };
        let choices: Vec<(Option<SharedString>, Choice)> = std::iter::once((None, nothing))
            .chain(
                self.choices
                    .into_iter()
                    .map(|choice| (Some(choice.id.clone()), choice)),
            )
            .collect();
        let (on_trigger, cursor) = self.focus.map(|focus| (focus.trigger, focus.menu)).unzip();
        // The list opens with the keyboard on the row that is chosen.
        let chosen_row = choices
            .iter()
            .position(|(value, _)| *value == self.selected);
        let on_open = cursor.clone().zip(chosen_row).zip(self.on_toggle.clone());
        let on_toggle: Option<Handler<bool>> = match on_open {
            Some(((cursor, row), action)) => Some(Rc::new(move |open, window, cx| {
                if *open {
                    cursor.set(row);
                }
                action(open, window, cx);
            })),
            None => self.on_toggle.clone(),
        };
        let trigger = trigger(shown, color, open, on_trigger, on_toggle);
        let values: Vec<Option<SharedString>> =
            choices.iter().map(|(value, _)| value.clone()).collect();
        let rows: Vec<ListRow> = choices
            .into_iter()
            .enumerate()
            .map(|(index, (value, choice))| {
                let on_select = self.on_pick.clone();
                let on = cursor.as_ref().is_some_and(|at| at.is_on(index, window));
                ListRow::new(index, choice.label)
                    .cursor(on)
                    .selected(value == self.selected)
                    .when_some(on_select, |row, action| {
                        row.on_click(move |_, window, cx| action(&value, window, cx))
                    })
            })
            .collect();
        let menu = menu(rows, self.menu_width, self.on_toggle.clone());
        let menu = match cursor {
            Some(cursor) => {
                let scroll = cursor.scroll.clone();
                let on_pick = self.on_pick.clone();
                cursor.over(
                    menu.track_scroll(&scroll),
                    values.len(),
                    window,
                    move |row| scroll.scroll_to_item(row),
                    move |row, window, cx| {
                        if let (Some(value), Some(action)) = (values.get(row), &on_pick) {
                            action(value, window, cx);
                        }
                    },
                )
            }
            None => menu,
        };
        div()
            .id(self.id)
            .when_some(self.on_toggle.filter(|_| open), |select, action| {
                select.on_action(move |_: &Dismiss, window, cx| action(&false, window, cx))
            })
            .w_full()
            .flex()
            .flex_col()
            .child(trigger)
            // The list is drawn over what follows the select and takes no room. It is laid out
            // from this empty box, which sits just under the trigger.
            .when(open, |select| {
                select.child(
                    div().w_full().h_0().child(deferred(
                        anchored()
                            .anchor(Anchor::TopLeft)
                            .snap_to_window()
                            .child(menu),
                    )),
                )
            })
    }
}
