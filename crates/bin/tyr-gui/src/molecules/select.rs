//! A select: one choice out of a list that opens under it.

use std::rc::Rc;

use gpui::{
    Anchor, App, ClickEvent, ElementId, FocusHandle, InteractiveElement, IntoElement,
    ParentElement, RenderOnce, Role, SharedString, StatefulInteractiveElement, Styled, Window,
    anchored, deferred, div, prelude::FluentBuilder, px,
};

use crate::atoms::{Icon, IconName};
use crate::molecules::ListRow;
use crate::{Dismiss, Handler, theme};

/// Where the focus of a select goes: kept by whoever keeps whether it is open, since a select
/// keeps nothing between two frames.
///
/// The list is drawn over the page, after everything else, and so Tab would reach it last. The
/// focus is put in it when it opens, and back on the select when it closes.
#[derive(Clone)]
pub struct SelectFocus {
    /// The select itself, closed or open.
    pub trigger: FocusHandle,
    /// The row of the open list that is the chosen one, or its first row.
    pub chosen: FocusHandle,
}

impl SelectFocus {
    /// The focus of one select.
    #[must_use]
    pub fn new(cx: &App) -> Self {
        Self {
            trigger: cx.focus_handle(),
            chosen: cx.focus_handle(),
        }
    }

    /// Puts the focus where a select that has just been opened, or closed, has it.
    pub fn follow(&self, open: bool, window: &mut Window, cx: &mut App) {
        let handle = if open { &self.chosen } else { &self.trigger };
        window.focus(handle, cx);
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
/// In the open list Up and Down move between the rows, Enter chooses the one in focus and
/// Escape asks to close the list.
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
            trigger.on_click(move |_: &ClickEvent, window, cx| action(&!open, window, cx))
        })
}

impl RenderOnce for Select {
    fn render(self, _window: &mut Window, _cx: &mut App) -> impl IntoElement {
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
        let (on_trigger, on_chosen) = self
            .focus
            .map(|focus| (focus.trigger, focus.chosen))
            .unzip();
        let trigger = trigger(shown, color, open, on_trigger, self.on_toggle.clone());
        let nothing = Choice {
            id: SharedString::default(),
            label: self.placeholder,
        };
        let rows = std::iter::once((None, nothing))
            .chain(
                self.choices
                    .into_iter()
                    .map(|choice| (Some(choice.id.clone()), choice)),
            )
            .enumerate()
            .map(|(index, (value, choice))| {
                let on_select = self.on_pick.clone();
                let chosen = value == self.selected;
                let focus = on_chosen.clone().filter(|_| chosen);
                ListRow::new(index, choice.label)
                    .tab_stop()
                    .when_some(focus, ListRow::focus)
                    .selected(chosen)
                    .when_some(on_select, |row, action| {
                        row.on_click(move |_, window, cx| action(&value, window, cx))
                    })
            });
        let menu = div()
            .id("menu")
            .key_context(crate::LIST_CONTEXT)
            .occlude()
            .w(px(self.menu_width))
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
            .when_some(self.on_toggle.clone(), |menu, action| {
                menu.on_mouse_down_out(move |_, window, cx| action(&false, window, cx))
            });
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
