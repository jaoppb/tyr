//! A select: one choice out of a list that opens under it.

use std::rc::Rc;

use gpui::{
    Anchor, App, ClickEvent, ElementId, InteractiveElement, IntoElement, ParentElement, RenderOnce,
    Role, SharedString, StatefulInteractiveElement, Styled, Window, anchored, deferred, div,
    prelude::FluentBuilder, px, rgb,
};

use crate::atoms::{Icon, IconName};
use crate::molecules::ListRow;
use crate::theme;

type OnToggle = Rc<dyn Fn(&bool, &mut Window, &mut App)>;
type OnSelect = Rc<dyn Fn(&Option<SharedString>, &mut Window, &mut App)>;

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
#[derive(IntoElement)]
pub struct Select {
    id: ElementId,
    choices: Vec<Choice>,
    selected: Option<SharedString>,
    placeholder: SharedString,
    open: bool,
    menu_width: f32,
    on_toggle: Option<OnToggle>,
    on_pick: Option<OnSelect>,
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
        let trigger = div()
            .id("trigger")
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
            .border_color(rgb(theme::BORDER))
            .bg(rgb(theme::SURFACE))
            .cursor_pointer()
            .focus_visible(|style| style.border_color(rgb(theme::FOCUS)))
            .child(
                div()
                    .flex_1()
                    .min_w_0()
                    .truncate()
                    .text_sm()
                    .text_color(rgb(color))
                    .child(shown),
            )
            .child(Icon::new(IconName::ChevronDown).muted())
            .when_some(self.on_toggle.clone(), |trigger, action| {
                trigger.on_click(move |_: &ClickEvent, window, cx| action(&!open, window, cx))
            });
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
                ListRow::new(index, choice.label)
                    .tab_stop()
                    .selected(value == self.selected)
                    .when_some(on_select, |row, action| {
                        row.on_click(move |_, window, cx| action(&value, window, cx))
                    })
            });
        let menu = div()
            .id("menu")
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
            .border_color(rgb(theme::BORDER))
            .bg(rgb(theme::SURFACE))
            .shadow_lg()
            .children(rows)
            .when_some(self.on_toggle, |menu, action| {
                menu.on_mouse_down_out(move |_, window, cx| action(&false, window, cx))
            });
        div()
            .id(self.id)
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
