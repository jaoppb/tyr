//! A row of a list: an optional icon, a title, an optional second line, and whether it is the
//! selected one.

use std::rc::Rc;

use gpui::{
    App, ClickEvent, ElementId, FocusHandle, InteractiveElement, IntoElement, ParentElement,
    RenderOnce, SharedString, StatefulInteractiveElement, Styled, Window, div,
    prelude::FluentBuilder, px, transparent_black,
};

use crate::Handler;
use crate::atoms::{Icon, IconName, Label};
use crate::theme;

/// The height of a row with a second line, in pixels.
const TWO_LINE_HEIGHT: f32 = 44.0;

/// A row that can be clicked. It is two lines high with a subtitle, or when it is `tall`.
#[derive(IntoElement)]
pub struct ListRow {
    id: ElementId,
    title: SharedString,
    subtitle: Option<SharedString>,
    icon: Option<IconName>,
    tall: bool,
    tab_stop: bool,
    selected: bool,
    focus: Option<FocusHandle>,
    on_click: Option<Handler<ClickEvent>>,
}

impl ListRow {
    /// A one-line row. `id` must be unique among its siblings.
    #[must_use]
    pub fn new(id: impl Into<ElementId>, title: impl Into<SharedString>) -> Self {
        Self {
            id: id.into(),
            title: title.into(),
            subtitle: None,
            icon: None,
            tall: false,
            tab_stop: false,
            selected: false,
            focus: None,
            on_click: None,
        }
    }

    /// Sets the second line.
    #[must_use]
    pub fn subtitle(mut self, subtitle: impl Into<SharedString>) -> Self {
        self.subtitle = Some(subtitle.into());
        self
    }

    /// Draws an icon before the title.
    #[must_use]
    pub const fn icon(mut self, icon: IconName) -> Self {
        self.icon = Some(icon);
        self
    }

    /// Makes Tab stop at the row, so that Enter and Space click it.
    #[must_use]
    pub const fn tab_stop(mut self) -> Self {
        self.tab_stop = true;
        self
    }

    /// Makes the row two lines high whether it has a subtitle or not, for a list whose rows must
    /// all be of one height.
    #[must_use]
    pub const fn tall(mut self) -> Self {
        self.tall = true;
        self
    }

    /// Marks the row as the selected one of its list.
    #[must_use]
    pub const fn selected(mut self, selected: bool) -> Self {
        self.selected = selected;
        self
    }

    /// Sets what a click runs.
    #[must_use]
    pub fn on_click(
        mut self,
        action: impl Fn(&ClickEvent, &mut Window, &mut App) + 'static,
    ) -> Self {
        self.on_click = Some(Rc::new(action));
        self
    }

    /// Makes `handle` the focus of the row, for whoever has to put the focus on it.
    #[must_use]
    pub fn focus(mut self, handle: FocusHandle) -> Self {
        self.focus = Some(handle);
        self
    }
}

impl RenderOnce for ListRow {
    fn render(self, _window: &mut Window, _cx: &mut App) -> impl IntoElement {
        let height = if self.tall || self.subtitle.is_some() {
            TWO_LINE_HEIGHT
        } else {
            theme::CONTROL_HEIGHT
        };
        div()
            .id(self.id)
            .h(px(height))
            .w_full()
            .px_2()
            .flex()
            .flex_none()
            .items_center()
            .gap_2()
            .rounded_md()
            .border_1()
            .border_color(transparent_black())
            .cursor_pointer()
            .map(|row| {
                if self.selected {
                    row.bg(theme::SURFACE_SELECTED)
                } else {
                    row.hover(|style| style.bg(theme::SURFACE_HOVER))
                }
            })
            // The tab stop of an element that tracks a handle is the one of the handle.
            .when_some(self.focus, |row, handle| {
                row.track_focus(&handle.tab_stop(self.tab_stop))
            })
            .when(self.tab_stop, |row| {
                row.tab_index(0)
                    .focus_visible(|style| style.border_color(theme::FOCUS))
            })
            .children(self.icon.map(|icon| Icon::new(icon).muted()))
            .child(
                div()
                    .flex_1()
                    .min_w_0()
                    .flex()
                    .flex_col()
                    .child(Label::new(self.title))
                    .when_some(self.subtitle, |text, subtitle| {
                        text.child(Label::new(subtitle).muted())
                    }),
            )
            .when_some(self.on_click, |row, action| {
                row.on_click(move |event, window, cx| action(event, window, cx))
            })
    }
}
