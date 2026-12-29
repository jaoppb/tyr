//! A row of a list: a title, an optional second line, and whether it is the selected one.

use gpui::{
    App, ClickEvent, ElementId, InteractiveElement, IntoElement, ParentElement, RenderOnce,
    SharedString, StatefulInteractiveElement, Styled, Window, div, prelude::FluentBuilder, px, rgb,
};

use crate::atoms::Label;
use crate::theme;

type OnClick = Box<dyn Fn(&ClickEvent, &mut Window, &mut App)>;

/// The height of a row with a second line, in pixels.
const TWO_LINE_HEIGHT: f32 = 44.0;

/// A row that can be clicked. It is two lines high with a subtitle, or when it is `tall`.
#[derive(IntoElement)]
pub struct ListRow {
    id: ElementId,
    title: SharedString,
    subtitle: Option<SharedString>,
    tall: bool,
    selected: bool,
    on_click: Option<OnClick>,
}

impl ListRow {
    /// A one-line row. `id` must be unique among its siblings.
    #[must_use]
    pub fn new(id: impl Into<ElementId>, title: impl Into<SharedString>) -> Self {
        Self {
            id: id.into(),
            title: title.into(),
            subtitle: None,
            tall: false,
            selected: false,
            on_click: None,
        }
    }

    /// Sets the second line.
    #[must_use]
    pub fn subtitle(mut self, subtitle: impl Into<SharedString>) -> Self {
        self.subtitle = Some(subtitle.into());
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
        self.on_click = Some(Box::new(action));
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
            .flex_col()
            .justify_center()
            .rounded_md()
            .cursor_pointer()
            .map(|row| {
                if self.selected {
                    row.bg(rgb(theme::SURFACE_SELECTED))
                } else {
                    row.hover(|style| style.bg(rgb(theme::SURFACE_HOVER)))
                }
            })
            .child(Label::new(self.title))
            .when_some(self.subtitle, |row, subtitle| {
                row.child(Label::new(subtitle).muted())
            })
            .when_some(self.on_click, |row, action| row.on_click(action))
    }
}
