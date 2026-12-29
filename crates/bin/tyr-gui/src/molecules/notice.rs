//! A notice: a warning the person should read before using what is under it.

use gpui::{App, IntoElement, ParentElement, RenderOnce, SharedString, Styled, Window, div, rgb};

use crate::atoms::{Icon, IconName};
use crate::theme;

/// A warning in a box, with its icon. The text wraps: none of it is cut.
#[derive(IntoElement)]
pub struct Notice {
    text: SharedString,
}

impl Notice {
    /// A notice that says `text`.
    #[must_use]
    pub fn new(text: impl Into<SharedString>) -> Self {
        Self { text: text.into() }
    }
}

impl RenderOnce for Notice {
    fn render(self, _window: &mut Window, _cx: &mut App) -> impl IntoElement {
        div()
            .w_full()
            .flex()
            .flex_none()
            .items_center()
            .gap_2()
            .px_3()
            .py_2()
            .rounded_md()
            .border_1()
            .border_color(rgb(theme::WARNING))
            .bg(rgb(theme::SURFACE))
            .child(Icon::new(IconName::TriangleAlert).color(theme::WARNING))
            .child(
                div()
                    .flex_1()
                    .min_w_0()
                    .text_sm()
                    .text_color(rgb(theme::TEXT))
                    .child(self.text),
            )
    }
}
