//! A window with one column in its middle: a form, or what there is to say.

use gpui::{
    AnyElement, App, InteractiveElement, IntoElement, ParentElement, RenderOnce, SharedString,
    StatefulInteractiveElement, Styled, Window, div, prelude::FluentBuilder, rgb,
};

use crate::molecules::Notice;
use crate::theme;

/// The background of a window, an optional notice across its top, and the children in one
/// column under it, centred across. The column scrolls when the window is too short for it.
#[derive(IntoElement, Default)]
pub struct Centered {
    notice: Option<SharedString>,
    children: Vec<AnyElement>,
}

impl Centered {
    /// An empty window.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Sets the notice across the top.
    #[must_use]
    pub fn notice(mut self, text: impl Into<SharedString>) -> Self {
        self.notice = Some(text.into());
        self
    }
}

impl ParentElement for Centered {
    fn extend(&mut self, elements: impl IntoIterator<Item = AnyElement>) {
        self.children.extend(elements);
    }
}

impl RenderOnce for Centered {
    fn render(self, _window: &mut Window, _cx: &mut App) -> impl IntoElement {
        div()
            .size_full()
            .flex()
            .flex_col()
            .gap_4()
            .p_6()
            .bg(rgb(theme::BACKGROUND))
            .when_some(self.notice, |window, text| window.child(Notice::new(text)))
            .child(
                div()
                    .id("centered")
                    .flex_1()
                    .min_h_0()
                    .pt_8()
                    .flex()
                    .flex_col()
                    .items_center()
                    .gap_4()
                    .overflow_y_scroll()
                    .children(self.children),
            )
    }
}
