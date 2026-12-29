//! A window filled by one thing: the vault.

use gpui::{
    AnyElement, App, IntoElement, ParentElement, RenderOnce, SharedString, Styled, Window, div,
    prelude::FluentBuilder, rgb,
};

use crate::molecules::Notice;
use crate::theme;

/// The background of a window, an optional notice across its top, and under it the children,
/// which share the rest of the window in one column.
#[derive(IntoElement, Default)]
pub struct Full {
    notice: Option<SharedString>,
    children: Vec<AnyElement>,
}

impl Full {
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

impl ParentElement for Full {
    fn extend(&mut self, elements: impl IntoIterator<Item = AnyElement>) {
        self.children.extend(elements);
    }
}

impl RenderOnce for Full {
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
                    .flex_1()
                    .min_h_0()
                    .flex()
                    .flex_col()
                    .children(self.children),
            )
    }
}
