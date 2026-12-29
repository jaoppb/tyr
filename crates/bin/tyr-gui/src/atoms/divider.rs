//! A line between two parts of a region.

use gpui::{App, IntoElement, RenderOnce, Styled, Window, div, px, rgb};

use crate::theme;

/// A horizontal line across its container.
#[derive(IntoElement, Default)]
pub struct Divider;

impl RenderOnce for Divider {
    fn render(self, _window: &mut Window, _cx: &mut App) -> impl IntoElement {
        div().w_full().h(px(1.0)).flex_none().bg(rgb(theme::BORDER))
    }
}
