//! A line of text in one of the type styles.

use gpui::{App, IntoElement, ParentElement, RenderOnce, SharedString, Styled, Window, div, rgb};

use crate::theme;

#[derive(Clone, Copy, PartialEq, Eq)]
enum Tone {
    Body,
    Muted,
    Heading,
    Danger,
}

/// A line of text. It is cut with an ellipsis when it does not fit.
#[derive(IntoElement)]
pub struct Label {
    text: SharedString,
    tone: Tone,
}

impl Label {
    /// Body text.
    #[must_use]
    pub fn new(text: impl Into<SharedString>) -> Self {
        Self {
            text: text.into(),
            tone: Tone::Body,
        }
    }

    /// Smaller, secondary text.
    #[must_use]
    pub const fn muted(mut self) -> Self {
        self.tone = Tone::Muted;
        self
    }

    /// The title of a region.
    #[must_use]
    pub const fn heading(mut self) -> Self {
        self.tone = Tone::Heading;
        self
    }

    /// An error message.
    #[must_use]
    pub const fn danger(mut self) -> Self {
        self.tone = Tone::Danger;
        self
    }
}

impl RenderOnce for Label {
    fn render(self, _window: &mut Window, _cx: &mut App) -> impl IntoElement {
        // `truncate` hides the overflow, which lets a column that is too short squeeze the line to
        // no height at all; `flex_none` keeps its height.
        let line = div().flex_none().truncate().child(self.text);
        match self.tone {
            Tone::Body => line.text_sm().text_color(rgb(theme::TEXT)),
            Tone::Muted => line.text_xs().text_color(rgb(theme::TEXT_MUTED)),
            Tone::Heading => line.text_lg().text_color(rgb(theme::TEXT)),
            Tone::Danger => line.text_xs().text_color(rgb(theme::DANGER_HOVER)),
        }
    }
}
