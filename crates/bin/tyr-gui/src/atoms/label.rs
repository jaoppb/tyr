//! A line of text in one of the type styles.

use gpui::{App, IntoElement, ParentElement, RenderOnce, SharedString, Styled, Window, div};

use crate::theme;

#[derive(Clone, Copy, PartialEq, Eq)]
enum Tone {
    Body,
    Muted,
    Heading,
    Danger,
}

/// A line of text. It is cut with an ellipsis when it does not fit, unless it is
/// [`Label::wrapped`].
#[derive(IntoElement)]
pub struct Label {
    text: SharedString,
    tone: Tone,
    wrapped: bool,
}

impl Label {
    /// Body text.
    #[must_use]
    pub fn new(text: impl Into<SharedString>) -> Self {
        Self {
            text: text.into(),
            tone: Tone::Body,
            wrapped: false,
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

    /// A sentence, which goes on in the next line where the column is too narrow for it. Cut, it
    /// would not say what it is there to say.
    #[must_use]
    pub const fn wrapped(mut self) -> Self {
        self.wrapped = true;
        self
    }
}

impl RenderOnce for Label {
    fn render(self, _window: &mut Window, _cx: &mut App) -> impl IntoElement {
        // `truncate` hides the overflow, which lets a column that is too short squeeze the line to
        // no height at all; `flex_none` keeps its height.
        let line = if self.wrapped {
            div().w_full().min_w_0()
        } else {
            div().flex_none().truncate()
        };
        let line = line.child(self.text);
        match self.tone {
            Tone::Body => line.text_sm().text_color(theme::TEXT),
            Tone::Muted => line.text_xs().text_color(theme::TEXT_MUTED),
            Tone::Heading => line.text_lg().text_color(theme::TEXT),
            Tone::Danger => line.text_xs().text_color(theme::DANGER_TEXT),
        }
    }
}

#[cfg(test)]
mod tests {
    use gpui::{
        Context, InteractiveElement, IntoElement, ParentElement, Render, Styled, TestAppContext,
        Window, div, px,
    };

    use super::Label;

    const SENTENCE: &str = "The agent is not running and the window could not start it.";

    struct Column;

    impl Render for Column {
        fn render(&mut self, _: &mut Window, _: &mut Context<Self>) -> impl IntoElement {
            let line = |selector: &'static str, label: Label| {
                div().debug_selector(|| selector.to_owned()).child(label)
            };
            div()
                .w(px(120.0))
                .flex()
                .flex_col()
                .child(line("cut", Label::new(SENTENCE).danger()))
                .child(line("wrapped", Label::new(SENTENCE).danger().wrapped()))
        }
    }

    #[gpui::test]
    fn a_sentence_too_long_for_its_column_goes_on_in_the_next_line(cx: &mut TestAppContext) {
        let (_, cx) = cx.add_window_view(|_, _| Column);
        cx.run_until_parked();
        let cut = cx.debug_bounds("cut").map(|bounds| bounds.size);
        let wrapped = cx.debug_bounds("wrapped").map(|bounds| bounds.size);
        let (Some(cut), Some(wrapped)) = (cut, wrapped) else {
            panic!("the labels were not drawn");
        };
        assert!(
            wrapped.height >= cut.height * 2.0,
            "{wrapped:?} and {cut:?}"
        );
        assert!(wrapped.width <= px(120.0), "{wrapped:?}");
    }
}
