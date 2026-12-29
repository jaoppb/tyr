//! A segmented control: a few choices side by side, one of them on.

use std::rc::Rc;

use gpui::{
    App, ClickEvent, ElementId, InteractiveElement, IntoElement, ParentElement, RenderOnce, Role,
    SharedString, StatefulInteractiveElement, Styled, Toggled, Window, div, prelude::FluentBuilder,
    px, rgb,
};

use crate::molecules::Choice;
use crate::theme;

type OnSelect = Rc<dyn Fn(&SharedString, &mut Window, &mut App)>;

/// The height of a segment, in pixels: it sits inside a frame of the height of a control.
const SEGMENT_HEIGHT: f32 = 26.0;

/// A segmented control. It keeps no state: it marks `selected` and reports the choice a click
/// asks for.
#[derive(IntoElement)]
pub struct Segmented {
    id: ElementId,
    choices: Vec<Choice>,
    selected: SharedString,
    on_select: Option<OnSelect>,
}

impl Segmented {
    /// A segmented control with the choice `selected` on. `id` must be unique among its siblings.
    #[must_use]
    pub fn new(
        id: impl Into<ElementId>,
        choices: Vec<Choice>,
        selected: impl Into<SharedString>,
    ) -> Self {
        Self {
            id: id.into(),
            choices,
            selected: selected.into(),
            on_select: None,
        }
    }

    /// Sets what runs on a click, with the id of the choice.
    #[must_use]
    pub fn on_select(
        mut self,
        action: impl Fn(&SharedString, &mut Window, &mut App) + 'static,
    ) -> Self {
        self.on_select = Some(Rc::new(action));
        self
    }
}

impl RenderOnce for Segmented {
    fn render(self, _window: &mut Window, _cx: &mut App) -> impl IntoElement {
        let selected = self.selected;
        let on_select = self.on_select;
        div()
            .id(self.id)
            .h(px(theme::CONTROL_HEIGHT))
            .w_full()
            .p(px(2.0))
            .flex()
            .flex_none()
            .items_center()
            .gap(px(2.0))
            .rounded_md()
            .border_1()
            .border_color(rgb(theme::BORDER))
            .bg(rgb(theme::SURFACE))
            .children(self.choices.into_iter().map(|choice| {
                let on = choice.id == selected;
                let on_select = on_select.clone();
                let id = choice.id.clone();
                div()
                    .id(ElementId::Name(choice.id))
                    .role(Role::RadioButton)
                    .aria_toggled(if on { Toggled::True } else { Toggled::False })
                    .tab_index(0)
                    .h(px(SEGMENT_HEIGHT))
                    .flex_1()
                    .flex()
                    .items_center()
                    .justify_center()
                    .rounded_sm()
                    .border_1()
                    .cursor_pointer()
                    .text_sm()
                    .focus_visible(|style| style.border_color(rgb(theme::FOCUS)))
                    .map(|segment| {
                        if on {
                            segment
                                .border_color(rgb(theme::ACCENT))
                                .bg(rgb(theme::ACCENT))
                                .text_color(rgb(theme::TEXT))
                        } else {
                            segment
                                .border_color(rgb(theme::SURFACE))
                                .text_color(rgb(theme::TEXT_MUTED))
                                .hover(|style| style.bg(rgb(theme::SURFACE_HOVER)))
                        }
                    })
                    .child(choice.label)
                    .when_some(on_select, |segment, action| {
                        segment.on_click(move |_: &ClickEvent, window, cx| action(&id, window, cx))
                    })
            }))
    }
}
