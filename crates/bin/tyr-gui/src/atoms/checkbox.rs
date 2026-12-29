//! A checkbox: one yes-or-no choice with its label.

use gpui::{
    App, ClickEvent, ElementId, InteractiveElement, IntoElement, ParentElement, RenderOnce, Role,
    SharedString, StatefulInteractiveElement, Styled, Toggled, Window, div, prelude::FluentBuilder,
    px, rgb,
};

use crate::theme;

type OnToggle = Box<dyn Fn(&bool, &mut Window, &mut App)>;

/// A checkbox. It keeps no state: it draws `checked` and reports the value a click asks for.
#[derive(IntoElement)]
pub struct Checkbox {
    id: ElementId,
    label: SharedString,
    checked: bool,
    on_toggle: Option<OnToggle>,
}

impl Checkbox {
    /// A checkbox. `id` must be unique among its siblings.
    #[must_use]
    pub fn new(id: impl Into<ElementId>, label: impl Into<SharedString>, checked: bool) -> Self {
        Self {
            id: id.into(),
            label: label.into(),
            checked,
            on_toggle: None,
        }
    }

    /// Sets what runs on a click, Enter or Space, with the value asked for.
    #[must_use]
    pub fn on_toggle(mut self, action: impl Fn(&bool, &mut Window, &mut App) + 'static) -> Self {
        self.on_toggle = Some(Box::new(action));
        self
    }
}

impl RenderOnce for Checkbox {
    fn render(self, _window: &mut Window, _cx: &mut App) -> impl IntoElement {
        let checked = self.checked;
        let mark = div()
            .size(px(8.0))
            .rounded_xs()
            .when(checked, |mark| mark.bg(rgb(theme::TEXT)));
        let frame = div()
            .size(px(16.0))
            .flex()
            .flex_none()
            .items_center()
            .justify_center()
            .rounded_sm()
            .border_1()
            .border_color(rgb(if checked {
                theme::ACCENT
            } else {
                theme::BORDER
            }))
            .bg(rgb(if checked {
                theme::ACCENT
            } else {
                theme::SURFACE
            }))
            .child(mark);
        div()
            .id(self.id)
            .role(Role::CheckBox)
            .aria_toggled(if checked {
                Toggled::True
            } else {
                Toggled::False
            })
            .tab_index(0)
            .h(px(theme::CONTROL_HEIGHT))
            .px_1()
            .flex()
            .flex_none()
            .items_center()
            .gap_2()
            .rounded_md()
            .border_1()
            .border_color(rgb(theme::BACKGROUND))
            .cursor_pointer()
            .text_sm()
            .text_color(rgb(theme::TEXT))
            .focus_visible(|style| style.border_color(rgb(theme::FOCUS)))
            .child(frame)
            .child(self.label)
            .when_some(self.on_toggle, |checkbox, action| {
                checkbox.on_click(move |_: &ClickEvent, window, cx| action(&!checked, window, cx))
            })
    }
}
