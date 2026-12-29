//! The form that creates a folder or renames one: its name (`ipc-contract.md` section 6.22).

use gpui::{
    App, AppContext, Context, Entity, EventEmitter, IntoElement, ParentElement, Render,
    SharedString, Styled, Window, div, px,
};

use crate::atoms::{Button, ButtonVariant, Label, TextInput, TextInputEvent};
use crate::molecules::FormField;

/// The width of the form, in pixels.
const WIDTH: f32 = 320.0;

/// What the person asked of the form.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum FolderFormEvent {
    /// `Save` was clicked, or Enter pressed in the field.
    Submitted,
    /// `Cancel` was clicked.
    Cancelled,
}

/// The folder form. It checks nothing and saves nothing: it holds the name typed and reports
/// [`FolderFormEvent`].
pub struct FolderForm {
    renaming: bool,
    name: Entity<TextInput>,
    error: Option<SharedString>,
    busy: bool,
}

impl EventEmitter<FolderFormEvent> for FolderForm {}

impl FolderForm {
    /// An empty form, for a new folder.
    #[must_use]
    pub fn new(cx: &mut Context<Self>) -> Self {
        let name = cx.new(TextInput::new);
        cx.subscribe(&name, |form: &mut Self, _, event, cx| {
            if *event == TextInputEvent::Submitted && !form.busy {
                cx.emit(FolderFormEvent::Submitted);
            }
        })
        .detach();
        Self {
            renaming: false,
            name,
            error: None,
            busy: false,
        }
    }

    /// A form that starts from the name of an existing folder.
    #[must_use]
    pub fn rename(current: &str, cx: &mut Context<Self>) -> Self {
        let mut form = Self::new(cx);
        form.renaming = true;
        form.name.update(cx, |name, cx| name.set_text(current, cx));
        form
    }

    /// The name as typed.
    #[must_use]
    pub fn name(&self, cx: &App) -> String {
        self.name.read(cx).text().to_owned()
    }

    /// Sets the message under the field, or removes it.
    pub fn set_error(&mut self, message: Option<SharedString>, cx: &mut Context<Self>) {
        self.error = message;
        cx.notify();
    }

    /// While busy, the form reports no [`FolderFormEvent::Submitted`] and `Save` is disabled.
    pub fn set_busy(&mut self, busy: bool, cx: &mut Context<Self>) {
        self.busy = busy;
        cx.notify();
    }
}

impl Render for FolderForm {
    fn render(&mut self, _window: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        let title = if self.renaming {
            "Rename folder"
        } else {
            "New folder"
        };
        div()
            .w(px(WIDTH))
            .flex()
            .flex_col()
            .gap_3()
            .child(Label::new(title).heading())
            .child(FormField::new("Name", self.name.clone()).error(self.error.clone()))
            .child(
                div()
                    .flex()
                    .gap_2()
                    .child(
                        Button::new("save-folder", "Save")
                            .variant(ButtonVariant::Primary)
                            .disabled(self.busy)
                            .on_click(cx.listener(|_, _, _, cx| {
                                cx.emit(FolderFormEvent::Submitted);
                            })),
                    )
                    .child(Button::new("cancel-folder", "Cancel").on_click(cx.listener(
                        |_, _, _, cx| {
                            cx.emit(FolderFormEvent::Cancelled);
                        },
                    ))),
            )
    }
}

#[cfg(test)]
mod tests {
    use gpui::{Focusable, TestAppContext};

    use super::*;

    #[gpui::test]
    fn renaming_starts_from_the_current_name_and_enter_submits_what_was_typed_after_it(
        cx: &mut TestAppContext,
    ) {
        cx.update(crate::init);
        let (form, cx) = cx.add_window_view(|_, cx| FolderForm::rename("Work", cx));
        form.update_in(cx, |form, window, cx| {
            window.focus(&form.name.focus_handle(cx), cx);
        });
        let mut events = cx.events(&form);
        cx.simulate_input(" 2");
        cx.simulate_keystrokes("enter");
        assert_eq!(events.try_recv().ok(), Some(FolderFormEvent::Submitted));
        assert_eq!(form.read_with(cx, FolderForm::name), "Work 2");
    }
}
