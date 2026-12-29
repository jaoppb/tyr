//! The form that creates a login item or edits one: its name, username, password, authenticator
//! key, websites, folder and notes (`ipc-contract.md` sections 6.18 and 6.19).

use gpui::{
    App, AppContext, Context, Entity, EventEmitter, IntoElement, ParentElement, Render,
    SharedString, Styled, Window, div, prelude::FluentBuilder, px,
};
use zeroize::Zeroizing;

use crate::atoms::{Button, ButtonVariant, IconName, Label, TextInput, TextInputEvent};
use crate::molecules::{Choice, FormField, Select};

/// The width of the form, in pixels.
const WIDTH: f32 = 360.0;

/// What the person asked of the form.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum ItemFormEvent {
    /// `Save` was clicked, or Enter pressed in a field.
    Submitted,
    /// `Cancel` was clicked.
    Cancelled,
    /// The button beside the password asked for a generated one, which
    /// [`ItemForm::set_password`] puts in the field.
    GenerateRequested,
}

/// The fields of an item as the form holds them. A field left empty is `None`, because the agent
/// refuses an empty value. It has no `Debug`: three of its fields are secrets.
#[derive(Clone, Default)]
pub struct ItemDraft {
    /// The name. The agent refuses an empty one.
    pub name: String,
    /// The username.
    pub username: Option<String>,
    /// The password, as typed: spaces at its ends are part of it.
    pub password: Option<Zeroizing<String>>,
    /// The authenticator key, without the spaces around it.
    pub totp: Option<Zeroizing<String>>,
    /// The websites that are not empty, in the order shown.
    pub uris: Vec<String>,
    /// The id of the folder chosen, if any.
    pub folder: Option<SharedString>,
    /// The notes.
    pub notes: Option<Zeroizing<String>>,
}

/// The item form. It checks nothing and saves nothing: it holds what was typed and reports
/// [`ItemFormEvent`].
pub struct ItemForm {
    title: &'static str,
    name: Entity<TextInput>,
    username: Entity<TextInput>,
    password: Entity<TextInput>,
    password_shown: bool,
    totp: Entity<TextInput>,
    uris: Vec<Entity<TextInput>>,
    folders: Vec<Choice>,
    folder: Option<SharedString>,
    folder_open: bool,
    notes: Entity<TextInput>,
    /// Notes of several lines, which the one-line field cannot hold: kept as they came.
    kept_notes: Option<Zeroizing<String>>,
    error: Option<SharedString>,
    busy: bool,
}

impl EventEmitter<ItemFormEvent> for ItemForm {}

fn filled(text: &str) -> Option<&str> {
    (!text.is_empty()).then_some(text)
}

fn text(value: Option<&Zeroizing<String>>) -> &str {
    value.map_or("", |value| value.as_str())
}

impl ItemForm {
    /// An empty form, for a new item.
    #[must_use]
    pub fn new(cx: &mut Context<Self>) -> Self {
        Self::filled_with("New item", &ItemDraft::default(), cx)
    }

    /// A form that starts from the fields of an existing item.
    #[must_use]
    pub fn edit(item: &ItemDraft, cx: &mut Context<Self>) -> Self {
        Self::filled_with("Edit item", item, cx)
    }

    fn filled_with(title: &'static str, item: &ItemDraft, cx: &mut Context<Self>) -> Self {
        let kept_notes = item
            .notes
            .clone()
            .filter(|notes| notes.contains(['\r', '\n']));
        let notes = if kept_notes.is_some() {
            None
        } else {
            item.notes.as_ref()
        };
        let mut uris: Vec<_> = item
            .uris
            .iter()
            .map(|uri| Self::input(uri, false, cx))
            .collect();
        if uris.is_empty() {
            uris.push(Self::input("", false, cx));
        }
        Self {
            title,
            name: Self::input(&item.name, false, cx),
            username: Self::input(item.username.as_deref().map_or("", |name| name), false, cx),
            password: Self::input(text(item.password.as_ref()), true, cx),
            password_shown: false,
            totp: Self::input(text(item.totp.as_ref()), true, cx),
            uris,
            folders: Vec::new(),
            folder: item.folder.clone(),
            folder_open: false,
            notes: Self::input(text(notes), false, cx),
            kept_notes,
            error: None,
            busy: false,
        }
    }

    fn input(text: &str, concealed: bool, cx: &mut Context<Self>) -> Entity<TextInput> {
        let input = cx.new(|cx| {
            let mut input = TextInput::new(cx);
            if concealed {
                input = input.concealed();
            }
            if !text.is_empty() {
                input.set_text(text, cx);
            }
            input
        });
        cx.subscribe(&input, |form, _, event, cx| {
            if *event == TextInputEvent::Submitted && !form.busy {
                cx.emit(ItemFormEvent::Submitted);
            }
        })
        .detach();
        input
    }

    /// What the form holds now.
    #[must_use]
    pub fn draft(&self, cx: &App) -> ItemDraft {
        let secret = |input: &Entity<TextInput>| {
            filled(input.read(cx).text()).map(|text| Zeroizing::new(text.to_owned()))
        };
        ItemDraft {
            name: self.name.read(cx).text().to_owned(),
            username: filled(self.username.read(cx).text()).map(str::to_owned),
            password: secret(&self.password),
            totp: filled(self.totp.read(cx).text().trim())
                .map(|key| Zeroizing::new(key.to_owned())),
            uris: self
                .uris
                .iter()
                .filter_map(|uri| filled(uri.read(cx).text()).map(str::to_owned))
                .collect(),
            folder: self.folder.clone(),
            notes: self.kept_notes.clone().or_else(|| secret(&self.notes)),
        }
    }

    /// Sets the folders the select offers.
    pub fn set_folders(&mut self, folders: Vec<Choice>, cx: &mut Context<Self>) {
        self.folders = folders;
        cx.notify();
    }

    /// Replaces the password, with the generated one [`ItemFormEvent::GenerateRequested`] asked
    /// for.
    pub fn set_password(&mut self, password: &str, cx: &mut Context<Self>) {
        self.password
            .update(cx, |input, cx| input.set_text(password, cx));
    }

    /// Sets the message under the form, or removes it.
    pub fn set_error(&mut self, message: Option<SharedString>, cx: &mut Context<Self>) {
        self.error = message;
        cx.notify();
    }

    /// While busy, the form reports no [`ItemFormEvent::Submitted`] and `Save` is disabled.
    pub fn set_busy(&mut self, busy: bool, cx: &mut Context<Self>) {
        self.busy = busy;
        cx.notify();
    }

    /// Wipes the password, the authenticator key and the notes from the form.
    pub fn clear_secrets(&mut self, cx: &mut Context<Self>) {
        for input in [&self.password, &self.totp, &self.notes] {
            input.update(cx, TextInput::clear);
        }
        self.kept_notes = None;
    }

    fn toggle_password(&mut self, cx: &mut Context<Self>) {
        self.password_shown = !self.password_shown;
        let concealed = !self.password_shown;
        self.password
            .update(cx, |input, cx| input.set_concealed(concealed, cx));
        cx.notify();
    }

    fn websites(&self, cx: &Context<Self>) -> impl IntoElement + use<> {
        let rows = self.uris.iter().enumerate().map(|(index, uri)| {
            div()
                .flex()
                .items_center()
                .gap_2()
                .child(div().flex_1().min_w_0().child(uri.clone()))
                .child(
                    Button::icon_only(("remove-uri", index), IconName::X, "Remove this website")
                        .on_click(cx.listener(move |form, _, _, cx| {
                            if index < form.uris.len() {
                                form.uris.remove(index);
                                cx.notify();
                            }
                        })),
                )
        });
        div()
            .flex()
            .flex_col()
            .gap_1()
            .child(Label::new("Websites").muted())
            .children(rows)
            .child(
                div().flex().child(
                    Button::new("add-uri", "Add a website")
                        .icon(IconName::Plus)
                        .on_click(cx.listener(|form, _, _, cx| {
                            let uri = Self::input("", false, cx);
                            form.uris.push(uri);
                            cx.notify();
                        })),
                ),
            )
    }

    fn folder_select(&self, cx: &Context<Self>) -> impl IntoElement + use<> {
        let select = Select::new("folder", self.folders.clone(), "No folder")
            .selected(self.folder.clone())
            .open(self.folder_open)
            .on_toggle(cx.listener(|form, open: &bool, _, cx| {
                form.folder_open = *open;
                cx.notify();
            }))
            .on_select(cx.listener(|form, id: &Option<SharedString>, _, cx| {
                form.folder.clone_from(id);
                form.folder_open = false;
                cx.notify();
            }));
        div()
            .flex()
            .flex_col()
            .gap_1()
            .child(Label::new("Folder").muted())
            .child(select)
    }
}

impl Render for ItemForm {
    fn render(&mut self, _window: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        let toggle = if self.password_shown {
            Button::icon_only("toggle-password", IconName::EyeOff, "Hide the password")
        } else {
            Button::icon_only("toggle-password", IconName::Eye, "Show the password")
        };
        let generate = Button::icon_only("generate", IconName::RefreshCw, "Generate a password");
        let notes = if self.kept_notes.is_some() {
            div()
                .flex()
                .flex_col()
                .gap_1()
                .child(Label::new("Notes").muted())
                .child(Label::new("Notes of several lines cannot be edited here yet.").muted())
                .into_any_element()
        } else {
            FormField::new("Notes", self.notes.clone()).into_any_element()
        };
        div()
            .w(px(WIDTH))
            .flex()
            .flex_col()
            .gap_3()
            .child(Label::new(self.title).heading())
            .child(FormField::new("Name", self.name.clone()))
            .child(FormField::new("Username", self.username.clone()))
            .child(
                FormField::new("Password", self.password.clone())
                    .action(toggle.on_click(cx.listener(|form, _, _, cx| form.toggle_password(cx))))
                    .action(generate.on_click(cx.listener(|_, _, _, cx| {
                        cx.emit(ItemFormEvent::GenerateRequested);
                    }))),
            )
            .child(FormField::new("Authenticator key", self.totp.clone()))
            .child(self.websites(cx))
            .child(self.folder_select(cx))
            .child(notes)
            .when_some(self.error.clone(), |form, message| {
                form.child(Label::new(message).danger())
            })
            .child(
                div()
                    .flex()
                    .gap_2()
                    .child(
                        Button::new("save-item", "Save")
                            .variant(ButtonVariant::Primary)
                            .disabled(self.busy)
                            .on_click(cx.listener(|_, _, _, cx| {
                                cx.emit(ItemFormEvent::Submitted);
                            })),
                    )
                    .child(Button::new("cancel-item", "Cancel").on_click(cx.listener(
                        |_, _, _, cx| {
                            cx.emit(ItemFormEvent::Cancelled);
                        },
                    ))),
            )
    }
}

#[cfg(test)]
mod tests {
    use gpui::{Entity, Focusable, TestAppContext, VisualTestContext};

    use super::*;

    fn form(
        cx: &mut TestAppContext,
        item: Option<ItemDraft>,
    ) -> (Entity<ItemForm>, &mut VisualTestContext) {
        cx.update(crate::init);
        cx.add_window_view(|_, cx| match item {
            Some(item) => ItemForm::edit(&item, cx),
            None => ItemForm::new(cx),
        })
    }

    fn type_in(input: &Entity<TextInput>, text: &str, cx: &mut VisualTestContext) {
        input.update(cx, |input, cx| input.set_text(text, cx));
    }

    #[gpui::test]
    fn a_field_left_empty_is_absent_from_the_draft_since_the_agent_refuses_empty_values(
        cx: &mut TestAppContext,
    ) {
        let (form, cx) = form(cx, None);
        let name = form.read_with(cx, |form, _| form.name.clone());
        type_in(&name, "example-site", cx);
        let draft = form.read_with(cx, ItemForm::draft);
        assert_eq!(draft.name, "example-site");
        assert!(draft.username.is_none());
        assert!(draft.password.is_none());
        assert!(draft.totp.is_none());
        assert_eq!(draft.uris, Vec::<String>::new());
        assert!(draft.folder.is_none());
        assert!(draft.notes.is_none());
    }

    #[gpui::test]
    fn the_authenticator_key_loses_the_spaces_around_it_and_the_password_keeps_its_own(
        cx: &mut TestAppContext,
    ) {
        let (form, cx) = form(cx, None);
        let (password, totp) =
            form.read_with(cx, |form, _| (form.password.clone(), form.totp.clone()));
        type_in(&password, " example password ", cx);
        type_in(&totp, "  EXAMPLEKEY  ", cx);
        let draft = form.read_with(cx, ItemForm::draft);
        assert_eq!(
            draft.password.as_deref().map(String::as_str),
            Some(" example password ")
        );
        assert_eq!(
            draft.totp.as_deref().map(String::as_str),
            Some("EXAMPLEKEY")
        );
    }

    #[gpui::test]
    fn editing_starts_from_the_item_and_drops_a_website_left_empty(cx: &mut TestAppContext) {
        let item = ItemDraft {
            name: "example-site".to_owned(),
            username: Some("alice".to_owned()),
            uris: vec![
                "https://example.test".to_owned(),
                "https://other.example.test".to_owned(),
            ],
            folder: Some("folder-id".into()),
            ..ItemDraft::default()
        };
        let (form, cx) = form(cx, Some(item));
        let first = form.read_with(cx, |form, _| form.uris[0].clone());
        first.update(cx, TextInput::clear);
        let draft = form.read_with(cx, ItemForm::draft);
        assert_eq!(draft.username.as_deref(), Some("alice"));
        assert_eq!(draft.uris, ["https://other.example.test"]);
        assert_eq!(draft.folder.as_deref(), Some("folder-id"));
    }

    #[gpui::test]
    fn notes_of_several_lines_come_back_whole_since_the_field_holds_one_line(
        cx: &mut TestAppContext,
    ) {
        let item = ItemDraft {
            name: "example-site".to_owned(),
            notes: Some(Zeroizing::new("first line\nsecond line".to_owned())),
            ..ItemDraft::default()
        };
        let (form, cx) = form(cx, Some(item));
        let draft = form.read_with(cx, ItemForm::draft);
        assert_eq!(
            draft.notes.as_deref().map(String::as_str),
            Some("first line\nsecond line")
        );
    }

    #[gpui::test]
    fn a_busy_form_submits_nothing_so_one_save_runs_at_a_time(cx: &mut TestAppContext) {
        let (form, cx) = form(cx, None);
        form.update_in(cx, |form, window, cx| {
            window.focus(&form.name.focus_handle(cx), cx);
        });
        let mut events = cx.events(&form);
        cx.simulate_keystrokes("enter");
        assert_eq!(events.try_recv().ok(), Some(ItemFormEvent::Submitted));
        form.update(cx, |form, cx| form.set_busy(true, cx));
        cx.simulate_keystrokes("enter");
        assert!(events.try_recv().is_err());
    }
}
