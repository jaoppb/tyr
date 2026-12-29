//! A window with every component of `tyr_gui`, to look at them and try them with no agent:
//! `just gallery`, or `just gallery atoms`, `molecules`, `vault` or `forms` for one part. Nothing
//! here is real: the items are made up and the forms sign nobody in.

use std::rc::Rc;

use gpui::{
    App, AppContext, Bounds, Context, Entity, Focusable, InteractiveElement, IntoElement,
    ParentElement, QuitMode, Render, SharedString, StatefulInteractiveElement, Styled, TaskExt,
    TitlebarOptions, Window, WindowBounds, WindowOptions, div, prelude::FluentBuilder, px, rgb,
    size,
};
use gpui_platform::application;
use tyr_gui::atoms::{Button, ButtonVariant, Checkbox, Divider, Label, TextInput, TextInputEvent};
use tyr_gui::molecules::{FieldRow, FormField, ListRow, SearchField, TotpCode};
use tyr_gui::organisms::{
    ItemDetail, ItemList, ItemRow, ItemView, LoginForm, LoginSubmitted, Sidebar, SidebarEntry,
    SidebarSection, TotpView, UnlockForm, UnlockSubmitted,
};
use tyr_gui::theme;

struct Gallery {
    plain: Entity<TextInput>,
    concealed: Entity<TextInput>,
    search: Entity<TextInput>,
    login: Entity<LoginForm>,
    unlock: Entity<UnlockForm>,
    items: Vec<ItemRow>,
    checked: bool,
    clicks: usize,
    filter: SharedString,
    item: Option<SharedString>,
    revealed: bool,
    only: Option<String>,
}

impl Gallery {
    fn new(only: Option<String>, cx: &mut Context<Self>) -> Self {
        let plain = cx.new(|cx| TextInput::new(cx).placeholder("Type here"));
        let concealed = cx.new(|cx| TextInput::new(cx).concealed());
        let search = cx.new(|cx| TextInput::new(cx).placeholder("Search"));
        let login = cx.new(LoginForm::new);
        let unlock = cx.new(|cx| UnlockForm::new("user@example.test", cx));
        cx.subscribe(&search, |_, _, event, cx| {
            if *event == TextInputEvent::Changed {
                cx.notify();
            }
        })
        .detach();
        cx.subscribe(&login, |_, login, _: &LoginSubmitted, cx| {
            login.update(cx, |form, cx| {
                if form.code(cx).is_none() {
                    form.ask_code(cx);
                } else {
                    form.set_error(Some("The gallery signs nobody in.".into()), cx);
                }
            });
        })
        .detach();
        cx.subscribe(&unlock, |_, unlock, _: &UnlockSubmitted, cx| {
            unlock.update(cx, |form, cx| {
                form.clear_secrets(cx);
                form.set_error(Some("Wrong master password.".into()), cx);
            });
        })
        .detach();
        let items = (1..=200)
            .map(|number| ItemRow {
                id: format!("item-{number}").into(),
                name: format!("example-{number:03}").into(),
                username: (number % 3 != 0).then(|| format!("user{number}@example.test").into()),
            })
            .collect();
        Self {
            plain,
            concealed,
            search,
            login,
            unlock,
            items,
            checked: true,
            clicks: 0,
            filter: "all".into(),
            item: Some("item-1".into()),
            revealed: false,
            only,
        }
    }

    fn shows(&self, part: &str) -> bool {
        self.only.as_deref().is_none_or(|only| only == part)
    }

    fn atoms(&self, cx: &Context<Self>) -> impl IntoElement {
        div()
            .flex()
            .flex_col()
            .gap_3()
            .child(Label::new("Atoms").heading())
            .child(
                div()
                    .flex()
                    .items_center()
                    .gap_2()
                    .child(
                        Button::new("primary", "Primary")
                            .variant(ButtonVariant::Primary)
                            .on_click(cx.listener(|gallery, _, _, cx| {
                                gallery.clicks += 1;
                                cx.notify();
                            })),
                    )
                    .child(Button::new("secondary", "Secondary"))
                    .child(Button::new("danger", "Danger").variant(ButtonVariant::Danger))
                    .child(Button::new("disabled", "Disabled").disabled(true))
                    .child(Label::new(format!("Primary clicked {} times", self.clicks)).muted()),
            )
            .child(
                div()
                    .flex()
                    .items_center()
                    .gap_4()
                    .child(
                        Checkbox::new("checkbox", "Include digits", self.checked).on_toggle(
                            cx.listener(|gallery, checked: &bool, _, cx| {
                                gallery.checked = *checked;
                                cx.notify();
                            }),
                        ),
                    )
                    .child(Label::new("Body text"))
                    .child(Label::new("Muted text").muted())
                    .child(Label::new("An error message").danger()),
            )
            .child(
                div()
                    .flex()
                    .gap_3()
                    .child(div().w(px(260.0)).child(self.plain.clone()))
                    .child(div().w(px(260.0)).child(self.concealed.clone())),
            )
            .child(Divider)
    }

    fn molecules(&self) -> impl IntoElement {
        div()
            .flex()
            .flex_col()
            .gap_3()
            .child(Label::new("Molecules").heading())
            .child(
                div()
                    .flex()
                    .gap_6()
                    .child(
                        div()
                            .w(px(260.0))
                            .flex()
                            .flex_col()
                            .gap_3()
                            .child(
                                FormField::new("Email", self.plain.clone())
                                    .error(Some("This field shows an error.".into())),
                            )
                            .child(SearchField::new("gallery-clear", self.search.clone())),
                    )
                    .child(
                        div()
                            .w(px(260.0))
                            .flex()
                            .flex_col()
                            .gap_3()
                            .child(FieldRow::new("Username", "user@example.test"))
                            .child(
                                FieldRow::new("Password", "never drawn")
                                    .concealed(true)
                                    .action(Button::new("row-show", "Show")),
                            ),
                    )
                    .child(
                        div()
                            .w(px(260.0))
                            .flex()
                            .flex_col()
                            .gap_1()
                            .child(ListRow::new("row-one", "One line"))
                            .child(
                                ListRow::new("row-two", "Two lines, selected")
                                    .subtitle("user@example.test")
                                    .selected(true),
                            ),
                    )
                    .child(
                        div()
                            .w(px(200.0))
                            .flex()
                            .flex_col()
                            .gap_3()
                            .child(TotpCode::new("123456", 21, 30))
                            .child(TotpCode::new("01234567", 4, 30)),
                    ),
            )
            .child(Divider)
    }

    fn vault(&self, cx: &Context<Self>) -> impl IntoElement {
        let needle = self.search.read(cx).text().to_lowercase();
        let rows: Rc<[ItemRow]> = self
            .items
            .iter()
            .filter(|row| row.name.to_lowercase().contains(&needle))
            .cloned()
            .collect();
        let sections = vec![
            SidebarSection {
                title: None,
                entries: vec![entry("all", "All items"), entry("trash", "Trash")],
            },
            SidebarSection {
                title: Some("Folders".into()),
                entries: vec![entry("folder-work", "Work"), entry("folder-home", "Home")],
            },
        ];
        let shown = self
            .item
            .as_ref()
            .and_then(|id| self.items.iter().find(|row| row.id == *id));
        let detail = shown.map(|row| ItemView {
            name: row.name.clone(),
            username: row.username.clone(),
            has_password: true,
            password: self.revealed.then(|| "example-password".into()),
            totp: Some(TotpView {
                code: "123456".into(),
                remaining_secs: 21,
                period: 30,
            }),
            uris: vec!["https://example.test/login".into()],
            folder: Some("Work".into()),
            notes: Some("Made up for the gallery.\nA second line of notes.".into()),
        });
        div()
            .h(px(420.0))
            .flex()
            .rounded_md()
            .border_1()
            .border_color(rgb(theme::BORDER))
            .child(
                Sidebar::new(sections)
                    .selected(Some(self.filter.clone()))
                    .on_select(cx.listener(|gallery, id: &SharedString, _, cx| {
                        gallery.filter = id.clone();
                        cx.notify();
                    })),
            )
            .child(
                ItemList::new(self.search.clone(), rows)
                    .selected(self.item.clone())
                    .on_select(cx.listener(|gallery, id: &SharedString, _, cx| {
                        gallery.item = Some(id.clone());
                        gallery.revealed = false;
                        cx.notify();
                    })),
            )
            .children(detail.map(|item| {
                ItemDetail::new(item).on_toggle_password(cx.listener(|gallery, _, _, cx| {
                    gallery.revealed = !gallery.revealed;
                    cx.notify();
                }))
            }))
    }
}

fn entry(id: &'static str, label: &'static str) -> SidebarEntry {
    SidebarEntry {
        id: id.into(),
        label: label.into(),
    }
}

impl Render for Gallery {
    fn render(&mut self, _window: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        tyr_gui::focus_cycle(
            div()
                .id("gallery")
                .size_full()
                .flex()
                .flex_col()
                .gap_4()
                .p_6()
                .overflow_y_scroll()
                .bg(rgb(theme::BACKGROUND))
                .when(self.shows("atoms"), |gallery| gallery.child(self.atoms(cx)))
                .when(self.shows("molecules"), |gallery| {
                    gallery.child(self.molecules())
                })
                .when(self.shows("vault") || self.shows("forms"), |gallery| {
                    gallery.child(Label::new("Organisms").heading())
                })
                .when(self.shows("vault"), |gallery| gallery.child(self.vault(cx)))
                .when(self.shows("forms"), |gallery| {
                    gallery.child(
                        div()
                            .flex()
                            .gap_6()
                            .child(self.login.clone())
                            .child(self.unlock.clone()),
                    )
                }),
        )
    }
}

fn main() {
    application()
        .with_quit_mode(QuitMode::LastWindowClosed)
        .run(|cx: &mut App| {
            tyr_gui::init(cx);
            let bounds = Bounds::centered(None, size(px(1180.0), px(980.0)), cx);
            cx.open_window(
                WindowOptions {
                    window_bounds: Some(WindowBounds::Windowed(bounds)),
                    titlebar: Some(TitlebarOptions {
                        title: Some("tyr components".into()),
                        ..Default::default()
                    }),
                    ..Default::default()
                },
                |window, cx| {
                    let gallery = cx.new(|cx| Gallery::new(std::env::args().nth(1), cx));
                    let first_field = gallery.read(cx).plain.focus_handle(cx);
                    window.focus(&first_field, cx);
                    gallery
                },
            )
            .detach_and_log_err(cx);
            cx.activate(true);
        });
}
