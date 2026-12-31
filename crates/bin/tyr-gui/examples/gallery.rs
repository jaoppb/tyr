//! A window with every component of `tyr_gui`, to look at them and try them with no agent:
//! `just gallery`, or `just gallery atoms`, `molecules`, `vault` or `forms` for one part. Nothing
//! here is real: the items are made up, and the forms sign nobody in.

use std::rc::Rc;

use gpui::{
    App, AppContext, Bounds, Context, Entity, FocusHandle, InteractiveElement, IntoElement,
    ParentElement, QuitMode, Render, ScrollHandle, SharedString, StatefulInteractiveElement,
    Styled, TitlebarOptions, UniformListScrollHandle, Window, WindowBounds, WindowOptions, div,
    prelude::FluentBuilder, px, size,
};
use gpui_platform::application;
use tyr_gui::atoms::{
    Button, ButtonVariant, Divider, Icon, IconName, Label, TextInput, TextInputEvent,
};
use tyr_gui::molecules::{
    Choice, Cursor, FieldRow, FormField, ListRow, Notice, SearchField, Select, SelectFocus,
    TotpCode, Value,
};
use tyr_gui::organisms::{
    Confirm, ItemDetail, ItemList, ItemRow, ItemView, Sidebar, SidebarEntry, SidebarSection,
    SignInForm, SignInSubmitted, TotpView, UnlockForm, UnlockSubmitted,
};
use tyr_gui::theme;

/// What the gallery says of itself.
const WORK_IN_PROGRESS: &str = "Work in progress: the gallery reaches no agent. Nothing typed \
     here is sent or saved, and every value shown is made up.";

const ICONS: [IconName; 12] = [
    IconName::ChevronDown,
    IconName::ChevronLeft,
    IconName::Copy,
    IconName::Eye,
    IconName::EyeOff,
    IconName::Folder,
    IconName::LayoutGrid,
    IconName::RefreshCw,
    IconName::Search,
    IconName::Trash,
    IconName::TriangleAlert,
    IconName::X,
];

struct Gallery {
    plain: Entity<TextInput>,
    concealed: Entity<TextInput>,
    search: Entity<TextInput>,
    sign_in: Entity<SignInForm>,
    unlock: Entity<UnlockForm>,
    choice: Option<SharedString>,
    choice_open: bool,
    choice_focus: SelectFocus,
    places: Cursor<ScrollHandle>,
    rows: Cursor<UniformListScrollHandle>,
    answer: SharedString,
    items: Vec<ItemRow>,
    clicks: usize,
    filter: SharedString,
    item: Option<SharedString>,
    revealed: bool,
    website: Entity<TextInput>,
    folder: Entity<TextInput>,
    only: Option<String>,
    /// Where the focus rests while no control has it: Tab is heard only where the focus is.
    focus: FocusHandle,
}

impl Gallery {
    fn new(only: Option<String>, cx: &mut Context<Self>) -> Self {
        let plain = cx.new(|cx| TextInput::new(cx).placeholder("Type here"));
        let concealed = cx.new(|cx| TextInput::new(cx).concealed());
        let search = cx.new(|cx| TextInput::new(cx).placeholder("Search"));
        let sign_in = cx.new(SignInForm::new);
        let unlock = cx.new(|cx| UnlockForm::new("user@example.test", cx));
        cx.subscribe(&search, |_, _, event, cx| {
            if *event == TextInputEvent::Changed {
                cx.notify();
            }
        })
        .detach();
        cx.subscribe(&sign_in, |_, sign_in, _: &SignInSubmitted, cx| {
            sign_in.update(cx, |form, cx| {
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
            sign_in,
            unlock,
            choice: Some("folder-work".into()),
            choice_open: false,
            choice_focus: SelectFocus::new(cx),
            places: Cursor::new(cx),
            rows: Cursor::new(cx),
            answer: "Not answered yet".into(),
            items,
            clicks: 0,
            filter: "all".into(),
            item: Some("item-1".into()),
            revealed: false,
            website: cx.new(|cx| TextInput::shown("https://example.test/login", cx)),
            folder: cx.new(|cx| TextInput::shown("Work", cx)),
            only,
            focus: cx.focus_handle(),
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
                    .child(Button::new("with-icon", "With an icon").icon(IconName::RefreshCw))
                    .child(Button::icon_only("icon-only", IconName::Copy, "Copy"))
                    .child(Label::new(format!("Primary clicked {} times", self.clicks)).muted()),
            )
            .child(
                div()
                    .flex()
                    .items_center()
                    .gap_4()
                    .child(Label::new("Body text"))
                    .child(Label::new("Muted text").muted())
                    .child(Label::new("An error message").danger()),
            )
            .child(
                div()
                    .flex()
                    .items_center()
                    .gap_3()
                    .children(ICONS.map(Icon::new))
                    .child(Icon::new(IconName::Folder).muted())
                    .child(Icon::new(IconName::TriangleAlert).color(theme::WARNING)),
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

    fn molecules(&self, cx: &Context<Self>) -> impl IntoElement {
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
                            .child(SearchField::new("gallery-clear", self.search.clone()))
                            .child(
                                Select::new("gallery-select", folders(), "No folder")
                                    .selected(self.choice.clone())
                                    .open(self.choice_open)
                                    .focus(self.choice_focus.clone())
                                    .on_toggle(cx.listener(|gallery, open: &bool, window, cx| {
                                        gallery.choice_open = *open;
                                        gallery.choice_focus.follow(*open, window, cx);
                                        cx.notify();
                                    }))
                                    .on_select(cx.listener(
                                        |gallery, id: &Option<SharedString>, window, cx| {
                                            gallery.choice.clone_from(id);
                                            gallery.choice_open = false;
                                            gallery.choice_focus.follow(false, window, cx);
                                            cx.notify();
                                        },
                                    )),
                            ),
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
                                    .action(Button::icon_only(
                                        "row-show",
                                        IconName::Eye,
                                        "Show the password",
                                    )),
                            ),
                    )
                    .child(
                        div()
                            .w(px(260.0))
                            .flex()
                            .flex_col()
                            .gap_1()
                            .child(ListRow::new("row-one", "One line").icon(IconName::Folder))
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
                entries: vec![
                    entry("all", "All items", IconName::LayoutGrid),
                    entry("trash", "Trash", IconName::Trash),
                ],
            },
            SidebarSection {
                title: Some("Folders".into()),
                entries: folders()
                    .into_iter()
                    .map(|folder| SidebarEntry {
                        id: folder.id,
                        label: folder.label,
                        icon: Some(IconName::Folder),
                        depth: 0,
                    })
                    .chain([SidebarEntry {
                        id: "folder-bills".into(),
                        label: "Bills".into(),
                        icon: Some(IconName::Folder),
                        depth: 1,
                    }])
                    .collect(),
            },
        ];
        let shown = self
            .item
            .as_ref()
            .and_then(|id| self.items.iter().find(|row| row.id == *id));
        let detail = shown.map(|row| ItemView {
            name: row.name.clone(),
            username: row.username.clone().map(Value::Text),
            has_password: true,
            password: self.revealed.then(|| "example-password".into()),
            has_totp: true,
            totp: Some(TotpView {
                code: "123456".into(),
                remaining_secs: 21,
                period: 30,
            }),
            uris: vec![Value::Selectable(self.website.clone())],
            folder: Some(Value::Selectable(self.folder.clone())),
            notes: Some("Made up for the gallery.\nA second line of notes.".into()),
        });
        div()
            .h(px(420.0))
            .flex()
            .rounded_md()
            .border_1()
            .border_color(theme::BORDER)
            .child(
                Sidebar::new(sections.into())
                    .cursor(self.places.clone())
                    .selected(Some(self.filter.clone()))
                    .on_select(cx.listener(|gallery, id: &SharedString, _, cx| {
                        gallery.filter = id.clone();
                        cx.notify();
                    })),
            )
            .child(
                ItemList::new(self.search.clone(), rows)
                    .cursor(self.rows.clone())
                    .selected(self.item.clone())
                    .on_select(cx.listener(|gallery, id: &SharedString, _, cx| {
                        gallery.item = Some(id.clone());
                        gallery.revealed = false;
                        cx.notify();
                    })),
            )
            .children(detail.map(|item| {
                ItemDetail::new(item)
                    .on_toggle_password(cx.listener(|gallery, _, _, cx| {
                        gallery.revealed = !gallery.revealed;
                        cx.notify();
                    }))
                    .on_copy_username(|_, _, _| {})
                    .on_copy_password(|_, _, _| {})
            }))
    }

    fn confirm(&self, cx: &Context<Self>) -> impl IntoElement {
        let answered = |answer: &'static str| {
            cx.listener(move |gallery, _, _, cx| {
                gallery.answer = answer.into();
                cx.notify();
            })
        };
        div()
            .flex()
            .flex_col()
            .gap_3()
            .child(
                Confirm::new(
                    "Log out?",
                    "The vault of user@example.test is removed from this device.",
                    "Log out",
                )
                .danger()
                .on_confirm(answered("Answered: log out"))
                .on_cancel(answered("Answered: cancel")),
            )
            .child(Label::new(self.answer.clone()).muted())
    }
}

fn entry(id: &'static str, label: &'static str, icon: IconName) -> SidebarEntry<SharedString> {
    SidebarEntry {
        id: id.into(),
        label: label.into(),
        icon: Some(icon),
        depth: 0,
    }
}

fn choice(id: &'static str, label: &'static str) -> Choice {
    Choice {
        id: id.into(),
        label: label.into(),
    }
}

fn folders() -> Vec<Choice> {
    vec![choice("folder-work", "Work"), choice("folder-home", "Home")]
}

impl Render for Gallery {
    fn render(&mut self, _window: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        tyr_gui::focus_cycle(
            div()
                .id("gallery")
                .track_focus(&self.focus)
                .size_full()
                .flex()
                .flex_col()
                .gap_4()
                .p_6()
                .overflow_y_scroll()
                .bg(theme::BACKGROUND)
                .child(Notice::new(WORK_IN_PROGRESS))
                .when(self.shows("atoms"), |gallery| gallery.child(self.atoms(cx)))
                .when(self.shows("molecules"), |gallery| {
                    gallery.child(self.molecules(cx))
                })
                .when(
                    self.only
                        .as_deref()
                        .is_none_or(|only| only != "atoms" && only != "molecules"),
                    |gallery| gallery.child(Label::new("Organisms").heading()),
                )
                .when(self.shows("vault"), |gallery| gallery.child(self.vault(cx)))
                .when(self.shows("forms"), |gallery| {
                    gallery.child(
                        div()
                            .flex()
                            .gap_6()
                            .child(self.sign_in.clone())
                            .child(self.unlock.clone())
                            .child(self.confirm(cx)),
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
            let window = cx.open_window(
                WindowOptions {
                    window_bounds: Some(WindowBounds::Windowed(bounds)),
                    titlebar: Some(TitlebarOptions {
                        title: Some("tyr components".into()),
                        ..Default::default()
                    }),
                    ..Default::default()
                },
                |window, cx| {
                    // `just gallery` with no part gives an empty one.
                    let part = std::env::args().nth(1).filter(|part| !part.is_empty());
                    let gallery = cx.new(|cx| Gallery::new(part, cx));
                    let focus = gallery.read(cx).focus.clone();
                    window.focus(&focus, cx);
                    gallery
                },
            );
            // gpui only logs why a window did not open, and nothing reads its log.
            cx.spawn(async move |_| {
                if let Err(error) = window.await {
                    eprintln!("gallery: cannot open the window: {error}");
                    std::process::exit(1);
                }
            })
            .detach();
            cx.activate(true);
        });
}
