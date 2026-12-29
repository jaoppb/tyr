//! A window with every component of `tyr_gui`, to look at them and try them with no agent:
//! `just gallery`, or `just gallery atoms`, `molecules`, `vault`, `forms` or `editing` for one
//! part. Nothing here is real: the items are made up, and the forms sign nobody in and save
//! nothing.

use std::rc::Rc;

use gpui::{
    App, AppContext, Bounds, Context, Entity, Focusable, InteractiveElement, IntoElement,
    ParentElement, QuitMode, Render, SharedString, StatefulInteractiveElement, Styled,
    TitlebarOptions, Window, WindowBounds, WindowOptions, div, prelude::FluentBuilder, px, rgb,
    size,
};
use gpui_platform::application;
use tyr_gui::atoms::{
    Button, ButtonVariant, Checkbox, Divider, Icon, IconName, Label, TextInput, TextInputEvent,
};
use tyr_gui::molecules::{
    Choice, FieldRow, FormField, ListRow, Notice, SearchField, Segmented, Select, TotpCode,
};
use tyr_gui::organisms::{
    Confirm, FolderForm, FolderFormEvent, GenerateRequested, GeneratorForm, GeneratorOptions,
    ItemDetail, ItemForm, ItemFormEvent, ItemList, ItemRow, ItemView, LoginForm, LoginSubmitted,
    Selectable, Sidebar, SidebarEntry, SidebarSection, TotpView, UnlockForm, UnlockSubmitted,
};
use tyr_gui::theme;
use zeroize::Zeroizing;

/// What the gallery says of itself.
const WORK_IN_PROGRESS: &str = "Work in progress: the gallery reaches no agent. Nothing typed \
     here is sent or saved, and every value shown is made up.";

const ICONS: [IconName; 15] = [
    IconName::Check,
    IconName::ChevronDown,
    IconName::ChevronLeft,
    IconName::Copy,
    IconName::Eye,
    IconName::EyeOff,
    IconName::Folder,
    IconName::LayoutGrid,
    IconName::Pencil,
    IconName::Plus,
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
    login: Entity<LoginForm>,
    unlock: Entity<UnlockForm>,
    item_form: Entity<ItemForm>,
    folder_form: Entity<FolderForm>,
    generator: Entity<GeneratorForm>,
    choice: Option<SharedString>,
    choice_open: bool,
    segment: SharedString,
    answer: SharedString,
    items: Vec<ItemRow>,
    checked: bool,
    clicks: usize,
    filter: SharedString,
    item: Option<SharedString>,
    revealed: bool,
    website: Entity<TextInput>,
    folder: Entity<TextInput>,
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
        let item_form = cx.new(|cx| {
            let mut form = ItemForm::new(cx);
            form.set_folders(folders(), cx);
            form
        });
        cx.subscribe(&item_form, |_, form, event: &ItemFormEvent, cx| {
            form.update(cx, |form, cx| match event {
                ItemFormEvent::GenerateRequested => {
                    form.set_password("example-generated-value", cx);
                }
                ItemFormEvent::Submitted => {
                    form.set_error(Some("The gallery saves nothing.".into()), cx);
                }
                ItemFormEvent::Cancelled => form.set_error(None, cx),
            });
        })
        .detach();
        let folder_form = cx.new(|cx| FolderForm::rename("Work", cx));
        cx.subscribe(&folder_form, |_, form, event: &FolderFormEvent, cx| {
            let message = (*event == FolderFormEvent::Submitted)
                .then(|| "A folder with this name exists.".into());
            form.update(cx, |form, cx| form.set_error(message, cx));
        })
        .detach();
        let generator = cx.new(GeneratorForm::new);
        cx.subscribe(&generator, |_, form, _: &GenerateRequested, cx| {
            form.update(cx, |form, cx| match form.options(cx) {
                Ok(options) => {
                    form.set_error(None, cx);
                    form.set_value(Some(made_up(&options)), cx);
                }
                Err(message) => {
                    form.set_error(Some(message), cx);
                    form.set_value(None, cx);
                }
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
            item_form,
            folder_form,
            generator,
            choice: Some("folder-work".into()),
            choice_open: false,
            segment: "password".into(),
            answer: "Not answered yet".into(),
            items,
            checked: true,
            clicks: 0,
            filter: "all".into(),
            item: Some("item-1".into()),
            revealed: false,
            website: cx.new(|cx| TextInput::shown("https://example.test/login", cx)),
            folder: cx.new(|cx| TextInput::shown("Work", cx)),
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
                    .child(Button::new("with-icon", "With an icon").icon(IconName::Plus))
                    .child(Button::icon_only("icon-only", IconName::Pencil, "Edit"))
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
                                    .on_toggle(cx.listener(|gallery, open: &bool, _, cx| {
                                        gallery.choice_open = *open;
                                        cx.notify();
                                    }))
                                    .on_select(cx.listener(
                                        |gallery, id: &Option<SharedString>, _, cx| {
                                            gallery.choice.clone_from(id);
                                            gallery.choice_open = false;
                                            cx.notify();
                                        },
                                    )),
                            )
                            .child(
                                Segmented::new("gallery-segmented", kinds(), self.segment.clone())
                                    .on_select(cx.listener(|gallery, id: &SharedString, _, cx| {
                                        gallery.segment = id.clone();
                                        cx.notify();
                                    })),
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
            username: row.username.clone(),
            has_password: true,
            password: self.revealed.then(|| "example-password".into()),
            has_totp: true,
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
                ItemDetail::new(item)
                    .selectable(Selectable {
                        uris: vec![self.website.clone()],
                        folder: Some(self.folder.clone()),
                        ..Selectable::default()
                    })
                    .on_toggle_password(cx.listener(|gallery, _, _, cx| {
                        gallery.revealed = !gallery.revealed;
                        cx.notify();
                    }))
                    .on_copy_username(|_, _, _| {})
                    .on_copy_password(|_, _, _| {})
                    .on_edit(|_, _, _| {})
                    .on_delete(|_, _, _| {})
            }))
    }

    fn editing(&self, cx: &Context<Self>) -> impl IntoElement {
        let answered = |answer: &'static str| {
            cx.listener(move |gallery, _, _, cx| {
                gallery.answer = answer.into();
                cx.notify();
            })
        };
        div()
            .flex()
            .items_start()
            .gap_6()
            .child(self.item_form.clone())
            .child(
                div()
                    .flex()
                    .flex_col()
                    .gap_6()
                    .child(self.folder_form.clone())
                    .child(
                        Confirm::new(
                            "Delete this item?",
                            "example-001 moves to the trash, where it can be restored.",
                            "Delete",
                        )
                        .danger()
                        .on_confirm(answered("Answered: delete"))
                        .on_cancel(answered("Answered: cancel")),
                    )
                    .child(Label::new(self.answer.clone()).muted()),
            )
            .child(self.generator.clone())
    }
}

fn entry(id: &'static str, label: &'static str, icon: IconName) -> SidebarEntry {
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

fn kinds() -> Vec<Choice> {
    vec![
        choice("password", "Password"),
        choice("passphrase", "Passphrase"),
    ]
}

/// A value with the shape the options ask for. It is not random: the gallery generates nothing.
fn made_up(options: &GeneratorOptions) -> Zeroizing<String> {
    Zeroizing::new(match options {
        GeneratorOptions::Password { length, .. } => "example-generated-value-"
            .chars()
            .cycle()
            .take(usize::from(*length))
            .collect(),
        GeneratorOptions::Passphrase {
            words, separator, ..
        } => vec!["example"; usize::from(*words)].join(separator),
    })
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
                            .child(self.login.clone())
                            .child(self.unlock.clone()),
                    )
                })
                .when(self.shows("editing"), |gallery| {
                    gallery.child(self.editing(cx))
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
                    let gallery = cx.new(|cx| Gallery::new(std::env::args().nth(1), cx));
                    let first_field = gallery.read(cx).plain.focus_handle(cx);
                    window.focus(&first_field, cx);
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
