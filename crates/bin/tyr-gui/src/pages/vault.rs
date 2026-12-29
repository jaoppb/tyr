//! The page of an unlocked account: the vault, read. The sidebar chooses what the list shows, the
//! list finds an item, and the third column shows it.
//!
//! Every read of the vault restarts the idle timer of the agent (`ipc-contract.md` section 8.4).
//! So the page reads when the person asks for something and never by a clock: a window left open
//! must not keep a vault unlocked.

use std::sync::Arc;
use std::time::Duration;

use gpui::{
    AnyElement, App, AppContext, Context, Entity, EventEmitter, IntoElement, ParentElement, Pixels,
    Render, SharedString, Styled, Task, TaskExt, Window, div, prelude::FluentBuilder, px, rgb,
};
use zeroize::Zeroizing;

use crate::atoms::{Button, ButtonVariant, IconName, Label, TextInput, TextInputEvent};
use crate::backend::{Backend, Code, ErrorCode, Failure, Item, Listing, Session};
use crate::clipboard;
use crate::organisms::{
    Confirm, ItemDetail, ItemList, ItemRow, ItemView, Selectable, Sidebar, SidebarEntry,
    SidebarSection, TotpView,
};
use crate::pages::SessionChanged;
use crate::theme;

/// What the sidebar chose for the list.
#[derive(Clone, PartialEq, Eq, Debug)]
pub(super) enum Place {
    All,
    /// The items that are in no folder.
    Unfiled,
    /// The items of the folder with this name and of the folders under it.
    Folder(String),
    Trash,
}

const ALL: &str = "all";
const UNFILED: &str = "unfiled";
const TRASH: &str = "trash";
/// Before the name of a folder, so that no folder is taken for another entry of the sidebar.
const FOLDER: &str = "folder:";

impl Place {
    fn id(&self) -> SharedString {
        match self {
            Self::All => ALL.into(),
            Self::Unfiled => UNFILED.into(),
            Self::Trash => TRASH.into(),
            Self::Folder(name) => format!("{FOLDER}{name}").into(),
        }
    }

    fn of(id: &str) -> Self {
        match id {
            UNFILED => Self::Unfiled,
            TRASH => Self::Trash,
            _ => id
                .strip_prefix(FOLDER)
                .map_or(Self::All, |name| Self::Folder(name.to_owned())),
        }
    }

    fn holds(&self, folder: Option<&str>) -> bool {
        match self {
            Self::All | Self::Trash => true,
            Self::Unfiled => folder.is_none(),
            Self::Folder(name) => {
                folder.is_some_and(|folder| levels(folder).starts_with(&levels(name)))
            }
        }
    }
}

/// The levels of the name of a folder, the first being the outermost. A `/` in the name puts a
/// folder under another, which is how the Bitwarden clients write a folder in a folder: the
/// vault has no other record of it. A name with an empty level (`a//b`, `/a`) is one level, whole.
fn levels(name: &str) -> Vec<&str> {
    let levels: Vec<&str> = name.split('/').collect();
    if levels.iter().any(|level| level.is_empty()) {
        vec![name]
    } else {
        levels
    }
}

/// How many of the three columns of the vault the window has room for.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(super) enum Layout {
    /// The places, the items and the item, side by side.
    Three,
    /// The places, and the items or the item chosen among them.
    Two,
    /// One at a time: the places, the items or the item.
    One,
}

/// The width of the window from which the three columns fit, in pixels.
const THREE_FROM: f32 = 900.0;
/// The width of the window from which two columns fit, in pixels.
const TWO_FROM: f32 = 600.0;

impl Layout {
    pub(super) fn of(width: Pixels) -> Self {
        if width >= px(THREE_FROM) {
            Self::Three
        } else if width >= px(TWO_FROM) {
            Self::Two
        } else {
            Self::One
        }
    }
}

/// What a window of one column shows while no item is chosen.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(super) enum Pane {
    Items,
    /// The person asked for the places.
    Places,
}

/// The columns drawn.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(super) struct Columns {
    pub(super) places: bool,
    pub(super) items: bool,
    pub(super) item: bool,
}

/// The vault page.
pub struct VaultPage {
    backend: Arc<dyn Backend>,
    profile: Option<String>,
    session: Session,
    /// What the log-in had to say besides: a first sync that failed.
    pub(super) warning: Option<SharedString>,
    pub(super) message: Option<SharedString>,
    pub(super) error: Option<SharedString>,
    /// A sync is on its way. It can take minutes, and holds back neither a lock nor a log-out
    /// (`TM-MEM-14`).
    syncing: bool,
    confirming_log_out: bool,
    search: Entity<TextInput>,
    place: Place,
    /// What a window of one column shows while no item is chosen.
    pub(super) pane: Pane,
    /// The items were not asked for: the page was not opened by something the person did here.
    unread: bool,
    /// The items and the folders, once the agent answered.
    listing: Option<Listing>,
    /// How many lists were asked for. Only the answer to the last one is shown.
    lists: u64,
    /// How many times the chosen item changed. An answer for an earlier choice is dropped, also
    /// when the same item was chosen again since.
    choices: u64,
    /// The ID of the item chosen in the list.
    chosen: Option<String>,
    /// The chosen item, once the agent answered.
    pub(super) item: Option<Item>,
    /// Its password, while the person has it shown.
    pub(super) password: Option<Zeroizing<String>>,
    /// What is shown of the item as texts that can be selected.
    texts: Selectable,
    /// Its one-time code, while it holds.
    pub(super) code: Option<Code>,
    countdown: Option<Task<()>>,
}

impl EventEmitter<SessionChanged> for VaultPage {}

impl VaultPage {
    /// A page for the unlocked `session` of `profile`. With `read` it asks for the items at once;
    /// without, it waits to be asked. A page that the timer of the shell opens, because the
    /// vault was unlocked elsewhere, must not read: that is a read by a clock.
    #[must_use]
    pub fn new(
        backend: Arc<dyn Backend>,
        profile: Option<String>,
        session: Session,
        warning: Option<SharedString>,
        read: bool,
        cx: &mut Context<Self>,
    ) -> Self {
        let search = cx.new(|cx| TextInput::new(cx).placeholder("Search"));
        cx.subscribe(&search, |_, _, _: &TextInputEvent, cx| cx.notify())
            .detach();
        let mut page = Self {
            backend,
            profile,
            session,
            warning,
            message: None,
            error: None,
            syncing: false,
            confirming_log_out: false,
            search,
            place: Place::All,
            pane: Pane::Items,
            unread: true,
            listing: None,
            lists: 0,
            choices: 0,
            chosen: None,
            item: None,
            password: None,
            texts: Selectable::default(),
            code: None,
            countdown: None,
        };
        if read {
            page.list(cx);
        }
        page
    }

    /// The stamp of the session the page was made for.
    #[must_use]
    pub fn stamp(&self) -> Option<&str> {
        self.session.stamp.as_deref()
    }

    /// Replaces what is known of the account, which a sync changes. The items are not read
    /// again for it: a sync the agent runs by its timer would then restart the idle timer too.
    pub fn set_session(&mut self, session: Session, cx: &mut Context<Self>) {
        if self.session != session {
            self.session = session;
            cx.notify();
        }
    }

    fn run<T: Send + 'static>(
        &mut self,
        cx: &mut Context<Self>,
        call: impl FnOnce(&dyn Backend, Option<&str>) -> Result<T, Failure> + Send + 'static,
        done: impl FnOnce(&mut Self, Result<T, Failure>, &mut Context<Self>) + 'static,
    ) {
        self.message = None;
        self.error = None;
        cx.notify();
        let backend = self.backend.clone();
        let profile = self.profile.clone();
        let request =
            cx.background_spawn(async move { call(backend.as_ref(), profile.as_deref()) });
        cx.spawn(async move |page, cx| {
            let answer = request.await;
            page.update(cx, |page, cx| {
                done(page, answer, cx);
                cx.notify();
            })
        })
        .detach_and_log_err(cx);
    }

    /// Tells a refusal. One that says the vault is not open any more has the shell ask what the
    /// profile is now, without waiting for its timer.
    fn failed(&mut self, failure: &Failure, cx: &mut Context<Self>) {
        self.error = Some(failure.message());
        if matches!(
            failure,
            Failure::Refused {
                code: ErrorCode::Locked | ErrorCode::NotLoggedIn | ErrorCode::SessionExpired,
                ..
            }
        ) {
            cx.emit(SessionChanged);
        }
    }

    /// The answer to a request that leaves the vault: the shell shows what the profile is now.
    fn left(&mut self, answer: Result<(), Failure>, cx: &mut Context<Self>) {
        match answer {
            Ok(()) => cx.emit(SessionChanged),
            Err(failure) => self.failed(&failure, cx),
        }
    }

    pub(super) fn sync(&mut self, cx: &mut Context<Self>) {
        if self.syncing {
            return;
        }
        self.syncing = true;
        self.run(
            cx,
            |backend, profile| backend.sync(profile),
            |page, answer, cx| {
                page.syncing = false;
                match answer {
                    Ok(synced) => {
                        page.close_item();
                        page.list(cx);
                        page.warning = None;
                        page.message = Some(
                            format!(
                                "Synced: {}, {}.",
                                counted(synced.items, "item"),
                                counted(synced.folders, "folder")
                            )
                            .into(),
                        );
                        cx.emit(SessionChanged);
                    }
                    Err(failure) => page.failed(&failure, cx),
                }
            },
        );
    }

    pub(super) fn lock(&mut self, cx: &mut Context<Self>) {
        self.run(cx, |backend, profile| backend.lock(profile), Self::left);
    }

    pub(super) fn log_out(&mut self, cx: &mut Context<Self>) {
        self.confirming_log_out = false;
        self.run(cx, |backend, profile| backend.sign_out(profile), Self::left);
    }

    fn ask_log_out(&mut self, asking: bool, cx: &mut Context<Self>) {
        self.confirming_log_out = asking;
        cx.notify();
    }

    /// Asks for the items the sidebar chose, the trash being asked for apart.
    pub(super) fn list(&mut self, cx: &mut Context<Self>) {
        self.unread = false;
        self.lists += 1;
        let asked = self.lists;
        let trash = self.place == Place::Trash;
        self.run(
            cx,
            move |backend, profile| backend.listing(profile, trash),
            move |page, answer, cx| {
                if page.lists != asked {
                    return;
                }
                match answer {
                    Ok(listing) => {
                        // A folder that a sync took away shows nothing and is nowhere to leave.
                        let gone = matches!(
                            &page.place,
                            Place::Folder(name) if !listing
                                .folders
                                .iter()
                                .any(|folder| Place::Folder(name.clone()).holds(Some(folder)))
                        );
                        if gone {
                            page.place = Place::All;
                        }
                        page.listing = Some(listing);
                    }
                    Err(failure) => page.failed(&failure, cx),
                }
            },
        );
    }

    /// Shows what the sidebar chose. A folder narrows the items already read; only the trash is
    /// another question to the agent.
    pub(super) fn go(&mut self, place: Place, cx: &mut Context<Self>) {
        let other_list = (place == Place::Trash) != (self.place == Place::Trash);
        self.place = place;
        self.pane = Pane::Items;
        self.close_item();
        if other_list {
            if let Some(listing) = &mut self.listing {
                listing.items.clear();
            }
            self.list(cx);
        }
        cx.notify();
    }

    /// The columns a window of `layout` shows. With no room for all three, the item chosen takes
    /// the place of the items, and in one column the places are shown only when asked for.
    pub(super) const fn columns(&self, layout: Layout) -> Columns {
        let item = self.chosen.is_some();
        match layout {
            Layout::Three => Columns {
                places: true,
                items: true,
                item: true,
            },
            Layout::Two => Columns {
                places: true,
                items: !item,
                item,
            },
            Layout::One => Columns {
                places: !item && matches!(self.pane, Pane::Places),
                items: !item && matches!(self.pane, Pane::Items),
                item,
            },
        }
    }

    /// Shows the places in a window of one column. Choosing one shows the items again.
    pub(super) fn show_places(&mut self, cx: &mut Context<Self>) {
        self.pane = Pane::Places;
        cx.notify();
    }

    /// Leaves the item for the items it was chosen among.
    pub(super) fn back(&mut self, cx: &mut Context<Self>) {
        self.close_item();
        cx.notify();
    }

    /// Forgets the chosen item, with its password and its code.
    fn close_item(&mut self) {
        self.choices += 1;
        self.chosen = None;
        self.item = None;
        self.texts = Selectable::default();
        self.password = None;
        self.code = None;
        self.countdown = None;
    }

    /// Asks for something of the chosen item. An answer that comes after another item was
    /// chosen is dropped.
    fn of_chosen<T: Send + 'static>(
        &mut self,
        cx: &mut Context<Self>,
        call: impl FnOnce(&dyn Backend, Option<&str>, &str) -> Result<T, Failure> + Send + 'static,
        done: impl FnOnce(&mut Self, T, &mut Context<Self>) + 'static,
    ) {
        let Some(id) = self.chosen.clone() else {
            return;
        };
        let asked = self.choices;
        self.run(
            cx,
            move |backend, profile| call(backend, profile, &id),
            move |page, answer, cx| {
                if page.choices != asked {
                    return;
                }
                match answer {
                    Ok(answer) => done(page, answer, cx),
                    Err(failure) => page.failed(&failure, cx),
                }
            },
        );
    }

    /// Shows the item with `id`. Its password is not asked for.
    pub(super) fn choose(&mut self, id: &str, cx: &mut Context<Self>) {
        self.close_item();
        self.chosen = Some(id.to_owned());
        self.of_chosen(
            cx,
            |backend, profile, id| backend.item(profile, id),
            |page, item, cx| {
                let mut text = |value: &str| cx.new(|cx| TextInput::shown(value, cx));
                page.texts = Selectable {
                    username: item.username.as_deref().map(&mut text),
                    password: None,
                    uris: item.uris.iter().map(|uri| text(uri)).collect(),
                    folder: item.folder.as_deref().map(&mut text),
                };
                page.item = Some(item);
            },
        );
    }

    /// Asks for the password of the chosen item, or takes it off the screen.
    pub(super) fn toggle_password(&mut self, cx: &mut Context<Self>) {
        if self.password.take().is_some() {
            self.texts.password = None;
            return cx.notify();
        }
        self.of_chosen(
            cx,
            |backend, profile, id| backend.password(profile, id),
            |page, password, cx| {
                page.texts.password = Some(cx.new(|cx| TextInput::shown(&password, cx)));
                page.password = Some(password);
            },
        );
    }

    /// Puts the username of the chosen item on the clipboard. The agent is asked nothing.
    pub(super) fn copy_username(&mut self, cx: &mut Context<Self>) {
        let username = self.item.as_ref().and_then(|item| item.username.clone());
        if let Some(username) = username {
            self.error = None;
            self.copied("Username", Zeroizing::new(username), cx);
        }
    }

    /// Puts the password of the chosen item on the clipboard, asking for it unless it is shown.
    /// It is not shown for that.
    pub(super) fn copy_password(&mut self, cx: &mut Context<Self>) {
        if let Some(password) = self.password.clone() {
            self.error = None;
            return self.copied("Password", password, cx);
        }
        self.of_chosen(
            cx,
            |backend, profile, id| backend.password(profile, id),
            |page, password, cx| page.copied("Password", password, cx),
        );
    }

    fn copied(&mut self, what: &str, value: Zeroizing<String>, cx: &mut Context<Self>) {
        clipboard::copy(value, cx);
        self.message = Some(
            format!(
                "{what} copied. The clipboard is cleared after {} seconds, or when this window \
                 is next in front.",
                clipboard::HOLDS.as_secs()
            )
            .into(),
        );
        cx.notify();
    }

    /// Asks for the one-time code of the chosen item.
    pub(super) fn show_code(&mut self, cx: &mut Context<Self>) {
        self.of_chosen(
            cx,
            |backend, profile, id| backend.code(profile, id),
            Self::hold,
        );
    }

    /// Shows `code` for the seconds it still holds, then takes it away. The next code is not
    /// asked for: that would restart the idle timer for as long as the item stays on screen.
    fn hold(&mut self, code: Code, cx: &mut Context<Self>) {
        self.code = Some(code);
        self.countdown = Some(cx.spawn(async move |page, cx| {
            loop {
                cx.background_executor().timer(Duration::from_secs(1)).await;
                let holds = page.update(cx, |page, cx| {
                    cx.notify();
                    match &mut page.code {
                        Some(code) if code.remaining_secs > 1 => {
                            code.remaining_secs -= 1;
                            true
                        }
                        _ => {
                            page.code = None;
                            false
                        }
                    }
                });
                if !matches!(holds, Ok(true)) {
                    break;
                }
            }
        }));
    }

    /// The items the sidebar and the search field leave: those of the place whose name or
    /// username holds what was typed, whatever its case.
    pub(super) fn rows(&self, cx: &App) -> Vec<ItemRow> {
        let needle = self.search.read(cx).text().to_lowercase();
        let has = |text: &str| text.to_lowercase().contains(&needle);
        self.listing
            .iter()
            .flat_map(|listing| &listing.items)
            .filter(|item| self.place.holds(item.folder.as_deref()))
            .filter(|item| has(&item.name) || item.username.as_deref().is_some_and(has))
            .map(|item| ItemRow {
                id: item.id.clone().into(),
                name: item.name.clone().into(),
                username: item.username.clone().map(Into::into),
            })
            .collect()
    }

    /// What to tell of the entries that are left out of the list.
    pub(super) fn left_out(&self) -> Option<SharedString> {
        match self.listing.as_ref()?.unreadable {
            0 => None,
            1 => Some("1 entry of the vault cannot be decrypted and is left out.".into()),
            more => Some(
                format!("{more} entries of the vault cannot be decrypted and are left out.").into(),
            ),
        }
    }

    fn sidebar(listing: &Listing) -> Vec<SidebarSection> {
        let entry = |place: &Place, label: SharedString, icon| SidebarEntry {
            id: place.id(),
            label,
            icon: Some(icon),
            depth: 0,
        };
        // Every level is an entry, also one that no folder is named after: `a/b` alone is `b`
        // under `a`. The list tells the folder of an item by its name, so two folders of one name
        // are one entry.
        let mut paths: Vec<Vec<&str>> = Vec::new();
        for name in &listing.folders {
            let levels = levels(name);
            for depth in 1..=levels.len() {
                let path: Vec<&str> = levels.iter().take(depth).copied().collect();
                if !paths.contains(&path) {
                    paths.push(path);
                }
            }
        }
        // A folder is followed by the ones under it, and the ones of a level are in the order the
        // agent gives the folders: whatever the case, then by the name as written.
        let order = |path: &[&str]| -> Vec<(String, String)> {
            path.iter()
                .map(|level| (level.to_lowercase(), (*level).to_owned()))
                .collect()
        };
        paths.sort_by_key(|path| order(path));
        let mut folders: Vec<SidebarEntry> = paths
            .into_iter()
            .filter_map(|path| {
                let (label, over) = path.split_last()?;
                Some(SidebarEntry {
                    id: Place::Folder(path.join("/")).id(),
                    label: SharedString::new(*label),
                    icon: Some(IconName::Folder),
                    // A name of more levels than `u16` counts is drawn at the deepest.
                    // arch-lint: allow(no-silent-result-drop)
                    depth: u16::try_from(over.len()).unwrap_or(u16::MAX),
                })
            })
            .collect();
        folders.push(entry(&Place::Unfiled, "No folder".into(), IconName::Folder));
        vec![
            SidebarSection {
                title: None,
                entries: vec![
                    entry(&Place::All, "All items".into(), IconName::LayoutGrid),
                    entry(&Place::Trash, "Trash".into(), IconName::Trash),
                ],
            },
            SidebarSection {
                title: Some("Folders".into()),
                entries: folders,
            },
        ]
    }

    /// What the sidebar calls the place the items are of.
    fn place_name(&self, listing: &Listing) -> SharedString {
        let id = self.place.id();
        Self::sidebar(listing)
            .into_iter()
            .flat_map(|section| section.entries)
            .find(|entry| entry.id == id)
            .map_or_else(
                || SharedString::new_static("All items"),
                |entry| entry.label,
            )
    }

    fn view(&self, item: &Item) -> ItemView {
        let shown = |text: &Zeroizing<String>| SharedString::from(text.as_str().to_owned());
        ItemView {
            name: item.name.clone().into(),
            username: item.username.clone().map(Into::into),
            has_password: item.has_password,
            password: self.password.as_ref().map(shown),
            has_totp: item.has_totp,
            totp: self.code.as_ref().map(|code| TotpView {
                code: shown(&code.code),
                remaining_secs: seconds(code.remaining_secs),
                period: seconds(code.period),
            }),
            uris: item.uris.iter().cloned().map(Into::into).collect(),
            folder: item.folder.clone().map(Into::into),
            notes: item.notes.as_ref().map(shown),
        }
    }

    fn line(text: impl Into<SharedString>, color: u32) -> impl IntoElement {
        div().text_sm().text_color(rgb(color)).child(text.into())
    }
}

fn counted(count: u64, of: &str) -> String {
    let plural = if count == 1 { "" } else { "s" };
    format!("{count} {of}{plural}")
}

fn seconds(count: u32) -> u16 {
    // A period that long is drawn as the longest one the bar knows.
    // arch-lint: allow(no-silent-result-drop)
    u16::try_from(count).unwrap_or(u16::MAX)
}

impl VaultPage {
    /// Whose vault it is and when it was synced, and what can be done to all of it.
    fn header(&self, cx: &Context<Self>) -> impl IntoElement {
        let session = &self.session;
        let account = [session.email.clone(), session.server.clone()]
            .into_iter()
            .flatten()
            .collect::<Vec<_>>()
            .join(" · ");
        let synced = session.last_sync.as_ref().map_or_else(
            || "Never synced".to_owned(),
            |at| format!("Last sync: {at}"),
        );
        div()
            .flex()
            .items_center()
            .gap_2()
            .child(
                div()
                    .flex_1()
                    .min_w_0()
                    .flex()
                    .flex_col()
                    .child(Label::new(account))
                    .child(Label::new(synced).muted()),
            )
            .child(
                Button::new("sync", "Sync")
                    .icon(IconName::RefreshCw)
                    .disabled(self.syncing)
                    .on_click(cx.listener(|page, _, _, cx| page.sync(cx))),
            )
            .child(
                Button::new("lock", "Lock")
                    .variant(ButtonVariant::Primary)
                    .on_click(cx.listener(|page, _, _, cx| page.lock(cx))),
            )
            .child(
                Button::new("log-out", "Log out")
                    .variant(ButtonVariant::Danger)
                    .on_click(cx.listener(|page, _, _, cx| page.ask_log_out(true, cx))),
            )
    }

    /// The question before a log-out, or the three columns, or what stands in for them.
    /// The columns of the vault that `layout` has room for.
    fn columns_of(&self, listing: &Listing, layout: Layout, cx: &Context<Self>) -> AnyElement {
        let columns = self.columns(layout);
        let detail = self.item.as_ref().map_or_else(
            || {
                let hint = if self.chosen.is_some() {
                    ""
                } else {
                    "Choose an item"
                };
                div()
                    .flex_1()
                    .flex()
                    .items_center()
                    .justify_center()
                    .child(Label::new(hint).muted())
                    .into_any_element()
            },
            |item| {
                ItemDetail::new(self.view(item))
                    .selectable(self.texts.clone())
                    .when(layout != Layout::Three, |detail| {
                        detail.on_back(cx.listener(|page, _, _, cx| page.back(cx)))
                    })
                    .on_copy_username(cx.listener(|page, _, _, cx| page.copy_username(cx)))
                    .on_copy_password(cx.listener(|page, _, _, cx| page.copy_password(cx)))
                    .on_toggle_password(cx.listener(|page, _, _, cx| page.toggle_password(cx)))
                    .on_show_totp(cx.listener(|page, _, _, cx| page.show_code(cx)))
                    .into_any_element()
            },
        );
        div()
            .flex_1()
            .min_h_0()
            .flex()
            .rounded_md()
            .border_1()
            .border_color(rgb(theme::BORDER))
            .when(columns.places, |body| {
                body.child(
                    Sidebar::new(Self::sidebar(listing))
                        .selected(Some(self.place.id()))
                        .when(layout == Layout::One, Sidebar::fills)
                        .on_select(cx.listener(|page, id: &SharedString, _, cx| {
                            page.go(Place::of(id), cx);
                        })),
                )
            })
            .when(columns.items, |body| {
                body.child(
                    ItemList::new(self.search.clone(), self.rows(cx).into())
                        .selected(self.chosen.clone().map(Into::into))
                        .when(layout != Layout::Three, ItemList::fills)
                        .on_select(cx.listener(|page, id: &SharedString, _, cx| {
                            page.choose(id, cx);
                        })),
                )
            })
            .when(columns.item, |body| body.child(detail))
            .into_any_element()
    }

    fn body(&self, layout: Layout, cx: &Context<Self>) -> AnyElement {
        if self.confirming_log_out {
            div()
                .flex_1()
                .flex()
                .justify_center()
                .pt_8()
                .child(
                    Confirm::new(
                        "Log out?",
                        "The session and the copy of the vault kept on this computer are \
                         deleted. The account on the server is not touched.",
                        "Log out",
                    )
                    .danger()
                    .on_confirm(cx.listener(|page, _, _, cx| page.log_out(cx)))
                    .on_cancel(cx.listener(|page, _, _, cx| page.ask_log_out(false, cx))),
                )
                .into_any_element()
        } else if let Some(listing) = &self.listing {
            self.columns_of(listing, layout, cx)
        } else if self.unread {
            div()
                .flex_1()
                .flex()
                .flex_col()
                .items_center()
                .gap_3()
                .pt_8()
                .child(
                    Label::new(
                        "This vault was unlocked outside this window. Showing it restarts the \
                         idle timer of the agent.",
                    )
                    .muted(),
                )
                .child(
                    Button::new("show-vault", "Show the vault")
                        .variant(ButtonVariant::Primary)
                        .on_click(cx.listener(|page, _, _, cx| page.list(cx))),
                )
                .into_any_element()
        } else if self.error.is_some() {
            div().flex_1().into_any_element()
        } else {
            div()
                .flex_1()
                .flex()
                .justify_center()
                .pt_8()
                .child(Label::new("Reading the vault…").muted())
                .into_any_element()
        }
    }
}

impl Render for VaultPage {
    fn render(&mut self, window: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        let layout = Layout::of(window.viewport_size().width);
        // In one column the places are a page of their own, reached from the name of the one
        // the items are of.
        let place = (layout == Layout::One && self.columns(layout).items)
            .then_some(self.listing.as_ref())
            .flatten()
            .map(|listing| {
                div().flex().child(
                    Button::new("places", self.place_name(listing))
                        .icon(IconName::Folder)
                        .on_click(cx.listener(|page, _, _, cx| page.show_places(cx))),
                )
            });
        div()
            .size_full()
            .flex()
            .flex_col()
            .gap_3()
            .child(self.header(cx))
            .when_some(self.warning.clone(), |page, warning| {
                page.child(Self::line(warning, theme::WARNING))
            })
            .when_some(self.left_out(), |page, left_out| {
                page.child(Self::line(left_out, theme::WARNING))
            })
            .when_some(self.message.clone(), |page, message| {
                page.child(Self::line(message, theme::TEXT))
            })
            .when_some(self.error.clone(), |page, error| {
                page.child(Self::line(error, theme::DANGER_HOVER))
            })
            .children(place)
            .child(self.body(layout, cx))
    }
}

#[cfg(test)]
mod tests {
    use gpui::{TestAppContext, VisualTestContext};

    use super::*;
    use crate::backend::fake::{FakeBackend, FakeItem};

    fn open(
        cx: &mut TestAppContext,
    ) -> (Arc<FakeBackend>, Entity<VaultPage>, &mut VisualTestContext) {
        cx.update(crate::init);
        let backend = Arc::new(FakeBackend::unlocked());
        let agent: Arc<dyn Backend> = backend.clone();
        let session = backend.state(|state| state.session.clone());
        let (page, cx) =
            cx.add_window_view(|_, cx| VaultPage::new(agent, None, session, None, true, cx));
        cx.run_until_parked();
        (backend, page, cx)
    }

    fn names(page: &Entity<VaultPage>, cx: &VisualTestContext) -> Vec<String> {
        page.read_with(cx, |page, cx| {
            page.rows(cx)
                .into_iter()
                .map(|row| row.name.to_string())
                .collect()
        })
    }

    fn go(place: Place, page: &Entity<VaultPage>, cx: &mut VisualTestContext) {
        page.update(cx, |page, cx| page.go(place, cx));
        cx.run_until_parked();
    }

    fn choose(id: &str, page: &Entity<VaultPage>, cx: &mut VisualTestContext) {
        page.update(cx, |page, cx| page.choose(id, cx));
        cx.run_until_parked();
    }

    fn count(backend: &FakeBackend, request: &str) -> usize {
        backend
            .requests()
            .iter()
            .filter(|asked| **asked == request)
            .count()
    }

    #[gpui::test]
    fn the_vault_opens_on_its_items_and_the_trash_is_another_list(cx: &mut TestAppContext) {
        let (_, page, cx) = open(cx);
        assert_eq!(names(&page, cx), ["example-bank", "example-mail"]);
        go(Place::Trash, &page, cx);
        assert_eq!(names(&page, cx), ["example-old"]);
        go(Place::All, &page, cx);
        assert_eq!(names(&page, cx), ["example-bank", "example-mail"]);
    }

    #[gpui::test]
    fn a_folder_and_the_search_narrow_the_items_already_read_and_ask_the_agent_nothing(
        cx: &mut TestAppContext,
    ) {
        let (backend, page, cx) = open(cx);
        go(Place::Folder("Work".to_owned()), &page, cx);
        assert_eq!(names(&page, cx), ["example-bank"]);
        go(Place::Unfiled, &page, cx);
        assert_eq!(names(&page, cx), ["example-mail"]);
        go(Place::All, &page, cx);
        // By the username, and whatever the case.
        page.update(cx, |page, cx| {
            page.search
                .update(cx, |search, cx| search.set_text("ALI", cx));
        });
        assert_eq!(names(&page, cx), ["example-bank"]);
        assert_eq!(count(&backend, "item-list"), 1);
    }

    #[test]
    fn the_place_of_a_folder_is_told_apart_from_the_other_entries_of_the_sidebar() {
        for place in [
            Place::All,
            Place::Unfiled,
            Place::Trash,
            Place::Folder("trash".to_owned()),
            Place::Folder("Work".to_owned()),
        ] {
            assert_eq!(Place::of(&place.id()), place);
        }
    }

    #[gpui::test]
    fn the_password_of_an_item_is_asked_for_only_when_the_person_wants_to_see_it(
        cx: &mut TestAppContext,
    ) {
        let (backend, page, cx) = open(cx);
        choose("id-bank", &page, cx);
        assert!(page.read_with(cx, |page, _| page.item.is_some() && page.password.is_none()));
        assert_eq!(count(&backend, "item-get password"), 0);
        page.update(cx, VaultPage::toggle_password);
        cx.run_until_parked();
        let shown = page.read_with(cx, |page, _| page.password.clone());
        assert_eq!(
            shown.as_deref().map(String::as_str),
            Some("example-value-1")
        );
        page.update(cx, VaultPage::toggle_password);
        assert!(page.read_with(cx, |page, _| page.password.is_none()));
    }

    #[test]
    fn a_narrower_window_has_room_for_fewer_columns() {
        assert_eq!(Layout::of(px(900.0)), Layout::Three);
        assert_eq!(Layout::of(px(899.0)), Layout::Two);
        assert_eq!(Layout::of(px(600.0)), Layout::Two);
        assert_eq!(Layout::of(px(599.0)), Layout::One);
    }

    fn drawn(layout: Layout, page: &Entity<VaultPage>, cx: &VisualTestContext) -> [bool; 3] {
        let columns = page.read_with(cx, |page, _| page.columns(layout));
        [columns.places, columns.items, columns.item]
    }

    #[gpui::test]
    fn with_no_room_for_three_columns_the_item_takes_the_place_of_the_items(
        cx: &mut TestAppContext,
    ) {
        let (_, page, cx) = open(cx);
        assert_eq!(drawn(Layout::Three, &page, cx), [true, true, true]);
        assert_eq!(drawn(Layout::Two, &page, cx), [true, true, false]);
        assert_eq!(drawn(Layout::One, &page, cx), [false, true, false]);
        choose("id-bank", &page, cx);
        assert_eq!(drawn(Layout::Three, &page, cx), [true, true, true]);
        assert_eq!(drawn(Layout::Two, &page, cx), [true, false, true]);
        assert_eq!(drawn(Layout::One, &page, cx), [false, false, true]);
        page.update(cx, VaultPage::back);
        assert_eq!(drawn(Layout::One, &page, cx), [false, true, false]);
        assert!(page.read_with(cx, |page, _| page.item.is_none() && page.password.is_none()));
        assert_eq!(selectable(&page, cx), Vec::<String>::new());
    }

    #[gpui::test]
    fn in_one_column_the_places_are_shown_when_asked_for_and_left_by_choosing_one(
        cx: &mut TestAppContext,
    ) {
        let (_, page, cx) = open(cx);
        page.update(cx, VaultPage::show_places);
        assert_eq!(drawn(Layout::One, &page, cx), [true, false, false]);
        // The other layouts always show the places: asking for them changes nothing there.
        assert_eq!(drawn(Layout::Two, &page, cx), [true, true, false]);
        go(Place::Trash, &page, cx);
        assert_eq!(drawn(Layout::One, &page, cx), [false, true, false]);
    }

    fn selectable(page: &Entity<VaultPage>, cx: &VisualTestContext) -> Vec<String> {
        page.read_with(cx, |page, cx| {
            let texts = &page.texts;
            texts
                .username
                .iter()
                .chain(&texts.password)
                .chain(&texts.uris)
                .chain(&texts.folder)
                .map(|text| text.read(cx).text().to_owned())
                .collect()
        })
    }

    #[gpui::test]
    fn the_values_of_the_item_can_be_selected_and_the_password_only_while_it_is_shown(
        cx: &mut TestAppContext,
    ) {
        let (_, page, cx) = open(cx);
        choose("id-bank", &page, cx);
        let shown = selectable(&page, cx);
        assert!(shown.contains(&"alice".to_owned()), "{shown:?}");
        assert!(!shown.contains(&"example-value-1".to_owned()));
        page.update(cx, VaultPage::toggle_password);
        cx.run_until_parked();
        assert!(selectable(&page, cx).contains(&"example-value-1".to_owned()));
        page.update(cx, VaultPage::toggle_password);
        assert!(!selectable(&page, cx).contains(&"example-value-1".to_owned()));
        page.update(cx, VaultPage::toggle_password);
        cx.run_until_parked();
        choose("id-mail", &page, cx);
        let shown = selectable(&page, cx);
        assert!(!shown.contains(&"alice".to_owned()), "{shown:?}");
        assert!(!shown.contains(&"example-value-1".to_owned()));
    }

    fn on_clipboard(cx: &VisualTestContext) -> Option<String> {
        cx.read_from_clipboard().and_then(|item| item.text())
    }

    #[gpui::test]
    fn the_username_is_copied_from_what_is_shown_and_the_agent_is_asked_nothing(
        cx: &mut TestAppContext,
    ) {
        let (backend, page, cx) = open(cx);
        choose("id-bank", &page, cx);
        let asked = backend.requests().len();
        page.update(cx, VaultPage::copy_username);
        cx.run_until_parked();
        assert_eq!(on_clipboard(cx).as_deref(), Some("alice"));
        assert_eq!(backend.requests().len(), asked);
        assert!(page.read_with(cx, |page, _| page.message.is_some()));
    }

    #[gpui::test]
    fn the_password_is_copied_without_being_shown_and_leaves_the_clipboard_by_itself(
        cx: &mut TestAppContext,
    ) {
        let (backend, page, cx) = open(cx);
        choose("id-bank", &page, cx);
        page.update(cx, VaultPage::copy_password);
        cx.run_until_parked();
        assert_eq!(on_clipboard(cx).as_deref(), Some("example-value-1"));
        assert_eq!(count(&backend, "item-get password"), 1);
        assert!(page.read_with(cx, |page, _| page.password.is_none()));
        cx.executor().advance_clock(clipboard::HOLDS);
        cx.run_until_parked();
        assert_eq!(on_clipboard(cx), None);
    }

    #[gpui::test]
    fn a_password_that_is_shown_is_copied_without_asking_for_it_again(cx: &mut TestAppContext) {
        let (backend, page, cx) = open(cx);
        choose("id-bank", &page, cx);
        page.update(cx, VaultPage::toggle_password);
        cx.run_until_parked();
        page.update(cx, VaultPage::copy_password);
        cx.run_until_parked();
        assert_eq!(on_clipboard(cx).as_deref(), Some("example-value-1"));
        assert_eq!(count(&backend, "item-get password"), 1);
    }

    #[gpui::test]
    fn a_password_asked_for_one_item_is_not_copied_once_another_is_chosen(cx: &mut TestAppContext) {
        let (_, page, cx) = open(cx);
        choose("id-bank", &page, cx);
        page.update(cx, |page, cx| {
            page.copy_password(cx);
            page.choose("id-mail", cx);
        });
        cx.run_until_parked();
        assert_eq!(on_clipboard(cx), None);
    }

    #[gpui::test]
    fn a_copied_password_leaves_the_clipboard_also_when_the_page_is_gone(cx: &mut TestAppContext) {
        let (_, page, cx) = open(cx);
        choose("id-bank", &page, cx);
        page.update(cx, VaultPage::copy_password);
        cx.run_until_parked();
        cx.update(|window, _| window.remove_window());
        drop(page);
        cx.run_until_parked();
        assert_eq!(on_clipboard(cx).as_deref(), Some("example-value-1"));
        cx.executor().advance_clock(clipboard::HOLDS);
        cx.run_until_parked();
        assert_eq!(on_clipboard(cx), None);
    }

    #[gpui::test]
    fn choosing_another_item_takes_the_password_and_the_code_of_the_first_off_the_screen(
        cx: &mut TestAppContext,
    ) {
        let (_, page, cx) = open(cx);
        choose("id-bank", &page, cx);
        page.update(cx, |page, cx| {
            page.toggle_password(cx);
            page.show_code(cx);
        });
        cx.run_until_parked();
        assert!(page.read_with(cx, |page, _| page.password.is_some() && page.code.is_some()));
        choose("id-mail", &page, cx);
        assert!(page.read_with(cx, |page, _| page.password.is_none() && page.code.is_none()));
    }

    #[gpui::test]
    fn a_one_time_code_counts_down_and_goes_away_with_no_other_asked_for(cx: &mut TestAppContext) {
        let (backend, page, cx) = open(cx);
        choose("id-bank", &page, cx);
        page.update(cx, VaultPage::show_code);
        cx.run_until_parked();
        let left = |cx: &VisualTestContext| {
            page.read_with(cx, |page, _| {
                page.code.as_ref().map(|code| code.remaining_secs)
            })
        };
        assert_eq!(left(cx), Some(3));
        cx.executor().advance_clock(Duration::from_secs(1));
        cx.run_until_parked();
        assert_eq!(left(cx), Some(2));
        cx.executor().advance_clock(Duration::from_secs(2));
        cx.run_until_parked();
        assert_eq!(left(cx), None);
        cx.executor().advance_clock(Duration::from_secs(60));
        cx.run_until_parked();
        assert_eq!(count(&backend, "item-totp"), 1);
    }

    #[gpui::test]
    fn a_password_that_comes_after_another_item_was_chosen_is_not_shown_as_that_item_s(
        cx: &mut TestAppContext,
    ) {
        let (_, page, cx) = open(cx);
        choose("id-bank", &page, cx);
        page.update(cx, |page, cx| {
            page.toggle_password(cx);
            page.choose("id-mail", cx);
        });
        cx.run_until_parked();
        let (shown, password) = page.read_with(cx, |page, _| {
            (
                page.item.as_ref().map(|item| item.name.clone()),
                page.password.clone(),
            )
        });
        assert_eq!(shown.as_deref(), Some("example-mail"));
        assert!(password.is_none());
    }

    #[gpui::test]
    fn a_password_asked_for_before_the_item_was_left_and_chosen_again_is_not_shown(
        cx: &mut TestAppContext,
    ) {
        let (_, page, cx) = open(cx);
        choose("id-bank", &page, cx);
        page.update(cx, |page, cx| {
            page.toggle_password(cx);
            page.show_code(cx);
            page.choose("id-mail", cx);
            page.choose("id-bank", cx);
        });
        cx.run_until_parked();
        assert!(page.read_with(cx, |page, _| {
            page.item.is_some() && page.password.is_none() && page.code.is_none()
        }));
    }

    #[gpui::test]
    fn leaving_the_place_or_syncing_takes_the_item_and_its_password_off_the_screen(
        cx: &mut TestAppContext,
    ) {
        let (_, page, cx) = open(cx);
        let shown = |page: &Entity<VaultPage>, cx: &mut VisualTestContext| {
            choose("id-bank", page, cx);
            page.update(cx, VaultPage::toggle_password);
            cx.run_until_parked();
            assert!(page.read_with(cx, |page, _| page.password.is_some()));
        };
        shown(&page, cx);
        go(Place::Unfiled, &page, cx);
        assert!(page.read_with(cx, |page, _| page.item.is_none() && page.password.is_none()));
        shown(&page, cx);
        page.update(cx, VaultPage::sync);
        cx.run_until_parked();
        assert!(page.read_with(cx, |page, _| page.item.is_none() && page.password.is_none()));
    }

    #[gpui::test(iterations = 30)]
    fn only_the_last_list_asked_for_is_shown_whatever_the_order_of_the_answers(
        cx: &mut TestAppContext,
    ) {
        let (_, page, cx) = open(cx);
        page.update(cx, |page, cx| {
            page.go(Place::Trash, cx);
            page.go(Place::All, cx);
        });
        cx.run_until_parked();
        assert_eq!(names(&page, cx), ["example-bank", "example-mail"]);
    }

    #[gpui::test]
    fn two_folders_of_one_name_are_one_entry_of_the_sidebar(cx: &mut TestAppContext) {
        let (backend, page, cx) = open(cx);
        backend.state(|state| state.folders = vec!["Home", "Work", "Work"]);
        page.update(cx, VaultPage::sync);
        cx.run_until_parked();
        let ids = page.read_with(cx, |page, _| {
            let listing = page.listing.as_ref().expect("the vault was read");
            VaultPage::sidebar(listing)
                .into_iter()
                .flat_map(|section| section.entries)
                .map(|entry| entry.id.to_string())
                .collect::<Vec<_>>()
        });
        assert_eq!(
            ids,
            ["all", "trash", "folder:Home", "folder:Work", "unfiled"]
        );
    }

    fn folders(page: &Entity<VaultPage>, cx: &VisualTestContext) -> Vec<(String, u16)> {
        page.read_with(cx, |page, _| {
            let listing = page.listing.as_ref().expect("the vault was read");
            VaultPage::sidebar(listing)
                .into_iter()
                .flat_map(|section| section.entries)
                .filter(|entry| entry.id.starts_with(FOLDER))
                .map(|entry| (entry.id.to_string(), entry.depth))
                .collect()
        })
    }

    #[gpui::test]
    fn a_slash_in_the_name_puts_a_folder_under_another_in_the_sidebar(cx: &mut TestAppContext) {
        let (backend, page, cx) = open(cx);
        // In the order of the agent, where `Work Stuff` comes between `Work` and `Work/Mail`.
        backend.state(|state| {
            state.folders = vec!["Home/Bills", "Work", "Work Stuff", "Work/Mail", "a//b"];
        });
        page.update(cx, VaultPage::sync);
        cx.run_until_parked();
        let expected = [
            ("folder:a//b", 0),
            ("folder:Home", 0),
            ("folder:Home/Bills", 1),
            ("folder:Work", 0),
            ("folder:Work/Mail", 1),
            ("folder:Work Stuff", 0),
        ];
        assert_eq!(
            folders(&page, cx),
            expected.map(|(id, depth)| (id.to_owned(), depth))
        );
    }

    #[gpui::test]
    fn a_folder_shows_its_items_and_the_items_of_the_folders_under_it(cx: &mut TestAppContext) {
        let (backend, page, cx) = open(cx);
        backend.state(|state| {
            state.folders = vec!["Work", "Work/Mail", "Workshop"];
            state.items[0].folder = Some("Work");
            state.items[1].folder = Some("Work/Mail");
            state.items[2].folder = Some("Workshop");
            state.items[2].trashed = false;
        });
        page.update(cx, VaultPage::sync);
        cx.run_until_parked();
        go(Place::Folder("Work".to_owned()), &page, cx);
        assert_eq!(names(&page, cx), ["example-bank", "example-mail"]);
        go(Place::Folder("Work/Mail".to_owned()), &page, cx);
        assert_eq!(names(&page, cx), ["example-mail"]);
        go(Place::Folder("Workshop".to_owned()), &page, cx);
        assert_eq!(names(&page, cx), ["example-old"]);
    }

    #[gpui::test]
    fn a_level_that_no_folder_is_named_after_is_kept_while_a_folder_is_under_it(
        cx: &mut TestAppContext,
    ) {
        let (backend, page, cx) = open(cx);
        backend.state(|state| state.folders = vec!["Work/Mail"]);
        go(Place::Folder("Work".to_owned()), &page, cx);
        page.update(cx, VaultPage::sync);
        cx.run_until_parked();
        assert_eq!(
            page.read_with(cx, |page, _| page.place.clone()),
            Place::Folder("Work".to_owned())
        );
    }

    #[gpui::test]
    fn a_folder_that_a_sync_took_away_is_left_for_all_the_items(cx: &mut TestAppContext) {
        let (backend, page, cx) = open(cx);
        go(Place::Folder("Work".to_owned()), &page, cx);
        backend.state(|state| state.folders.clear());
        page.update(cx, VaultPage::sync);
        cx.run_until_parked();
        assert_eq!(page.read_with(cx, |page, _| page.place.clone()), Place::All);
    }

    #[gpui::test]
    fn a_page_that_was_not_opened_by_the_person_reads_nothing_until_it_is_asked(
        cx: &mut TestAppContext,
    ) {
        cx.update(crate::init);
        let backend = Arc::new(FakeBackend::unlocked());
        let agent: Arc<dyn Backend> = backend.clone();
        let session = backend.state(|state| state.session.clone());
        let (page, cx) =
            cx.add_window_view(|_, cx| VaultPage::new(agent, None, session, None, false, cx));
        cx.run_until_parked();
        assert_eq!(backend.requests(), Vec::<&str>::new());
        page.update(cx, VaultPage::list);
        cx.run_until_parked();
        assert_eq!(names(&page, cx), ["example-bank", "example-mail"]);
    }

    #[gpui::test]
    fn an_item_with_no_one_time_code_says_so_when_one_is_asked_for(cx: &mut TestAppContext) {
        let (_, page, cx) = open(cx);
        choose("id-mail", &page, cx);
        page.update(cx, VaultPage::show_code);
        cx.run_until_parked();
        let (code, error) = page.read_with(cx, |page, _| (page.code.is_some(), page.error.clone()));
        assert!(!code);
        assert_eq!(error.as_deref(), Some("This item has nothing there."));
    }

    #[gpui::test]
    fn a_sync_from_the_window_reads_the_items_again(cx: &mut TestAppContext) {
        let (backend, page, cx) = open(cx);
        backend.state(|state| {
            state.items.push(FakeItem {
                id: "id-new",
                name: "example-new",
                ..FakeItem::default()
            });
        });
        assert_eq!(names(&page, cx), ["example-bank", "example-mail"]);
        page.update(cx, VaultPage::sync);
        cx.run_until_parked();
        assert_eq!(
            names(&page, cx),
            ["example-bank", "example-mail", "example-new"]
        );
        let message = page.read_with(cx, |page, _| page.message.clone());
        assert_eq!(message.as_deref(), Some("Synced: 3 items, 1 folder."));
    }

    #[gpui::test]
    fn entries_that_cannot_be_decrypted_are_counted_for_the_person(cx: &mut TestAppContext) {
        let (backend, page, cx) = open(cx);
        assert_eq!(page.read_with(cx, |page, _| page.left_out()), None);
        backend.state(|state| state.unreadable = 2);
        page.update(cx, VaultPage::sync);
        cx.run_until_parked();
        let left_out = page.read_with(cx, |page, _| page.left_out());
        assert!(left_out.is_some_and(|text| text.starts_with("2 entries")));
    }
}
