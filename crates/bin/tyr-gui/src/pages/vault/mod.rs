//! The page of an unlocked account: the vault, read. The sidebar chooses what the list shows, the
//! list finds an item, and the third column shows it.
//!
//! Every read of the vault restarts the idle timer of the agent (`ipc-contract.md` section 8.4).
//! So the page reads when the person asks for something and never by a clock: a window left open
//! must not keep a vault unlocked.

use std::collections::BTreeSet;
use std::rc::Rc;
use std::sync::Arc;
use std::time::Duration;

use gpui::{
    AnyElement, App, AppContext, ClickEvent, Context, Entity, EventEmitter, FocusHandle,
    IntoElement, ParentElement, Render, ScrollStrategy, SharedString, Styled, Task, TaskExt,
    Window, div, prelude::FluentBuilder,
};
use zeroize::Zeroizing;

use crate::atoms::{Button, ButtonVariant, IconName, Label, TextInput, TextInputEvent};
use crate::backend::{
    AccountStamp, Backend, Code, ErrorCode, Failure, Item, ItemId, Listing, ProfileName, Session,
};
use crate::clipboard;
use crate::molecules::Cursor;
use crate::organisms::{
    Confirm, ItemDetail, ItemList, ItemRow, ItemView, Selectable, Sidebar, SidebarEntry,
    SidebarSection, TotpView, back_button,
};
use crate::pages::SessionChanged;
use crate::theme;

mod place;

use place::levels;
pub(super) use place::{Columns, Layout, Pane, Place};

/// Whether the password of the chosen item was asked for to be shown.
#[derive(Clone, Copy, PartialEq, Eq, Default)]
enum Reveal {
    /// It was not, or it came, or the person took the request back.
    #[default]
    Rest,
    /// It was, and the answer is still to come.
    Asked,
}

/// Whether the person asked to leave the vault, with a lock or a log-out, and has asked nothing
/// of it since.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Stay {
    Here,
    Leaving,
}

/// A column of the vault.
#[derive(Clone, Copy)]
enum Column {
    Places,
    Items,
    Item,
}

/// The vault page.
pub struct VaultPage {
    backend: Arc<dyn Backend>,
    profile: Option<ProfileName>,
    session: Session,
    /// What the log-in had to say besides: a first sync that failed.
    pub(super) warning: Option<SharedString>,
    pub(super) message: Option<SharedString>,
    pub(super) error: Option<SharedString>,
    /// A sync is on its way. It can take minutes, and holds back neither a lock nor a log-out
    /// (`TM-MEM-14`).
    syncing: bool,
    stay: Stay,
    pub(super) confirming_log_out: bool,
    /// The focus of `Cancel` in the question before a log-out.
    cancel: FocusHandle,
    /// The focus of `Log out`, which takes it back when the question is cancelled, and of `Back`.
    log_out: FocusHandle,
    back: FocusHandle,
    revealing: Reveal,
    search: Entity<TextInput>,
    pub(super) place: Place,
    /// What a window of one column shows while no item is chosen.
    pub(super) pane: Pane,
    /// The items were not asked for: the page was not opened by something the person did here.
    unread: bool,
    /// The items and the folders, once the agent answered.
    listing: Option<Listing>,
    /// The sidebar of `listing`, built when it comes and not at every frame.
    sections: Rc<[SidebarSection<Place>]>,
    /// The items of `listing` that the place and the search leave, kept until one of the three
    /// changes.
    rows: Rc<[ItemRow]>,
    /// Where the keyboard is among the places, and among the items.
    places: Cursor,
    pub(super) items: Cursor,
    /// How many lists were asked for. Only the answer to the last one is shown.
    lists: u64,
    /// How many times the chosen item changed. An answer for an earlier choice is dropped, also
    /// when the same item was chosen again since.
    choices: u64,
    /// The ID of the item chosen in the list.
    chosen: Option<ItemId>,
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
        profile: Option<ProfileName>,
        session: Session,
        warning: Option<SharedString>,
        read: bool,
        cx: &mut Context<Self>,
    ) -> Self {
        let search = cx.new(|cx| TextInput::new(cx).placeholder("Search"));
        cx.subscribe(&search, |page, _, _: &TextInputEvent, cx| {
            page.filter(cx);
            cx.notify();
        })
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
            cancel: cx.focus_handle(),
            back: cx.focus_handle(),
            log_out: cx.focus_handle(),
            stay: Stay::Here,
            revealing: Reveal::Rest,
            search,
            place: Place::All,
            pane: Pane::Items,
            unread: true,
            listing: None,
            sections: Rc::new([]),
            rows: Rc::new([]),
            places: Cursor::new(cx),
            items: Cursor::new(cx),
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
    pub const fn stamp(&self) -> Option<&AccountStamp> {
        self.session.stamp.as_ref()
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
        call: impl FnOnce(&dyn Backend, Option<&ProfileName>) -> Result<T, Failure> + Send + 'static,
        done: impl FnOnce(&mut Self, Result<T, Failure>, &mut Context<Self>) + 'static,
    ) {
        self.message = None;
        self.error = None;
        cx.notify();
        let backend = self.backend.clone();
        let profile = self.profile.clone();
        let request = cx.background_spawn(async move { call(backend.as_ref(), profile.as_ref()) });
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
        self.revealing = Reveal::Rest;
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
        self.stay = Stay::Here;
        self.run(
            cx,
            |backend, profile| backend.sync(profile),
            |page, answer, cx| {
                page.syncing = false;
                // The person left meanwhile: a sync that ends after that reads nothing of the
                // vault, and what the lock or the log-out answered stays told.
                if page.stay == Stay::Leaving {
                    return;
                }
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
        self.leave(cx);
        self.run(cx, |backend, profile| backend.lock(profile), Self::left);
    }

    pub(super) fn log_out(&mut self, cx: &mut Context<Self>) {
        self.confirming_log_out = false;
        self.leave(cx);
        self.run(cx, |backend, profile| backend.sign_out(profile), Self::left);
    }

    /// Forgets what was read of the vault and takes what was copied off the clipboard: the
    /// person asked to leave, whatever the agent answers and whenever it does. An answer on its
    /// way, to a list, to a sync or to something of an item, is dropped.
    fn leave(&mut self, cx: &mut Context<Self>) {
        self.stay = Stay::Leaving;
        self.close_item();
        self.lists += 1;
        self.read(None, cx);
        clipboard::forget(cx);
    }

    /// Forgets the chosen item, for a page that is kept while nothing shows it.
    pub(super) fn put_away(&mut self, cx: &mut Context<Self>) {
        self.close_item();
        cx.notify();
    }

    /// For a page that was kept while nothing showed it. One the person had left holds nothing
    /// of the vault, which was unlocked again from elsewhere: it offers to read it. One whose
    /// lock or log-out failed was never locked, and tells that and offers to read it already.
    pub(super) fn shown_again(&mut self) {
        if self.stay == Stay::Leaving && self.error.is_none() {
            self.unread = true;
        }
    }

    /// Shows the question before a log-out, with the focus on the answer that does nothing, or
    /// takes the question away and gives the focus back to `Log out`.
    pub(super) fn ask_log_out(
        &mut self,
        asking: bool,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        self.confirming_log_out = asking;
        let handle = if asking { &self.cancel } else { &self.log_out };
        window.focus(handle, cx);
        cx.notify();
    }

    /// Asks for the items the sidebar chose, the trash being asked for apart.
    pub(super) fn list(&mut self, cx: &mut Context<Self>) {
        self.unread = false;
        self.stay = Stay::Here;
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
                        page.read(Some(listing), cx);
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
        self.filter(cx);
        cx.notify();
    }

    /// What the page says while it shows nothing of the vault and waits for the agent.
    pub(super) const fn waiting(&self) -> &'static str {
        match self.stay {
            Stay::Here => "Reading the vault…",
            Stay::Leaving => "Leaving the vault…",
        }
    }

    /// Takes `listing` as what the vault holds, or nothing of it.
    fn read(&mut self, listing: Option<Listing>, cx: &App) {
        self.sections = listing.as_ref().map_or_else(Vec::new, Self::sidebar).into();
        self.listing = listing;
        self.filter(cx);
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

    /// Gives the focus to the column that took the place of `left`, where a choice was just
    /// made. With room for `left` beside the others nothing took its place, and the focus stays.
    ///
    /// The focus is moved with the choice and not when it is found lost: gpui draws no frame
    /// for a focus given by what listens for a lost one, and the keys would go nowhere.
    fn follow(&self, left: Column, window: &mut Window, cx: &mut App) {
        let columns = self.columns(Layout::of(window.viewport_size().width));
        let still_drawn = match left {
            Column::Places => columns.places,
            Column::Items => columns.items,
            Column::Item => columns.item,
        };
        if still_drawn {
            return;
        }
        if columns.item {
            window.focus(&self.back, cx);
        } else if columns.items {
            self.items.focus(window, cx);
        } else {
            self.places.focus(window, cx);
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
        self.revealing = Reveal::Rest;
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
        call: impl FnOnce(&dyn Backend, Option<&ProfileName>, &ItemId) -> Result<T, Failure>
        + Send
        + 'static,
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
                    Err(failure) => {
                        // An item that never came is not left chosen: a window with no room
                        // for the list beside it would show neither.
                        if page.item.is_none() {
                            page.close_item();
                        }
                        page.failed(&failure, cx);
                    }
                }
            },
        );
    }

    /// Shows the item with `id`. Its password is not asked for.
    pub(super) fn choose(&mut self, id: &ItemId, cx: &mut Context<Self>) {
        self.close_item();
        self.chosen = Some(id.clone());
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
        // A second press before the password came takes the first one back: pressed twice, the
        // eye leaves the password as it was, hidden.
        if std::mem::take(&mut self.revealing) == Reveal::Asked {
            return;
        }
        self.revealing = Reveal::Asked;
        self.of_chosen(
            cx,
            |backend, profile, id| backend.password(profile, id),
            |page, password, cx| {
                if std::mem::take(&mut page.revealing) == Reveal::Rest {
                    return;
                }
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

    /// The items the sidebar and the search field leave.
    pub(super) fn rows(&self) -> Rc<[ItemRow]> {
        self.rows.clone()
    }

    /// Works out the rows again: the items of the place whose name or username holds what was
    /// typed, whatever its case. For a change of the items, of the place or of the search.
    fn filter(&mut self, cx: &App) {
        // Another list: it is shown from its top, and the keyboard starts at its first row.
        self.items.set(0);
        self.items
            .uniform
            .scroll_to_item_strict(0, ScrollStrategy::Top);
        let needle = self.search.read(cx).text().to_lowercase();
        let has = |text: &str| text.to_lowercase().contains(&needle);
        self.rows = self
            .listing
            .iter()
            .flat_map(|listing| &listing.items)
            .filter(|item| self.place.holds(item.folder.as_deref()))
            .filter(|item| has(&item.name) || item.username.as_deref().is_some_and(has))
            .map(|item| ItemRow {
                id: SharedString::new(item.id.as_str()),
                name: item.name.clone().into(),
                username: item.username.clone().map(Into::into),
            })
            .collect();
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

    fn sidebar(listing: &Listing) -> Vec<SidebarSection<Place>> {
        let entry = |place: Place, label: &'static str, icon| SidebarEntry {
            id: place,
            label: label.into(),
            icon: Some(icon),
            depth: 0,
        };
        // Every level is an entry, also one that no folder is named after: `a/b` alone is `b`
        // under `a`. The list tells the folder of an item by its name, so two folders of one name
        // are one entry.
        let mut paths: BTreeSet<Vec<&str>> = BTreeSet::new();
        for name in &listing.folders {
            let levels: Vec<&str> = levels(name).collect();
            for depth in 1..=levels.len() {
                if !paths.contains(&levels[..depth]) {
                    paths.insert(levels[..depth].to_vec());
                }
            }
        }
        // A folder is followed by the ones under it, and the ones of a level are in the order the
        // agent gives the folders: whatever the case, then by the name as written.
        let mut paths: Vec<Vec<&str>> = paths.into_iter().collect();
        paths.sort_by_cached_key(|path| {
            path.iter()
                .map(|level| (level.to_lowercase(), (*level).to_owned()))
                .collect::<Vec<_>>()
        });
        let mut folders: Vec<SidebarEntry<Place>> = paths
            .into_iter()
            .filter_map(|path| {
                let (label, over) = path.split_last()?;
                Some(SidebarEntry {
                    id: Place::Folder(path.join("/")),
                    label: SharedString::new(*label),
                    icon: Some(IconName::Folder),
                    // A name of more levels than `u16` counts is drawn at the deepest.
                    // arch-lint: allow(no-silent-result-drop)
                    depth: u16::try_from(over.len()).unwrap_or(u16::MAX),
                })
            })
            .collect();
        folders.push(entry(Place::Unfiled, "No folder", IconName::Folder));
        vec![
            SidebarSection {
                title: None,
                entries: vec![
                    entry(Place::All, "All items", IconName::LayoutGrid),
                    entry(Place::Trash, "Trash", IconName::Trash),
                ],
            },
            SidebarSection {
                title: Some("Folders".into()),
                entries: folders,
            },
        ]
    }

    /// What the sidebar calls the place the items are of.
    fn place_name(&self) -> SharedString {
        self.sections
            .iter()
            .flat_map(|section| &section.entries)
            .find(|entry| entry.id == self.place)
            .map_or_else(
                || SharedString::new_static("All items"),
                |entry| entry.label.clone(),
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
                remaining_secs: code.remaining_secs,
                period: code.period,
            }),
            uris: item.uris.iter().cloned().map(Into::into).collect(),
            folder: item.folder.clone().map(Into::into),
            notes: item.notes.as_ref().map(shown),
        }
    }

    fn line(text: impl Into<SharedString>, color: theme::Rgb) -> impl IntoElement {
        div().text_sm().text_color(color).child(text.into())
    }
}

fn counted(count: u64, of: &str) -> String {
    let plural = if count == 1 { "" } else { "s" };
    format!("{count} {of}{plural}")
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
                    .focus(self.log_out.clone())
                    .on_click(
                        cx.listener(|page, _, window, cx| page.ask_log_out(true, window, cx)),
                    ),
            )
    }

    /// The columns of the vault that `layout` has room for.
    fn columns_of(&self, layout: Layout, cx: &Context<Self>) -> AnyElement {
        let columns = self.columns(layout);
        let back = || {
            cx.listener(|page, _: &ClickEvent, window, cx| {
                page.back(cx);
                page.follow(Column::Item, window, cx);
            })
        };
        let detail = self.item.as_ref().map_or_else(
            || {
                if self.chosen.is_some() && layout != Layout::Three {
                    // The item has not come, and took the place of the list: the way back to
                    // the list is there before it.
                    return div()
                        .flex_1()
                        .p_4()
                        .child(back_button(Some(self.back.clone()), Rc::new(back())))
                        .into_any_element();
                }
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
                        detail.back_focus(self.back.clone()).on_back(back())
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
            .border_color(theme::BORDER)
            .when(columns.places, |body| {
                body.child(
                    Sidebar::new(self.sections.clone())
                        .cursor(self.places.clone())
                        .selected(Some(self.place.clone()))
                        .when(layout == Layout::One, Sidebar::fills)
                        .on_select(cx.listener(|page, place: &Place, window, cx| {
                            page.go(place.clone(), cx);
                            page.follow(Column::Places, window, cx);
                        })),
                )
            })
            .when(columns.items, |body| {
                body.child(
                    ItemList::new(self.search.clone(), self.rows())
                        .cursor(self.items.clone())
                        .selected(
                            self.chosen
                                .as_ref()
                                .map(|id| SharedString::new(id.as_str())),
                        )
                        .when(layout != Layout::Three, ItemList::fills)
                        .on_select(cx.listener(|page, id: &SharedString, window, cx| {
                            page.choose(&ItemId::new(id.as_ref()), cx);
                            page.follow(Column::Items, window, cx);
                        })),
                )
            })
            .when(columns.item, |body| body.child(detail))
            .into_any_element()
    }

    /// The question before a log-out, or the columns, or what stands in for them.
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
                    .cancel_focus(self.cancel.clone())
                    .on_cancel(
                        cx.listener(|page, _, window, cx| page.ask_log_out(false, window, cx)),
                    ),
                )
                .into_any_element()
        } else if self.listing.is_some() {
            self.columns_of(layout, cx)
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
                    .muted()
                    .wrapped(),
                )
                .child(
                    Button::new("show-vault", "Show the vault")
                        .variant(ButtonVariant::Primary)
                        .on_click(cx.listener(|page, _, _, cx| page.list(cx))),
                )
                .into_any_element()
        } else if self.error.is_some() {
            // The error is told above; the vault that was not read can be asked for again.
            div()
                .flex_1()
                .flex()
                .justify_center()
                .pt_8()
                .child(
                    Button::new("read-again", "Read the vault again")
                        .on_click(cx.listener(|page, _, _, cx| page.list(cx))),
                )
                .into_any_element()
        } else {
            div()
                .flex_1()
                .flex()
                .justify_center()
                .pt_8()
                .child(Label::new(self.waiting()).muted())
                .into_any_element()
        }
    }
}

impl Render for VaultPage {
    fn render(&mut self, window: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        let layout = Layout::of(window.viewport_size().width);
        // In one column the places are a page of their own, reached from the name of the one
        // the items are of. The question before a log-out stands in for the items, and the way
        // to the places is not drawn over it.
        let place =
            (layout == Layout::One && self.columns(layout).items && !self.confirming_log_out)
                .then_some(self.listing.as_ref())
                .flatten()
                .map(|_| {
                    div().flex().child(
                        Button::new("places", self.place_name())
                            .icon(IconName::Folder)
                            .on_click(cx.listener(|page, _, window, cx| {
                                page.show_places(cx);
                                page.follow(Column::Items, window, cx);
                            })),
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
                page.child(Self::line(error, theme::DANGER_TEXT))
            })
            .children(place)
            .child(self.body(layout, cx))
    }
}

#[cfg(test)]
mod tests;
