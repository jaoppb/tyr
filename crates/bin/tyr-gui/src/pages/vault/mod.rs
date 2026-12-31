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
    App, AppContext, Context, Entity, EventEmitter, FocusHandle, ScrollHandle, ScrollStrategy,
    SharedString, Task, TaskExt, UniformListScrollHandle, Window,
};
use zeroize::Zeroizing;

use crate::atoms::{IconName, TextInput, TextInputEvent};
use crate::backend::{
    AccountStamp, Backend, Code, ErrorCode, Failure, Item, ItemId, Listing, ProfileName, Session,
};
use crate::clipboard;
use crate::molecules::Cursor;
use crate::organisms::{ItemRow, SidebarEntry, SidebarSection};
use crate::pages::SessionChanged;

mod place;
mod view;

pub(super) use place::{Columns, Layout, Pane, Place};
use place::{ListSource, levels};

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

/// What the agent answered, and which of its lists it is.
struct VaultListing {
    source: ListSource,
    listing: Listing,
}

/// Why the items of the place chosen are not on the page.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Absent {
    /// Their list is on its way.
    Awaited,
    /// It did not come.
    Failed,
}

/// A column of the vault.
#[derive(Clone, Copy)]
enum Column {
    Places,
    Items,
    Item,
}

/// The values shown of the chosen item, each as a text that can be selected.
#[derive(Default)]
struct Texts {
    username: Option<Entity<TextInput>>,
    /// Only while the password is shown.
    password: Option<Entity<TextInput>>,
    /// In the stored order.
    uris: Vec<Entity<TextInput>>,
    folder: Option<Entity<TextInput>>,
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
    /// The last list that came, which may be of a place that was left: its folders stay in the
    /// sidebar, and [`Self::of_place`] gives the rest of it only for its own places.
    listing: Option<VaultListing>,
    /// The sidebar of `listing`, built when it comes and not at every frame.
    sections: Rc<[SidebarSection<Place>]>,
    /// The items of `listing` that the place and the search leave, kept until one of the three
    /// changes.
    rows: Rc<[ItemRow]>,
    /// Where the keyboard is among the places, and among the items.
    places: Cursor<ScrollHandle>,
    pub(super) items: Cursor<UniformListScrollHandle>,
    /// How many lists were asked for. Only the answer to the last one is shown.
    lists: u64,
    /// The last of `lists` that is not on its way any more: it was answered, or the person left.
    settled: u64,
    /// How many times the chosen item changed. An answer for an earlier choice is dropped, also
    /// when the same item was chosen again since.
    choices: u64,
    /// The ID of the item chosen in the list.
    chosen: Option<ItemId>,
    /// The chosen item, once the agent answered.
    pub(super) item: Option<Item>,
    /// Its password, while the person has it shown.
    pub(super) password: Option<Zeroizing<String>>,
    texts: Texts,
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
            settled: 0,
            choices: 0,
            chosen: None,
            item: None,
            password: None,
            texts: Texts::default(),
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
    /// profile is now, without waiting for its timer, as one that found no agent has.
    fn failed(&mut self, failure: &Failure, cx: &mut Context<Self>) {
        self.error = Some(failure.message());
        self.revealing = Reveal::Rest;
        if matches!(
            failure,
            Failure::NotRunning
                | Failure::Refused {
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
                                counted(synced.items, "item", "items"),
                                counted(synced.folders, "folder", "folders")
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
        self.settled = self.lists;
        // With nothing read there are no places to choose another from, should the trash be the
        // one that cannot be read.
        self.place = Place::All;
        self.read(None, cx);
        clipboard::forget(cx);
    }

    /// Forgets the chosen item, for a page that is kept while nothing shows it.
    pub(super) fn put_away(&mut self, cx: &mut Context<Self>) {
        self.close_item();
        cx.notify();
    }

    /// The shell found no agent and tells it: a vault that comes back does not, or it would still
    /// say so after the agent was started.
    pub(super) fn no_agent_is_told(&mut self) {
        if self.error == Some(Failure::NotRunning.message()) {
            self.error = None;
        }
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
        let source = self.place.source();
        self.run(
            cx,
            move |backend, profile| backend.listing(profile, source == ListSource::Trash),
            move |page, answer, cx| {
                if page.lists != asked {
                    return;
                }
                page.settled = asked;
                match answer {
                    Ok(listing) => {
                        // A folder that a sync took away shows nothing and is nowhere to leave.
                        let gone = matches!(page.place, Place::Folder(_))
                            && !listing
                                .folders
                                .iter()
                                .any(|folder| page.place.holds(Some(folder)));
                        if gone {
                            page.place = Place::All;
                        }
                        page.read(Some(VaultListing { source, listing }), cx);
                    }
                    Err(failure) => page.failed(&failure, cx),
                }
            },
        );
    }

    /// Shows what the sidebar chose. A folder narrows the items already read; only the trash is
    /// another question to the agent. A list that did not come is asked for again, and one on its
    /// way is not: a key held down on a place would ask at every repeat.
    pub(super) fn go(&mut self, place: Place, cx: &mut Context<Self>) {
        let other_list = place.source() != self.place.source();
        self.place = place;
        self.pane = Pane::Items;
        self.close_item();
        if other_list || self.absent() == Some(Absent::Failed) {
            self.list(cx);
        }
        self.filter(cx);
        cx.notify();
    }

    /// The list that came, if it is the one the place chosen is of.
    fn of_place(&self) -> Option<&Listing> {
        self.listing
            .as_ref()
            .filter(|listed| listed.source == self.place.source())
            .map(|listed| &listed.listing)
    }

    /// Why the items of the place chosen are not here, if they are not.
    fn absent(&self) -> Option<Absent> {
        if self.of_place().is_some() {
            None
        } else if self.awaiting() {
            Some(Absent::Awaited)
        } else {
            Some(Absent::Failed)
        }
    }

    /// Whether a list is on its way. What the page tells as wrong does not say it: that may be of
    /// a sync, which clears it too.
    const fn awaiting(&self) -> bool {
        self.lists != self.settled
    }

    /// What the page says while it shows nothing of the vault and waits for the agent.
    pub(super) const fn waiting(&self) -> &'static str {
        match self.stay {
            Stay::Here => "Reading the vault…",
            Stay::Leaving => "Leaving the vault…",
        }
    }

    /// Takes `listing` as what the vault holds, or nothing of it.
    fn read(&mut self, listing: Option<VaultListing>, cx: &App) {
        self.sections = listing
            .as_ref()
            .map_or_else(Vec::new, |listed| Self::sidebar(&listed.listing))
            .into();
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
        self.texts = Texts::default();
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
                page.texts = Texts {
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
        if value.is_empty() {
            self.message = Some(format!("{what} is empty; nothing to copy.").into());
            return cx.notify();
        }
        if !clipboard::copy(value, cx) {
            self.message = Some(
                format!("{what} may not have been copied. Try again with this window in front.")
                    .into(),
            );
            return cx.notify();
        }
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
            .scroll
            .scroll_to_item_strict(0, ScrollStrategy::Top);
        let needle = self.search.read(cx).text().to_lowercase();
        let has = |text: &str| text.to_lowercase().contains(&needle);
        self.rows = self
            .of_place()
            .into_iter()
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
        let count = self.of_place()?.unreadable;
        if count == 0 {
            return None;
        }
        let entries = counted(count, "entry", "entries");
        let are = if count == 1 { "is" } else { "are" };
        Some(format!("{entries} of the vault cannot be decrypted and {are} left out.").into())
    }

    fn sidebar(listing: &Listing) -> Vec<SidebarSection<Place>> {
        let entry = |place: Place, icon| SidebarEntry {
            label: place.name(),
            id: place,
            icon: Some(icon),
            depth: 0,
        };
        // Every level is an entry, also one that no folder is named after: `a/b` alone is `b`
        // under `a`. The list tells the folder of an item by its name, so two folders of one name
        // are one entry.
        //
        // A folder is followed by the ones under it, and the ones of a level are in the order the
        // agent gives the folders: whatever the case, then by the name as written. That is the
        // order of the set, for each level is held in lower case and then as written.
        let mut paths: BTreeSet<Vec<(String, &str)>> = BTreeSet::new();
        for name in &listing.folders {
            let path: Vec<_> = levels(name)
                .map(|level| (level.to_lowercase(), level))
                .collect();
            for depth in 1..=path.len() {
                if !paths.contains(&path[..depth]) {
                    paths.insert(path[..depth].to_vec());
                }
            }
        }
        let mut folders: Vec<SidebarEntry<Place>> = paths
            .into_iter()
            .map(|path| {
                let path: Vec<&str> = path.into_iter().map(|(_, level)| level).collect();
                let place = Place::Folder(path.join("/"));
                SidebarEntry {
                    label: place.name(),
                    id: place,
                    icon: Some(IconName::Folder),
                    // A name of more levels than `u16` counts is drawn at the deepest.
                    // arch-lint: allow(no-silent-result-drop)
                    depth: u16::try_from(path.len() - 1).unwrap_or(u16::MAX),
                }
            })
            .collect();
        folders.push(entry(Place::Unfiled, IconName::Folder));
        vec![
            SidebarSection {
                title: None,
                entries: vec![
                    entry(Place::All, IconName::LayoutGrid),
                    entry(Place::Trash, IconName::Trash),
                ],
            },
            SidebarSection {
                title: Some("Folders".into()),
                entries: folders,
            },
        ]
    }
}

fn counted(count: u64, one: &str, more: &str) -> String {
    format!("{count} {}", if count == 1 { one } else { more })
}

#[cfg(test)]
mod tests;
