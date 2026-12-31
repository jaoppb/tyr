//! What the sidebar chose for the list, and how many columns the window has room for.

use gpui::{Pixels, SharedString, px};

/// What the sidebar chose for the list.
#[derive(Clone, PartialEq, Eq, Debug)]
pub(in crate::pages) enum Place {
    All,
    /// The items that are in no folder.
    Unfiled,
    /// The items of the folder with this name and of the folders under it.
    Folder(String),
    Trash,
}

/// The list of the agent that has the items of a place.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(super) enum ListSource {
    Vault,
    Trash,
}

impl Place {
    pub(super) const fn source(&self) -> ListSource {
        match self {
            Self::All | Self::Unfiled | Self::Folder(_) => ListSource::Vault,
            Self::Trash => ListSource::Trash,
        }
    }

    /// What the sidebar calls it: a folder by its own level, without the ones over it.
    pub(super) fn name(&self) -> SharedString {
        match self {
            Self::All => SharedString::new_static("All items"),
            Self::Unfiled => SharedString::new_static("No folder"),
            Self::Folder(name) => levels(name)
                .last()
                .map_or_else(SharedString::default, SharedString::new),
            Self::Trash => SharedString::new_static("Trash"),
        }
    }

    pub(super) fn holds(&self, folder: Option<&str>) -> bool {
        match self {
            Self::All | Self::Trash => true,
            Self::Unfiled => folder.is_none(),
            Self::Folder(name) => folder.is_some_and(|folder| {
                let mut of_folder = levels(folder);
                levels(name).all(|level| of_folder.next() == Some(level))
            }),
        }
    }
}

/// The levels of the name of a folder, the first being the outermost. A `/` in the name puts a
/// folder under another, which is how the Bitwarden clients write a folder in a folder: the
/// vault has no other record of it. A name with an empty level (`a//b`, `/a`) is one level, whole.
pub(super) fn levels(name: &str) -> impl Iterator<Item = &str> {
    let whole = name.split('/').any(str::is_empty);
    // Split into one part, a name is given whole.
    name.splitn(if whole { 1 } else { usize::MAX }, '/')
}

/// How many of the three columns of the vault the window has room for.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(in crate::pages) enum Layout {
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
    pub(in crate::pages) fn of(width: Pixels) -> Self {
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
pub(in crate::pages) enum Pane {
    Items,
    /// The person asked for the places.
    Places,
}

/// The columns drawn.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(in crate::pages) struct Columns {
    pub(in crate::pages) places: bool,
    pub(in crate::pages) items: bool,
    pub(in crate::pages) item: bool,
}
