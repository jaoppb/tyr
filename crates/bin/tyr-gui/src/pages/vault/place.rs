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

const ALL: &str = "all";
const UNFILED: &str = "unfiled";
const TRASH: &str = "trash";
/// Before the name of a folder, so that no folder is taken for another entry of the sidebar.
pub(super) const FOLDER: &str = "folder:";

impl Place {
    pub(super) fn id(&self) -> SharedString {
        match self {
            Self::All => ALL.into(),
            Self::Unfiled => UNFILED.into(),
            Self::Trash => TRASH.into(),
            Self::Folder(name) => format!("{FOLDER}{name}").into(),
        }
    }

    pub(super) fn of(id: &str) -> Self {
        match id {
            UNFILED => Self::Unfiled,
            TRASH => Self::Trash,
            _ => id
                .strip_prefix(FOLDER)
                .map_or(Self::All, |name| Self::Folder(name.to_owned())),
        }
    }

    pub(super) fn holds(&self, folder: Option<&str>) -> bool {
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
pub(super) fn levels(name: &str) -> Vec<&str> {
    let levels: Vec<&str> = name.split('/').collect();
    if levels.iter().any(|level| level.is_empty()) {
        vec![name]
    } else {
        levels
    }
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
