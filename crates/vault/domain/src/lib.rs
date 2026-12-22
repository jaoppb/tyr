//! Vault model: the folders and login items `tyr` keeps from a sync, and the time of the sync.
//!
//! Pure: no I/O and no serialization. Every encrypted field is a [`CipherString`], which hides
//! its parts (`TM-LEAK-1`), and `Debug` of the aggregates prints identifiers and counts only.
//! Identifiers, revision dates and the time of the last sync are PUBLIC (`threat-model.md`
//! section 7).

use core::fmt;

use thiserror::Error;
use tyr_cipherstring::CipherString;

mod plaintext;
mod time;

pub use plaintext::Plaintext;
pub use time::{SyncTime, SyncTimeError};

/// The text is not an identifier of the schema's `uuid` form.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
#[error("not a UUID")]
pub struct IdError;

/// Check `text` as an 8-4-4-4-12 hexadecimal UUID of either case; the result is lower-case.
fn parse_uuid(text: &str) -> Result<String, IdError> {
    let groups: Vec<&str> = text.split('-').collect();
    let well_formed = groups.len() == 5
        && groups
            .iter()
            .zip([8, 4, 4, 4, 12])
            .all(|(group, len)| group.len() == len && group.bytes().all(|b| b.is_ascii_hexdigit()));
    if well_formed {
        Ok(text.to_ascii_lowercase())
    } else {
        Err(IdError)
    }
}

macro_rules! uuid_type {
    ($(#[$doc:meta])* $name:ident) => {
        $(#[$doc])*
        #[derive(Clone, PartialEq, Eq, Hash)]
        pub struct $name(String);

        impl $name {
            /// Check `text` against the schema's `uuid` pattern; hex of either case is accepted
            /// and stored lower-case.
            ///
            /// # Errors
            ///
            /// [`IdError`] when `text` is not an 8-4-4-4-12 hexadecimal UUID.
            pub fn parse(text: &str) -> Result<Self, IdError> {
                parse_uuid(text).map(Self)
            }

            /// The identifier, lower-case.
            #[must_use]
            pub fn as_str(&self) -> &str {
                &self.0
            }
        }

        impl fmt::Debug for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                write!(f, "{}({})", stringify!($name), self.0)
            }
        }
    };
}

uuid_type! {
    /// The identifier of an item. PUBLIC.
    ItemId
}

uuid_type! {
    /// The identifier of a folder. PUBLIC.
    FolderId
}

uuid_type! {
    /// The identifier of the account's user, `profile.id` of `/sync`. PUBLIC.
    UserId
}

/// One cipher object of `/sync`, exactly as the server sent it.
///
/// The text of that JSON object, byte for byte (`local-state.md` section 3). Opaque here: nothing
/// in this crate reads it, and every JSON operation on it lives in an adapter
/// (`tyr-cipher-json`). It holds cipherstring bodies, so it is SECRET for logs, errors and
/// `Debug` (`threat-model.md` section 7).
#[derive(Clone, PartialEq, Eq)]
pub struct RawCipher(String);

impl RawCipher {
    /// Wrap the text of a cipher object. The caller has checked that it is a JSON object.
    #[must_use]
    pub const fn new(text: String) -> Self {
        Self(text)
    }

    /// The object's text, as the server sent it.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Debug for RawCipher {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("RawCipher(..)")
    }
}

/// The longest revision date accepted, in bytes.
pub const REVISION_DATE_MAX_LEN: usize = 64;

/// The text is not a usable revision date.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
#[error("not a usable revision date")]
pub struct RevisionDateError;

/// A revision date, kept as the server wrote it. It is never interpreted: non-empty, at most
/// [`REVISION_DATE_MAX_LEN`] bytes, ASCII without control characters. PUBLIC.
#[derive(Clone, PartialEq, Eq)]
pub struct RevisionDate(String);

impl RevisionDate {
    /// Check `text` and keep it as it is.
    ///
    /// # Errors
    ///
    /// [`RevisionDateError`] when it is empty, too long, not ASCII or has a control character.
    pub fn parse(text: &str) -> Result<Self, RevisionDateError> {
        let usable = !text.is_empty()
            && text.len() <= REVISION_DATE_MAX_LEN
            && text.bytes().all(|b| b.is_ascii() && !b.is_ascii_control());
        if usable {
            Ok(Self(text.to_owned()))
        } else {
            Err(RevisionDateError)
        }
    }

    /// The text as received.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Debug for RevisionDate {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "RevisionDate({})", self.0)
    }
}

/// A folder: its name stays the server's ciphertext.
#[derive(Clone, PartialEq, Eq)]
pub struct Folder {
    /// The identifier.
    pub id: FolderId,
    /// The encrypted name.
    pub name: CipherString,
    /// The revision date.
    pub revision_date: RevisionDate,
}

impl fmt::Debug for Folder {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Folder")
            .field("id", &self.id)
            .finish_non_exhaustive()
    }
}

/// One URI of a login: the server's cipherstring and its match rule. The rule is kept as the
/// server sent it (`null`, or a number; `bitwarden-contracts.md` section 19) and never interpreted
/// here.
#[derive(Clone, PartialEq, Eq)]
pub struct LoginUri {
    /// The encrypted URI.
    pub uri: CipherString,
    /// The match rule: `None` for `null` (the default rule), else the number.
    pub match_rule: Option<u8>,
}

impl fmt::Debug for LoginUri {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("LoginUri")
            .field("match_rule", &self.match_rule)
            .finish_non_exhaustive()
    }
}

/// The content of a cipher stored as one encrypted blob (`bitwarden-contracts.md` section 22.6),
/// still sealed. Only the agent opens it.
#[derive(Clone, PartialEq, Eq)]
pub struct Blob {
    /// The wrapped content-encryption key.
    pub wrapped_cek: CipherString,
    /// The envelope, standard base64 as the server sent it.
    pub envelope: String,
}

impl fmt::Debug for Blob {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Blob(..)")
    }
}

/// The encrypted fields of a cipher of the field format: each is the server's cipherstring.
#[derive(Clone, PartialEq, Eq)]
pub struct Fields {
    /// The encrypted name.
    pub name: CipherString,
    /// The encrypted notes.
    pub notes: Option<CipherString>,
    /// The encrypted username.
    pub username: Option<CipherString>,
    /// The encrypted password.
    pub password: Option<CipherString>,
    /// The encrypted TOTP seed.
    pub totp: Option<CipherString>,
    /// The URIs, with their match rules.
    pub uris: Vec<LoginUri>,
}

impl fmt::Debug for Fields {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Fields(..)")
    }
}

/// Where the content of a login item is.
#[derive(Debug, Clone, PartialEq, Eq)]
#[allow(
    clippy::large_enum_variant,
    reason = "nearly every item is of the field format, so boxing it would cost the common case"
)]
pub enum Content {
    /// One cipherstring per field.
    Fields(Fields),
    /// One sealed blob.
    Blob(Blob),
}

/// A login item. Its content is encrypted, never decrypted here.
#[derive(Clone, PartialEq, Eq)]
pub struct LoginItem {
    /// The identifier.
    pub id: ItemId,
    /// The folder it is in, when any.
    pub folder_id: Option<FolderId>,
    /// The revision date.
    pub revision_date: RevisionDate,
    /// The wrapped item key, when the item has one.
    pub item_key: Option<CipherString>,
    /// The encrypted content.
    pub content: Content,
}

impl fmt::Debug for LoginItem {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("LoginItem")
            .field("id", &self.id)
            .finish_non_exhaustive()
    }
}

/// What one sync kept, as it is stored: the time it was taken, the user, the folders and every
/// cipher object of `/sync` as the server sent it (`local-state.md` section 3).
#[derive(Clone, PartialEq, Eq)]
pub struct Snapshot {
    /// When the snapshot was built.
    pub synced_at: SyncTime,
    /// The user's identifier, when the server sent a usable one.
    pub user_id: Option<UserId>,
    /// The folders.
    pub folders: Vec<Folder>,
    /// Every cipher object: every type, organization and trashed ones included.
    pub ciphers: Vec<RawCipher>,
}

impl Snapshot {
    /// The number of cipher objects kept.
    #[must_use]
    pub const fn cipher_count(&self) -> usize {
        self.ciphers.len()
    }

    /// The number of folders.
    #[must_use]
    pub const fn folder_count(&self) -> usize {
        self.folders.len()
    }
}

impl fmt::Debug for Snapshot {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Snapshot")
            .field("synced_at", &self.synced_at.to_rfc3339())
            .field("folders", &self.folder_count())
            .field("ciphers", &self.cipher_count())
            .finish_non_exhaustive()
    }
}

/// What the read commands work on: the personal login items derived from a [`Snapshot`], never
/// stored. `items` are the untrashed ones, `trashed` the others (`item list --trash`).
#[derive(Clone, PartialEq, Eq)]
pub struct VaultView {
    /// When the snapshot was built.
    pub synced_at: SyncTime,
    /// The folders.
    pub folders: Vec<Folder>,
    /// The personal, untrashed login items.
    pub items: Vec<LoginItem>,
    /// The personal, trashed login items.
    pub trashed: Vec<LoginItem>,
}

impl VaultView {
    /// The number of login items.
    #[must_use]
    pub const fn item_count(&self) -> usize {
        self.items.len()
    }

    /// The number of folders.
    #[must_use]
    pub const fn folder_count(&self) -> usize {
        self.folders.len()
    }
}

impl fmt::Debug for VaultView {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("VaultView")
            .field("synced_at", &self.synced_at.to_rfc3339())
            .field("folders", &self.folder_count())
            .field("items", &self.item_count())
            .field("trashed", &self.trashed.len())
            .finish()
    }
}
