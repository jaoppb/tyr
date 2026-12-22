//! The stored cipher a write names by ID, and why `tyr` would not write it
//! (`cli-surface.md` sections 3.18 and 8).
//!
//! Every item write reaches any stored object by ID, so it has to say what the object is before
//! any prompt and again under the state lock. [`write_target`] does the part the writes share:
//! an organization item and a non-login are refused whatever the write. Whether a trashed item is
//! wanted, and whether the write sends a body (which a blob cipher never gets), depends on the
//! write, so those are asked of the [`WriteTarget`]. Checks of one write only (the encryption
//! types an edit can write back) belong to that write.

use thiserror::Error;
use tyr_vault_domain::{FolderId, ItemId, RawCipher};

use crate::CipherIds;

/// How the content of a stored cipher is held.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CipherFormat {
    /// One cipherstring per field.
    Fields,
    /// One encrypted blob `tyr` reads (`bitwarden-contracts.md` section 22.4).
    ReadableBlob,
    /// One encrypted blob `tyr` cannot read.
    UnreadableBlob,
}

/// What a stored cipher is, as far as a write by ID cares.
#[derive(Debug, Clone, PartialEq, Eq)]
#[allow(clippy::struct_excessive_bools)] // four independent facts of one object
pub struct TargetFacts {
    /// It has an `organizationId`.
    pub organization: bool,
    /// Its `type` is 1.
    pub login: bool,
    /// How its content is held.
    pub format: CipherFormat,
    /// It is in the trash.
    pub trashed: bool,
    /// The folder it is in, when any.
    pub folder_id: Option<FolderId>,
}

/// The adapter that reads [`TargetFacts`] from the JSON of a stored cipher.
pub trait CipherTargets: CipherIds {
    /// The facts of `cipher`; `None` when it cannot be read as a cipher object.
    fn facts(&self, cipher: &RawCipher) -> Option<TargetFacts>;
}

/// Why a write is refused before any request (exit 19).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
pub enum WriteRefusal {
    /// The item belongs to an organization.
    #[error("the item belongs to an organization")]
    OrganizationItem,
    /// The item is not a login.
    #[error("the item is not a login")]
    NotALogin,
    /// The item is in a format `tyr` reads but does not write.
    #[error("the item is in a format that is read but not written")]
    ReadOnlyFormat,
    /// The item is in a format `tyr` cannot read.
    #[error("the item is in a format that cannot be read")]
    UnreadableFormat,
    /// The item is in the trash and the write wants it out of it.
    #[error("the item is in the trash")]
    ItemTrashed,
    /// The item is not in the trash and the write wants it there.
    #[error("the item is not in the trash")]
    ItemNotTrashed,
}

/// A stored cipher a write may name: a personal login, of any format.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WriteTarget<'a> {
    /// The object, as the server sent it.
    pub cipher: &'a RawCipher,
    /// It is in the trash.
    pub trashed: bool,
    /// The folder it is in, when any.
    pub folder_id: Option<FolderId>,
    /// How its content is held.
    pub format: CipherFormat,
}

impl WriteTarget<'_> {
    /// For a write that sends a body: a blob cipher would lose its content to one
    /// (`bitwarden-contracts.md` section 22.5).
    ///
    /// # Errors
    ///
    /// [`WriteRefusal::ReadOnlyFormat`] or [`WriteRefusal::UnreadableFormat`].
    pub const fn require_editable(&self) -> Result<(), WriteRefusal> {
        match self.format {
            CipherFormat::Fields => Ok(()),
            CipherFormat::ReadableBlob => Err(WriteRefusal::ReadOnlyFormat),
            CipherFormat::UnreadableBlob => Err(WriteRefusal::UnreadableFormat),
        }
    }

    /// For a write that wants the item out of the trash.
    ///
    /// # Errors
    ///
    /// [`WriteRefusal::ItemTrashed`].
    pub const fn require_untrashed(&self) -> Result<(), WriteRefusal> {
        if self.trashed {
            Err(WriteRefusal::ItemTrashed)
        } else {
            Ok(())
        }
    }

    /// For a write that wants the item in the trash.
    ///
    /// # Errors
    ///
    /// [`WriteRefusal::ItemNotTrashed`].
    pub const fn require_trashed(&self) -> Result<(), WriteRefusal> {
        if self.trashed {
            Ok(())
        } else {
            Err(WriteRefusal::ItemNotTrashed)
        }
    }
}

/// The stored cipher with `id`: `Ok(None)` when no stored object has it.
///
/// # Errors
///
/// The first of [`WriteRefusal::OrganizationItem`] and [`WriteRefusal::NotALogin`] that applies;
/// [`WriteRefusal::UnreadableFormat`] for an object that cannot be read at all.
pub fn write_target<'a>(
    ciphers: &'a [RawCipher],
    id: &ItemId,
    reader: &impl CipherTargets,
) -> Result<Option<WriteTarget<'a>>, WriteRefusal> {
    let Some(cipher) = ciphers
        .iter()
        .find(|held| reader.id(held).as_ref() == Some(id))
    else {
        return Ok(None);
    };
    let facts = reader.facts(cipher).ok_or(WriteRefusal::UnreadableFormat)?;
    if facts.organization {
        return Err(WriteRefusal::OrganizationItem);
    }
    if !facts.login {
        return Err(WriteRefusal::NotALogin);
    }
    Ok(Some(WriteTarget {
        cipher,
        trashed: facts.trashed,
        folder_id: facts.folder_id,
        format: facts.format,
    }))
}
