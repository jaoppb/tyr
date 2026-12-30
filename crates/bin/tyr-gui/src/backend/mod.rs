//! What the pages ask of the agent, and the agent behind it.
//!
//! A page holds no connection. It asks a [`Backend`] from a background thread, since every call
//! blocks until the agent answers, and shows the answer. [`AgentBackend`] opens one connection
//! for each call, as each command of `tyr` does, so an answer that never came cannot spoil the
//! next request.

use std::path::PathBuf;

use tyr_agent_client::{
    BlockingAgent, FieldName, ItemGetOk, ItemGetRequest, ItemListRequest, ItemSelector, ItemTotpOk,
    ItemTotpRequest, LockState, Secrecy, SignInOk, View,
};
use zeroize::Zeroizing;

mod failure;
mod ids;

pub use failure::{Failure, Unreachable};
pub use ids::{AccountStamp, ItemId};
pub use tyr_agent_client::{
    Answering, Detail, ErrorCode, NotACaFilePath, RequestError, SecretBytes, SignInFields,
    ca_file_path,
};
pub use tyr_ipc::{DEFAULT_PROFILE, NotAProfileName, PROFILE_VARIABLE, ProfileName};

/// What the agent says of one profile: its `status` and its `account` together.
///
/// The server and the email are PRIVATE, so it has no `Debug`.
#[derive(Clone, Default, PartialEq, Eq)]
pub struct Session {
    /// Whether the profile has a session.
    pub logged_in: bool,
    /// Whether the agent holds the key of the profile.
    pub unlocked: bool,
    /// The account stamp, which `unlock` gives back. `None` with no session.
    pub stamp: Option<AccountStamp>,
    /// The server of the account, kept across a log-out.
    pub server: Option<String>,
    /// The email of the account, kept across a log-out.
    pub email: Option<String>,
    /// When the vault was last synced, RFC 3339 UTC.
    pub last_sync: Option<String>,
}

/// One profile the agent knows: an account, as the window lets the person choose among them.
///
/// The email is PRIVATE, so it has no `Debug`.
#[derive(Clone, PartialEq, Eq)]
pub struct Profile {
    /// Its name, which names it in every request.
    pub name: ProfileName,
    /// The email of its account, kept across a log-out.
    pub email: Option<String>,
    /// Whether it has a session.
    pub logged_in: bool,
    /// Whether the agent holds its key.
    pub unlocked: bool,
    /// Whether the agent cannot use its state, and so tells nothing else of it.
    pub unusable: bool,
}

/// One item as a list shows it.
#[derive(Clone, PartialEq, Eq)]
pub struct ItemSummary {
    /// Its ID, which names it in the requests that follow.
    pub id: ItemId,
    /// Its name.
    pub name: String,
    /// Its username, if it has one.
    pub username: Option<String>,
    /// The name of its folder, if it is in one.
    pub folder: Option<String>,
}

/// The items of the vault, or those of its trash, and the folders.
#[derive(Clone, Default, PartialEq, Eq)]
pub struct Listing {
    /// The items, in the order of `tyr item list`.
    pub items: Vec<ItemSummary>,
    /// The names of the folders, in the order of `tyr folder list`.
    pub folders: Vec<String>,
    /// How many items and folders could not be decrypted and are left out.
    pub unreadable: u64,
}

/// One item, without its password and without its one-time code. Its notes are wiped when it is
/// dropped, and it is not copied (`TM-MEM-8`).
#[derive(Default, PartialEq, Eq)]
pub struct Item {
    /// Its name.
    pub name: String,
    /// Its username, if it has one.
    pub username: Option<String>,
    /// Whether it has a password.
    pub has_password: bool,
    /// Whether it has the key of a one-time code.
    pub has_totp: bool,
    /// Its addresses, in the stored order.
    pub uris: Vec<String>,
    /// The name of its folder, if it is in one.
    pub folder: Option<String>,
    /// Its notes, if it has any.
    pub notes: Option<Zeroizing<String>>,
}

/// The one-time code of an item at the time of the answer. It is wiped when it is dropped, and
/// it is not copied (`TM-MEM-8`).
#[derive(PartialEq, Eq)]
pub struct Code {
    /// The code.
    pub code: Zeroizing<String>,
    /// The seconds a code holds.
    pub period: u32,
    /// The seconds this one still holds, from `period` down to 1.
    pub remaining_secs: u32,
}

/// What a sync brought.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Synced {
    /// The items the vault holds.
    pub items: u64,
    /// The folders.
    pub folders: u64,
}

/// How a `sign-in` ended when the agent did not refuse it.
#[derive(Clone, PartialEq, Eq, Debug)]
pub enum SignIn {
    /// The server wants the code of the second factor: nothing was written, and the same request
    /// is sent again with the code.
    CodeRequired,
    /// The profile is logged in and unlocked. A first sync that failed keeps the log-in.
    Done {
        /// The first sync.
        sync: Result<Synced, Failure>,
    },
}

/// The requests the pages make. `profile` names the account, `None` being `default`
/// (`ipc-contract.md` section 6.1). Every call blocks until the agent answers.
pub trait Backend: Send + Sync {
    /// `status` and `account` (sections 6.4 and 6.5). It restarts no idle timer.
    ///
    /// # Errors
    ///
    /// [`Failure`].
    fn session(&self, profile: Option<&ProfileName>) -> Result<Session, Failure>;

    /// `profiles` (section 6.6): every profile the agent knows, by name. It restarts no idle
    /// timer. A profile whose state cannot be read is listed as [`Profile::unusable`].
    ///
    /// # Errors
    ///
    /// [`Failure`].
    fn profiles(&self) -> Result<Vec<Profile>, Failure>;

    /// `sign-in` (section 6.7).
    ///
    /// # Errors
    ///
    /// [`Failure`]: nothing of the profile changed.
    fn sign_in(
        &self,
        profile: Option<&ProfileName>,
        fields: &SignInFields,
        password: &SecretBytes,
        code: Option<&SecretBytes>,
    ) -> Result<SignIn, Failure>;

    /// `unlock` (section 6.9), with the stamp of the [`Session`] that asked for the password.
    ///
    /// # Errors
    ///
    /// [`Failure`]: the profile stays as it was.
    fn unlock(
        &self,
        profile: Option<&ProfileName>,
        password: &SecretBytes,
        stamp: Option<&AccountStamp>,
    ) -> Result<(), Failure>;

    /// `lock` (section 6.10).
    ///
    /// # Errors
    ///
    /// [`Failure`].
    fn lock(&self, profile: Option<&ProfileName>) -> Result<(), Failure>;

    /// `sign-out` (section 6.8).
    ///
    /// # Errors
    ///
    /// [`Failure`].
    fn sign_out(&self, profile: Option<&ProfileName>) -> Result<(), Failure>;

    /// `sync` (section 6.11).
    ///
    /// # Errors
    ///
    /// [`Failure`].
    fn sync(&self, profile: Option<&ProfileName>) -> Result<Synced, Failure>;

    /// Starts the agent as `tyr agent start` does, and returns once it answers (`cli-surface.md`
    /// section 4). It is for the button the person presses for it, as that command is for the
    /// person who types it: nothing else starts the agent.
    ///
    /// # Errors
    ///
    /// [`Failure::NotStarted`].
    fn start_agent(&self) -> Result<(), Failure>;

    /// `item-list` and `folder-list` (sections 6.12 and 6.16): the items of the vault, or with
    /// `trash` those of its trash, and the folders. Like every read of the vault it restarts the
    /// idle timer of the agent (section 8.4): it is for what the person asked, never for a clock.
    ///
    /// # Errors
    ///
    /// [`Failure`].
    fn listing(&self, profile: Option<&ProfileName>, trash: bool) -> Result<Listing, Failure>;

    /// `item-get` in the view that decrypts no password (section 6.14), for the item with `id`.
    ///
    /// # Errors
    ///
    /// [`Failure`].
    fn item(&self, profile: Option<&ProfileName>, id: &ItemId) -> Result<Item, Failure>;

    /// `item-get` for the password alone, of the item with `id`.
    ///
    /// # Errors
    ///
    /// [`Failure`].
    fn password(
        &self,
        profile: Option<&ProfileName>,
        id: &ItemId,
    ) -> Result<Zeroizing<String>, Failure>;

    /// `item-totp` (section 6.15), for the item with `id`. The key never leaves the agent.
    ///
    /// # Errors
    ///
    /// [`Failure`].
    fn code(&self, profile: Option<&ProfileName>, id: &ItemId) -> Result<Code, Failure>;
}

/// The selector of exactly the item with `id` (section 6.13). No URL is matched, so the rule of
/// a URI that has none is of no use and is the first one.
fn by_id(id: &ItemId) -> ItemSelector {
    ItemSelector {
        id: Some(id.as_str().to_owned()),
        ..ItemSelector::default()
    }
}

/// The text of a value the agent answered. The agent passes the bytes on as they are stored, and
/// one that is no text is a damaged item (section 6.2): it is not shown altered.
fn utf8(bytes: &SecretBytes) -> Result<&str, Failure> {
    std::str::from_utf8(bytes.expose_bytes())
        .map_err(|_| Failure::detailed(ErrorCode::Internal, Detail::ItemUndecryptable))
}

fn text(bytes: &SecretBytes) -> Result<String, Failure> {
    utf8(bytes).map(str::to_owned)
}

/// [`text`] of a SECRET, which is wiped when it is dropped (`TM-MEM-8`).
fn secret_text(bytes: &SecretBytes) -> Result<Zeroizing<String>, Failure> {
    utf8(bytes).map(|text| Zeroizing::new(text.to_owned()))
}

fn optional(bytes: Option<&SecretBytes>) -> Result<Option<String>, Failure> {
    bytes.map(text).transpose()
}

/// The agent that listens on a socket.
pub struct AgentBackend {
    socket: PathBuf,
}

impl AgentBackend {
    /// The agent that listens on `socket`.
    #[must_use]
    pub const fn new(socket: PathBuf) -> Self {
        Self { socket }
    }

    /// The agent `tyr` would talk to: the socket the environment names.
    #[must_use]
    pub fn from_env() -> Self {
        Self::new(tyr_ipc::socket_path_from_env())
    }

    fn connect(&self, profile: Option<&ProfileName>) -> Result<BlockingAgent, Failure> {
        let mut agent = BlockingAgent::connect(&self.socket)?;
        agent.set_profile(profile.map(|name| name.as_str().to_owned()));
        Ok(agent)
    }
}

impl Backend for AgentBackend {
    fn session(&self, profile: Option<&ProfileName>) -> Result<Session, Failure> {
        let mut agent = self.connect(profile)?;
        let status = agent.status()?;
        let account = agent.account()?;
        Ok(Session {
            logged_in: status.logged_in,
            unlocked: status.state == LockState::Unlocked,
            stamp: status.stamp.map(AccountStamp::new),
            server: account.server,
            email: account.email,
            last_sync: status.last_sync,
        })
    }

    fn profiles(&self) -> Result<Vec<Profile>, Failure> {
        let rows = self.connect(None)?.profiles()?;
        Ok(rows
            .into_iter()
            // A row whose name is none answers outside the contract, and names no account.
            .filter_map(|row| {
                let Ok(name) = ProfileName::new(&row.profile) else {
                    return None;
                };
                Some(Profile {
                    name,
                    email: row.email,
                    logged_in: row.logged_in == Some(true),
                    unlocked: row.state == Some(LockState::Unlocked),
                    unusable: row.error.is_some(),
                })
            })
            .collect())
    }

    fn sign_in(
        &self,
        profile: Option<&ProfileName>,
        fields: &SignInFields,
        password: &SecretBytes,
        code: Option<&SecretBytes>,
    ) -> Result<SignIn, Failure> {
        let answer = self
            .connect(profile)?
            .sign_in(fields, password, code)
            .map_err(|error| Failure::of(Answering::SignIn, &error))?;
        let SignInOk::SignedIn {
            sync, sync_error, ..
        } = answer
        else {
            return Ok(SignIn::CodeRequired);
        };
        let sync = match (sync, sync_error) {
            (Some(sync), _) => Ok(Synced {
                items: sync.items,
                folders: sync.folders,
            }),
            (None, Some(error)) => Err(Failure::Refused {
                code: error.code,
                detail: Detail::of(error.code, error.detail.as_deref()),
                answering: Answering::FirstSync,
            }),
            (None, None) => Err(Failure::NoAnswer),
        };
        Ok(SignIn::Done { sync })
    }

    fn unlock(
        &self,
        profile: Option<&ProfileName>,
        password: &SecretBytes,
        stamp: Option<&AccountStamp>,
    ) -> Result<(), Failure> {
        self.connect(profile)?
            .unlock(password, stamp.map(AccountStamp::as_str))
            .map_err(|error| Failure::of(Answering::Unlock, &error))
    }

    fn lock(&self, profile: Option<&ProfileName>) -> Result<(), Failure> {
        Ok(self.connect(profile)?.lock()?)
    }

    fn sign_out(&self, profile: Option<&ProfileName>) -> Result<(), Failure> {
        Ok(self.connect(profile)?.sign_out()?)
    }

    fn sync(&self, profile: Option<&ProfileName>) -> Result<Synced, Failure> {
        let sync = self
            .connect(profile)?
            .sync()
            .map_err(|error| Failure::of(Answering::Sync, &error))?;
        Ok(Synced {
            items: sync.items,
            folders: sync.folders,
        })
    }

    fn start_agent(&self) -> Result<(), Failure> {
        crate::launcher::start_agent()
    }

    fn listing(&self, profile: Option<&ProfileName>, trash: bool) -> Result<Listing, Failure> {
        let mut agent = self.connect(profile)?;
        let (rows, skipped) = agent.item_list(ItemListRequest {
            trash,
            ..ItemListRequest::default()
        })?;
        let folders = match agent.folder_list() {
            // Its count of unreadable folders is the one `item-list` already gave.
            Ok((folders, _)) => folders,
            // With folders and none that can be decrypted, `folder-list` is refused where
            // `item-list` counts them (section 6.16): the items are shown all the same.
            Err(error) if error.detail() == Some(Detail::Undecryptable) => Vec::new(),
            Err(error) => return Err(error.into()),
        };
        Ok(Listing {
            items: rows
                .iter()
                .map(|row| {
                    Ok(ItemSummary {
                        id: ItemId::new(row.id.clone()),
                        name: text(&row.name)?,
                        username: optional(row.username.as_ref())?,
                        folder: optional(row.folder.as_ref())?,
                    })
                })
                .collect::<Result<_, Failure>>()?,
            folders: folders
                .iter()
                .map(|folder| text(&folder.name))
                .collect::<Result<_, _>>()?,
            unreadable: skipped.items.saturating_add(skipped.folders),
        })
    }

    fn item(&self, profile: Option<&ProfileName>, id: &ItemId) -> Result<Item, Failure> {
        let answer = self.connect(profile)?.item_get(ItemGetRequest {
            selector: by_id(id),
            view: View::Human,
            field: None,
            candidates: false,
            fuzzy: false,
        })?;
        let ItemGetOk::Item { item, .. } = answer else {
            return Err(Failure::NoAnswer);
        };
        Ok(Item {
            name: text(&item.name)?,
            username: optional(item.username.as_ref())?,
            has_password: match &item.password {
                Secrecy::Stored(has) => *has,
                Secrecy::Value(password) => password.is_some(),
            },
            has_totp: item.has_totp,
            uris: item.uris.iter().map(text).collect::<Result<_, _>>()?,
            folder: optional(item.folder.as_ref())?,
            notes: item.notes.as_ref().map(secret_text).transpose()?,
        })
    }

    fn password(
        &self,
        profile: Option<&ProfileName>,
        id: &ItemId,
    ) -> Result<Zeroizing<String>, Failure> {
        let answer = self.connect(profile)?.item_get(ItemGetRequest {
            selector: by_id(id),
            view: View::Field,
            field: Some(FieldName::Password),
            candidates: false,
            fuzzy: false,
        })?;
        let ItemGetOk::Value { value, .. } = answer else {
            return Err(Failure::NoAnswer);
        };
        secret_text(&value)
    }

    fn code(&self, profile: Option<&ProfileName>, id: &ItemId) -> Result<Code, Failure> {
        let answer = self.connect(profile)?.item_totp(ItemTotpRequest {
            selector: by_id(id),
            candidates: false,
            fuzzy: false,
        })?;
        let ItemTotpOk::Code {
            code,
            period,
            remaining_secs,
            ..
        } = answer
        else {
            return Err(Failure::NoAnswer);
        };
        Ok(Code {
            code: secret_text(&code)?,
            period,
            remaining_secs,
        })
    }
}

#[cfg(test)]
pub(crate) mod fake;
#[cfg(test)]
mod tests;
