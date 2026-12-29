//! What the pages ask of the agent, and the agent behind it.
//!
//! A page holds no connection. It asks a [`Backend`] from a background thread, since every call
//! blocks until the agent answers, and shows the answer. [`AgentBackend`] opens one connection
//! for each call, as each command of `tyr` does, so an answer that never came cannot spoil the
//! next request.

use std::ffi::OsStr;
use std::path::PathBuf;

use gpui::SharedString;
use tyr_agent_client::{
    BlockingAgent, ConnectError, FieldName, ItemGetOk, ItemGetRequest, ItemListRequest,
    ItemSelector, ItemTotpOk, ItemTotpRequest, LockState, RequestError, Secrecy, SignInOk,
    Unavailable, View,
};
use zeroize::Zeroizing;

pub use tyr_agent_client::{ErrorCode, SecretBytes, SignInFields};
pub use tyr_ipc::is_profile_name;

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
    pub stamp: Option<String>,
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
    pub name: String,
    /// The email of its account, kept across a log-out.
    pub email: Option<String>,
    /// Whether it has a session.
    pub logged_in: bool,
    /// Whether the agent holds its key.
    pub unlocked: bool,
}

/// One item as a list shows it.
#[derive(Clone, PartialEq, Eq)]
pub struct ItemSummary {
    /// Its ID, which names it in the requests that follow.
    pub id: String,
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

/// Why a request gave nothing.
#[derive(Clone, PartialEq, Eq, Debug)]
pub enum Failure {
    /// No agent runs. Nothing was sent.
    NotRunning,
    /// An agent may run and cannot be asked; the text says why. Nothing was sent.
    NoAgent(String),
    /// The agent was not started from the window; the sentence says why.
    NotStarted(&'static str),
    /// The agent refused the request.
    Refused {
        /// The stable error code.
        code: ErrorCode,
        /// What tells the cases of one code apart.
        detail: Option<String>,
    },
    /// The request was sent and no usable answer came.
    NoAnswer,
}

impl Failure {
    /// A refusal with this code and no detail.
    #[must_use]
    pub const fn refused(code: ErrorCode) -> Self {
        Self::Refused { code, detail: None }
    }

    /// What to tell the person. No sentence repeats a value that was typed.
    #[must_use]
    pub fn message(&self) -> SharedString {
        let (code, detail) = match self {
            Self::NotRunning => {
                return "tyr-agent is not running. Start it with: tyr agent start".into();
            }
            Self::NoAgent(why) => {
                return format!("tyr-agent cannot be reached: {why}.").into();
            }
            Self::NotStarted(why) => return (*why).into(),
            Self::NoAnswer => return "The agent did not answer. Try again.".into(),
            Self::Refused { code, detail } => (*code, detail.as_deref()),
        };
        let sentence = match (code, detail) {
            (ErrorCode::WrongPassword, _) => "Wrong master password.",
            (ErrorCode::WrongTotpCode, _) => "Wrong verification code.",
            (ErrorCode::AlreadyLoggedIn, _) => "This profile is already logged in.",
            (ErrorCode::UnsupportedTwoFactor, _) => {
                "This account has no authenticator code as a second factor, the only one tyr \
                 supports."
            }
            (ErrorCode::Usage, Some("server_required")) => "A server is required.",
            (ErrorCode::Usage, Some("email_required")) => "An email is required.",
            (ErrorCode::Usage, Some("server_invalid")) => {
                "The server must be an https URL; http works for localhost only."
            }
            (ErrorCode::Usage, Some("email_invalid")) => {
                "This does not look like an email address."
            }
            (ErrorCode::Usage, Some("ca_file_invalid")) => {
                "The CA file must be a PEM file with at least one certificate."
            }
            (ErrorCode::Usage, Some("too_many_profiles")) => {
                "The agent already holds as many profiles as it can."
            }
            (ErrorCode::ServerUnreachable, Some("certificate")) => {
                "The certificate of the server is not trusted."
            }
            (ErrorCode::ServerUnreachable, _) => "The server cannot be reached.",
            (ErrorCode::RateLimited, _) => {
                "The server is refusing requests for now. Try again later."
            }
            (ErrorCode::ClientVersionRefused, _) => "The server refuses this version of tyr.",
            (ErrorCode::Unsupported, _) => "This account uses settings tyr does not support.",
            (ErrorCode::NotLoggedIn, _) => "This profile is not logged in any more.",
            (ErrorCode::SessionExpired, _) => "The session expired. Log in again.",
            (ErrorCode::SyncFailed, _) => "The sync failed.",
            (ErrorCode::StateBusy, _) => "The agent is busy with this profile. Try again.",
            (ErrorCode::StateUnsafe | ErrorCode::StateUnreadable, _) => {
                "The files of this profile cannot be used. `tyr auth status` says why."
            }
            (ErrorCode::Locked, _) => "The vault is locked.",
            (ErrorCode::NotSynced, _) => "The vault was never synced. Sync it first.",
            (ErrorCode::NoMatch, _) => "This item is not in the vault any more.",
            (ErrorCode::FieldAbsent, _) => "This item has nothing there.",
            (ErrorCode::TotpUnsupported, _) => {
                "The one-time code of this item is of a kind tyr does not support."
            }
            (ErrorCode::Internal, Some("item_undecryptable")) => "This item cannot be decrypted.",
            (ErrorCode::Internal, Some("undecryptable")) => {
                "Nothing of the vault can be decrypted with the key of this account."
            }
            _ => return format!("The agent refused the request ({}).", code.as_str()).into(),
        };
        sentence.into()
    }
}

impl From<ConnectError> for Failure {
    fn from(error: ConnectError) -> Self {
        Self::NoAgent(match error {
            ConnectError::Unavailable(Unavailable::NoAgent) => return Self::NotRunning,
            ConnectError::VersionMismatch { .. } => {
                "it is of another version than tyr-gui".to_owned()
            }
            other => other.to_string(),
        })
    }
}

impl From<RequestError> for Failure {
    fn from(error: RequestError) -> Self {
        match error {
            RequestError::Agent { code, detail, .. } => Self::Refused { code, detail },
            RequestError::Oversized => Self::refused(ErrorCode::TooLarge),
            RequestError::Timeout
            | RequestError::Closed
            | RequestError::Protocol(_)
            | RequestError::Unconfirmed => Self::NoAnswer,
        }
    }
}

/// The requests the pages make. `profile` names the account, `None` being `default`
/// (`ipc-contract.md` section 6.1). Every call blocks until the agent answers.
pub trait Backend: Send + Sync {
    /// `status` and `account` (sections 6.4 and 6.5). It restarts no idle timer.
    ///
    /// # Errors
    ///
    /// [`Failure`].
    fn session(&self, profile: Option<&str>) -> Result<Session, Failure>;

    /// `profiles` (section 6.6): every profile the agent knows, by name. It restarts no idle
    /// timer. A profile whose state cannot be read is listed as logged out.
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
        profile: Option<&str>,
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
        profile: Option<&str>,
        password: &SecretBytes,
        stamp: Option<&str>,
    ) -> Result<(), Failure>;

    /// `lock` (section 6.10).
    ///
    /// # Errors
    ///
    /// [`Failure`].
    fn lock(&self, profile: Option<&str>) -> Result<(), Failure>;

    /// `sign-out` (section 6.8).
    ///
    /// # Errors
    ///
    /// [`Failure`].
    fn sign_out(&self, profile: Option<&str>) -> Result<(), Failure>;

    /// `sync` (section 6.11).
    ///
    /// # Errors
    ///
    /// [`Failure`].
    fn sync(&self, profile: Option<&str>) -> Result<Synced, Failure>;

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
    fn listing(&self, profile: Option<&str>, trash: bool) -> Result<Listing, Failure>;

    /// `item-get` in the view that decrypts no password (section 6.14), for the item with `id`.
    ///
    /// # Errors
    ///
    /// [`Failure`].
    fn item(&self, profile: Option<&str>, id: &str) -> Result<Item, Failure>;

    /// `item-get` for the password alone, of the item with `id`.
    ///
    /// # Errors
    ///
    /// [`Failure`].
    fn password(&self, profile: Option<&str>, id: &str) -> Result<Zeroizing<String>, Failure>;

    /// `item-totp` (section 6.15), for the item with `id`. The key never leaves the agent.
    ///
    /// # Errors
    ///
    /// [`Failure`].
    fn code(&self, profile: Option<&str>, id: &str) -> Result<Code, Failure>;
}

/// The selector of exactly the item with `id` (section 6.13). No URL is matched, so the rule of
/// a URI that has none is of no use and is the first one.
fn by_id(id: &str) -> ItemSelector {
    ItemSelector {
        id: Some(id.to_owned()),
        ..ItemSelector::default()
    }
}

/// The text of a value the agent answered. The agent passes the bytes on as they are stored, and
/// one that is no text is a damaged item (section 6.2): it is not shown altered.
fn text(bytes: &SecretBytes) -> Result<String, Failure> {
    std::str::from_utf8(bytes.expose_bytes())
        .map(str::to_owned)
        .map_err(|_| Failure::Refused {
            code: ErrorCode::Internal,
            detail: Some("item_undecryptable".to_owned()),
        })
}

fn optional(bytes: Option<&SecretBytes>) -> Result<Option<String>, Failure> {
    bytes.map(text).transpose()
}

/// A value that should name a profile and is no profile name.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct NotAProfileName;

/// The profile `value` names, read as `tyr` reads `TYR_PROFILE` (`cli-surface.md` section 14):
/// unset or empty is `default`.
///
/// # Errors
///
/// [`NotAProfileName`], so that no other account is opened in place of the one that was meant.
pub fn profile_named(value: Option<&OsStr>) -> Result<Option<String>, NotAProfileName> {
    value
        .filter(|value| !value.is_empty())
        .map(|value| {
            value
                .to_str()
                .filter(|name| is_profile_name(name))
                .map(str::to_owned)
                .ok_or(NotAProfileName)
        })
        .transpose()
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

    fn connect(&self, profile: Option<&str>) -> Result<BlockingAgent, Failure> {
        let mut agent = BlockingAgent::connect(&self.socket)?;
        agent.set_profile(profile.map(str::to_owned));
        Ok(agent)
    }
}

impl Backend for AgentBackend {
    fn session(&self, profile: Option<&str>) -> Result<Session, Failure> {
        let mut agent = self.connect(profile)?;
        let status = agent.status()?;
        let account = agent.account()?;
        Ok(Session {
            logged_in: status.logged_in,
            unlocked: status.state == LockState::Unlocked,
            stamp: status.stamp,
            server: account.server,
            email: account.email,
            last_sync: status.last_sync,
        })
    }

    fn profiles(&self) -> Result<Vec<Profile>, Failure> {
        let rows = self.connect(None)?.profiles()?;
        Ok(rows
            .into_iter()
            .map(|row| Profile {
                name: row.profile,
                email: row.email,
                logged_in: row.logged_in == Some(true),
                unlocked: row.state == Some(LockState::Unlocked),
            })
            .collect())
    }

    fn sign_in(
        &self,
        profile: Option<&str>,
        fields: &SignInFields,
        password: &SecretBytes,
        code: Option<&SecretBytes>,
    ) -> Result<SignIn, Failure> {
        let answer = self.connect(profile)?.sign_in(fields, password, code)?;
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
                detail: error.detail,
            }),
            (None, None) => Err(Failure::NoAnswer),
        };
        Ok(SignIn::Done { sync })
    }

    fn unlock(
        &self,
        profile: Option<&str>,
        password: &SecretBytes,
        stamp: Option<&str>,
    ) -> Result<(), Failure> {
        Ok(self.connect(profile)?.unlock(password, stamp)?)
    }

    fn lock(&self, profile: Option<&str>) -> Result<(), Failure> {
        Ok(self.connect(profile)?.lock()?)
    }

    fn sign_out(&self, profile: Option<&str>) -> Result<(), Failure> {
        Ok(self.connect(profile)?.sign_out()?)
    }

    fn sync(&self, profile: Option<&str>) -> Result<Synced, Failure> {
        let sync = self.connect(profile)?.sync()?;
        Ok(Synced {
            items: sync.items,
            folders: sync.folders,
        })
    }

    fn start_agent(&self) -> Result<(), Failure> {
        crate::launcher::start_agent()
    }

    fn listing(&self, profile: Option<&str>, trash: bool) -> Result<Listing, Failure> {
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
            Err(RequestError::Agent {
                code: ErrorCode::Internal,
                detail: Some(detail),
                ..
            }) if detail == "undecryptable" => Vec::new(),
            Err(error) => return Err(error.into()),
        };
        Ok(Listing {
            items: rows
                .iter()
                .map(|row| {
                    Ok(ItemSummary {
                        id: row.id.clone(),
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
            unreadable: skipped.items + skipped.folders,
        })
    }

    fn item(&self, profile: Option<&str>, id: &str) -> Result<Item, Failure> {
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
            notes: optional(item.notes.as_ref())?.map(Zeroizing::new),
        })
    }

    fn password(&self, profile: Option<&str>, id: &str) -> Result<Zeroizing<String>, Failure> {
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
        Ok(Zeroizing::new(text(&value)?))
    }

    fn code(&self, profile: Option<&str>, id: &str) -> Result<Code, Failure> {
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
            code: Zeroizing::new(text(&code)?),
            period,
            remaining_secs,
        })
    }
}

/// An agent that lives in the test: one account, with what it accepts.
#[cfg(test)]
pub(crate) mod fake {
    use std::sync::Mutex;

    use zeroize::Zeroizing;

    use super::{
        Backend, Code, ErrorCode, Failure, Item, ItemSummary, Listing, Profile, SecretBytes,
        Session, SignIn, SignInFields, Synced,
    };

    pub const PASSWORD: &str = "example-password";
    pub const CODE: &str = "123456";

    /// One item of the vault of the account.
    #[derive(Clone, Default)]
    pub struct FakeItem {
        pub id: &'static str,
        pub name: &'static str,
        pub username: Option<&'static str>,
        pub folder: Option<&'static str>,
        pub password: Option<&'static str>,
        /// Its one-time code, and the seconds it still holds.
        pub code: Option<(&'static str, u32)>,
        pub trashed: bool,
    }

    /// Two items, one of them in a folder and with a one-time code, and a third in the trash.
    fn vault() -> Vec<FakeItem> {
        vec![
            FakeItem {
                id: "id-bank",
                name: "example-bank",
                username: Some("alice"),
                folder: Some("Work"),
                password: Some("example-value-1"),
                code: Some(("654321", 3)),
                trashed: false,
            },
            FakeItem {
                id: "id-mail",
                name: "example-mail",
                username: Some("bob"),
                password: Some("example-value-2"),
                ..FakeItem::default()
            },
            FakeItem {
                id: "id-old",
                name: "example-old",
                trashed: true,
                ..FakeItem::default()
            },
        ]
    }

    #[derive(Default)]
    pub struct State {
        /// What `session` answers, unless `down`.
        pub session: Session,
        /// Whether no agent answers.
        pub down: bool,
        /// Why the agent cannot be started, if it cannot.
        pub start_fails: Option<&'static str>,
        /// Whether the account wants the code of a second factor.
        pub two_factor: bool,
        /// Whether the first sync of a sign-in fails.
        pub first_sync_fails: bool,
        /// The profile of each request that reached the agent, with the name of the request.
        pub asked: Vec<(&'static str, Option<String>)>,
        /// The fields of the last sign-in that was accepted.
        pub signed_in_with: Option<SignInFields>,
        /// A second profile, by its name, with what `session` answers for it.
        pub other: Option<(String, Session)>,
        /// The vault of the account.
        pub items: Vec<FakeItem>,
        /// The names of its folders, as `folder-list` answers them.
        pub folders: Vec<&'static str>,
        /// How many entries of the vault cannot be decrypted.
        pub unreadable: u64,
    }

    impl State {
        fn of(&mut self, profile: Option<&str>) -> &mut Session {
            match &mut self.other {
                Some((name, session)) if profile == Some(name.as_str()) => session,
                _ => &mut self.session,
            }
        }
    }

    #[derive(Default)]
    pub struct FakeBackend(Mutex<State>);

    impl FakeBackend {
        pub fn with(session: Session) -> Self {
            Self(Mutex::new(State {
                session,
                items: vault(),
                folders: vec!["Work"],
                ..State::default()
            }))
        }

        pub fn logged_out() -> Self {
            Self::default()
        }

        /// Logged out, with the server and the email of an earlier log-in.
        pub fn logged_out_again() -> Self {
            let backend = Self::locked();
            backend.state(|state| {
                state.session.logged_in = false;
                state.session.stamp = None;
                state.session.last_sync = None;
            });
            backend
        }

        pub fn locked() -> Self {
            Self::with(Session {
                logged_in: true,
                unlocked: false,
                stamp: Some("stamp-1".to_owned()),
                server: Some("https://vault.example.test".to_owned()),
                email: Some("user@example.test".to_owned()),
                last_sync: Some("2026-01-15T10:30:00Z".to_owned()),
            })
        }

        pub fn unlocked() -> Self {
            let backend = Self::locked();
            backend.state(|state| state.session.unlocked = true);
            backend
        }

        /// Reads or changes what the agent holds.
        pub fn state<T>(&self, with: impl FnOnce(&mut State) -> T) -> T {
            with(&mut self.0.lock().expect("no test panics inside the state"))
        }

        /// The names of the requests that reached the agent, in order.
        pub fn requests(&self) -> Vec<&'static str> {
            self.state(|state| state.asked.iter().map(|(request, _)| *request).collect())
        }

        /// A read of the vault: of an unlocked profile only.
        fn read<T>(
            &self,
            request: &'static str,
            profile: Option<&str>,
            answer: impl FnOnce(&State) -> Result<T, Failure>,
        ) -> Result<T, Failure> {
            self.ask(request, profile, |state| {
                if !state.of(profile).unlocked {
                    return Err(Failure::refused(ErrorCode::Locked));
                }
                answer(state)
            })
        }

        fn ask<T>(
            &self,
            request: &'static str,
            profile: Option<&str>,
            answer: impl FnOnce(&mut State) -> Result<T, Failure>,
        ) -> Result<T, Failure> {
            self.state(|state| {
                if state.down {
                    return Err(Failure::NotRunning);
                }
                state.asked.push((request, profile.map(str::to_owned)));
                answer(state)
            })
        }
    }

    impl Backend for FakeBackend {
        fn session(&self, profile: Option<&str>) -> Result<Session, Failure> {
            self.ask("session", profile, |state| Ok(state.of(profile).clone()))
        }

        /// A profile exists once it signed in: `default` is listed for the email it keeps. The
        /// request names no profile, and is not among those [`FakeBackend::requests`] tells.
        fn profiles(&self) -> Result<Vec<Profile>, Failure> {
            self.state(|state| {
                if state.down {
                    return Err(Failure::NotRunning);
                }
                let row = |name: &str, session: &Session| Profile {
                    name: name.to_owned(),
                    email: session.email.clone(),
                    logged_in: session.logged_in,
                    unlocked: session.unlocked,
                };
                let default =
                    Some(row("default", &state.session)).filter(|profile| profile.email.is_some());
                let other = state
                    .other
                    .as_ref()
                    .map(|(name, session)| row(name, session));
                Ok(default.into_iter().chain(other).collect())
            })
        }

        fn sign_in(
            &self,
            profile: Option<&str>,
            fields: &SignInFields,
            password: &SecretBytes,
            code: Option<&SecretBytes>,
        ) -> Result<SignIn, Failure> {
            self.ask("sign-in", profile, |state| {
                if state.of(profile).logged_in {
                    return Err(Failure::refused(ErrorCode::AlreadyLoggedIn));
                }
                // The reuse rule: a server that is not named is the stored one.
                let Some(server) = fields
                    .server
                    .clone()
                    .or_else(|| state.of(profile).server.clone())
                else {
                    return Err(Failure::Refused {
                        code: ErrorCode::Usage,
                        detail: Some("server_required".to_owned()),
                    });
                };
                if password.expose_bytes() != PASSWORD.as_bytes() {
                    return Err(Failure::refused(ErrorCode::WrongPassword));
                }
                match code {
                    None if state.two_factor => return Ok(SignIn::CodeRequired),
                    Some(code) if state.two_factor && code.expose_bytes() != CODE.as_bytes() => {
                        return Err(Failure::refused(ErrorCode::WrongTotpCode));
                    }
                    _ => {}
                }
                *state.of(profile) = Session {
                    logged_in: true,
                    unlocked: true,
                    stamp: Some("stamp-2".to_owned()),
                    server: Some(server),
                    email: fields.email.clone(),
                    last_sync: None,
                };
                state.signed_in_with = Some(fields.clone());
                let sync = if state.first_sync_fails {
                    Err(Failure::refused(ErrorCode::ServerUnreachable))
                } else {
                    Ok(Synced {
                        items: 3,
                        folders: 1,
                    })
                };
                Ok(SignIn::Done { sync })
            })
        }

        fn unlock(
            &self,
            profile: Option<&str>,
            password: &SecretBytes,
            stamp: Option<&str>,
        ) -> Result<(), Failure> {
            self.ask("unlock", profile, |state| {
                let session = state.of(profile);
                if !session.logged_in || session.stamp.as_deref() != stamp {
                    return Err(Failure::Refused {
                        code: ErrorCode::NotLoggedIn,
                        detail: Some("account_changed".to_owned()),
                    });
                }
                if password.expose_bytes() != PASSWORD.as_bytes() {
                    return Err(Failure::refused(ErrorCode::WrongPassword));
                }
                session.unlocked = true;
                Ok(())
            })
        }

        fn lock(&self, profile: Option<&str>) -> Result<(), Failure> {
            self.ask("lock", profile, |state| {
                state.of(profile).unlocked = false;
                Ok(())
            })
        }

        fn sign_out(&self, profile: Option<&str>) -> Result<(), Failure> {
            self.ask("sign-out", profile, |state| {
                state.of(profile).logged_in = false;
                state.of(profile).unlocked = false;
                state.of(profile).stamp = None;
                state.of(profile).last_sync = None;
                Ok(())
            })
        }

        fn start_agent(&self) -> Result<(), Failure> {
            self.state(|state| {
                state.asked.push(("agent-start", None));
                if let Some(why) = state.start_fails {
                    return Err(Failure::NotStarted(why));
                }
                state.down = false;
                Ok(())
            })
        }

        fn sync(&self, profile: Option<&str>) -> Result<Synced, Failure> {
            self.ask("sync", profile, |state| {
                state.of(profile).last_sync = Some("2026-01-15T11:00:00Z".to_owned());
                Ok(Synced {
                    items: 3,
                    folders: 1,
                })
            })
        }

        fn listing(&self, profile: Option<&str>, trash: bool) -> Result<Listing, Failure> {
            self.read("item-list", profile, |state| {
                let items = state.items.iter().filter(|item| item.trashed == trash);
                Ok(Listing {
                    items: items
                        .map(|item| ItemSummary {
                            id: item.id.to_owned(),
                            name: item.name.to_owned(),
                            username: item.username.map(str::to_owned),
                            folder: item.folder.map(str::to_owned),
                        })
                        .collect(),
                    folders: state
                        .folders
                        .iter()
                        .map(|name| (*name).to_owned())
                        .collect(),
                    unreadable: state.unreadable,
                })
            })
        }

        fn item(&self, profile: Option<&str>, id: &str) -> Result<Item, Failure> {
            self.read("item-get", profile, |state| {
                let item = found(state, id)?;
                Ok(Item {
                    name: item.name.to_owned(),
                    username: item.username.map(str::to_owned),
                    has_password: item.password.is_some(),
                    has_totp: item.code.is_some(),
                    uris: vec!["https://example.test/login".to_owned()],
                    folder: item.folder.map(str::to_owned),
                    notes: None,
                })
            })
        }

        fn password(&self, profile: Option<&str>, id: &str) -> Result<Zeroizing<String>, Failure> {
            self.read("item-get password", profile, |state| {
                found(state, id)?
                    .password
                    .map(|password| Zeroizing::new(password.to_owned()))
                    .ok_or_else(|| Failure::refused(ErrorCode::FieldAbsent))
            })
        }

        fn code(&self, profile: Option<&str>, id: &str) -> Result<Code, Failure> {
            self.read("item-totp", profile, |state| {
                let (code, remaining_secs) = found(state, id)?
                    .code
                    .ok_or_else(|| Failure::refused(ErrorCode::FieldAbsent))?;
                Ok(Code {
                    code: Zeroizing::new(code.to_owned()),
                    period: 30,
                    remaining_secs,
                })
            })
        }
    }

    fn found<'a>(state: &'a State, id: &str) -> Result<&'a FakeItem, Failure> {
        state
            .items
            .iter()
            .find(|item| item.id == id)
            .ok_or_else(|| Failure::refused(ErrorCode::NoMatch))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn each_refusal_of_a_sign_in_field_names_the_field_and_says_what_is_wrong_with_it() {
        let mut sentences = Vec::new();
        for (detail, field) in [
            ("server_required", "server"),
            ("email_required", "email"),
            ("server_invalid", "server"),
            ("email_invalid", "email"),
            ("ca_file_invalid", "CA file"),
            ("too_many_profiles", "profiles"),
        ] {
            let message = Failure::Refused {
                code: ErrorCode::Usage,
                detail: Some(detail.to_owned()),
            }
            .message();
            assert!(
                message.contains(field),
                "{detail} does not name the {field}"
            );
            assert!(
                !sentences.contains(&message),
                "{detail} repeats another sentence"
            );
            sentences.push(message);
        }
    }

    #[test]
    fn the_variable_names_a_profile_or_the_default_and_a_bad_name_opens_no_account() {
        let named = |value: &str| profile_named(Some(OsStr::new(value)));
        assert_eq!(profile_named(None), Ok(None));
        assert_eq!(named(""), Ok(None));
        assert_eq!(named("work"), Ok(Some("work".to_owned())));
        assert_eq!(named("Work"), Err(NotAProfileName));
        assert_eq!(named("-work"), Err(NotAProfileName));
    }

    #[test]
    fn a_code_with_no_sentence_is_told_by_its_name_on_the_wire() {
        let message = Failure::refused(ErrorCode::InvalidRequest).message();
        assert_eq!(
            message.as_ref(),
            "The agent refused the request (invalid_request)."
        );
    }

    #[test]
    fn an_answer_that_never_came_is_not_a_refusal() {
        assert_eq!(Failure::from(RequestError::Timeout), Failure::NoAnswer);
        assert_eq!(Failure::from(RequestError::Unconfirmed), Failure::NoAnswer);
        assert_eq!(
            Failure::from(RequestError::Oversized),
            Failure::refused(ErrorCode::TooLarge)
        );
    }
}
