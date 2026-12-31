//! An agent that lives in the test: one account, with what it accepts.

use std::sync::Mutex;

use zeroize::Zeroizing;

use super::{
    AccountStamp, Backend, Code, Detail, ErrorCode, Failure, Item, ItemId, ItemSummary, Listing,
    Profile, ProfileName, SecretBytes, Session, SignIn, SignInFields, Synced,
};

pub const PASSWORD: &str = "example-password";
pub const CODE: &str = "123456";

/// The profile `name` names. A test names only profiles.
pub fn named(name: &str) -> ProfileName {
    let Ok(name) = ProfileName::new(name) else {
        panic!("{name} is no profile name");
    };
    name
}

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
    /// The one request that finds no agent, though the others do.
    pub missed: Option<&'static str>,
    /// Why an agent that runs does not say what the profile is, if it does not.
    pub session_fails: Option<Failure>,
    /// Why `profiles` gets no list from an agent that answers the rest, if it gets none.
    pub list_fails: Option<Failure>,
    /// How many times `profiles` was asked, of an agent or of none.
    pub lists: usize,
    /// Why the items are not listed, if they are not.
    pub listing_fails: Option<Failure>,
    /// What a lock is answered instead of being done, if it is not done.
    pub lock_fails: Option<Failure>,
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
    /// Why the agent cannot use the state of the second profile, if it cannot.
    pub other_unusable: Option<Failure>,
    /// The vault of the account.
    pub items: Vec<FakeItem>,
    /// The names of its folders, as `folder-list` answers them.
    pub folders: Vec<&'static str>,
    /// How many entries of the vault cannot be decrypted.
    pub unreadable: u64,
}

impl State {
    fn of(&mut self, profile: Option<&ProfileName>) -> &mut Session {
        match &mut self.other {
            Some((name, session)) if profile.map(ProfileName::as_str) == Some(name.as_str()) => {
                session
            }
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
            stamp: Some(AccountStamp::new("stamp-1")),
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
        // A test that panicked inside has failed already: what it left is still read.
        let mut state = match self.0.lock() {
            Ok(state) => state,
            Err(poisoned) => poisoned.into_inner(),
        };
        with(&mut state)
    }

    /// The names of the requests that reached the agent, in order.
    pub fn requests(&self) -> Vec<&'static str> {
        self.state(|state| state.asked.iter().map(|(request, _)| *request).collect())
    }

    /// A read of the vault: of an unlocked profile only.
    fn read<T>(
        &self,
        request: &'static str,
        profile: Option<&ProfileName>,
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
        profile: Option<&ProfileName>,
        answer: impl FnOnce(&mut State) -> Result<T, Failure>,
    ) -> Result<T, Failure> {
        self.state(|state| {
            if state.down || state.missed == Some(request) {
                return Err(Failure::NotRunning);
            }
            state
                .asked
                .push((request, profile.map(|name| name.as_str().to_owned())));
            let other = state.other.as_ref().map(|(name, _)| name.as_str());
            if let Some(failure) = &state.other_unusable
                && other.is_some()
                && profile.map(ProfileName::as_str) == other
            {
                return Err(failure.clone());
            }
            answer(state)
        })
    }
}

impl Backend for FakeBackend {
    fn session(&self, profile: Option<&ProfileName>) -> Result<Session, Failure> {
        self.ask("session", profile, |state| {
            state
                .session_fails
                .clone()
                .map_or_else(|| Ok(state.of(profile).clone()), Err)
        })
    }

    /// A profile exists once it signed in: `default` is listed for the email it keeps. The
    /// request names no profile, and is not among those [`FakeBackend::requests`] tells.
    fn profiles(&self) -> Result<Vec<Profile>, Failure> {
        self.state(|state| {
            state.lists += 1;
            if state.down {
                return Err(Failure::NotRunning);
            }
            if let Some(failure) = state.list_fails.clone() {
                return Err(failure);
            }
            let row = |name: &str, session: &Session| Profile {
                name: named(name),
                email: session.email.clone(),
                logged_in: session.logged_in,
                unlocked: session.unlocked,
                unusable: false,
            };
            let default =
                Some(row("default", &state.session)).filter(|profile| profile.email.is_some());
            let other = state
                .other
                .as_ref()
                .map(|(name, session)| match state.other_unusable {
                    None => row(name, session),
                    // The agent tells the name of such a profile and nothing else.
                    Some(_) => Profile {
                        name: named(name),
                        email: None,
                        logged_in: false,
                        unlocked: false,
                        unusable: true,
                    },
                });
            Ok(default.into_iter().chain(other).collect())
        })
    }

    fn sign_in(
        &self,
        profile: Option<&ProfileName>,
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
                return Err(Failure::detailed(ErrorCode::Usage, Detail::ServerRequired));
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
                stamp: Some(AccountStamp::new("stamp-2")),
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
        profile: Option<&ProfileName>,
        password: &SecretBytes,
        stamp: Option<&AccountStamp>,
    ) -> Result<(), Failure> {
        self.ask("unlock", profile, |state| {
            let session = state.of(profile);
            if !session.logged_in || session.stamp.as_ref() != stamp {
                return Err(Failure::detailed(
                    ErrorCode::NotLoggedIn,
                    Detail::AccountChanged,
                ));
            }
            if password.expose_bytes() != PASSWORD.as_bytes() {
                return Err(Failure::refused(ErrorCode::WrongPassword));
            }
            session.unlocked = true;
            Ok(())
        })
    }

    fn lock(&self, profile: Option<&ProfileName>) -> Result<(), Failure> {
        self.ask("lock", profile, |state| {
            if let Some(failure) = state.lock_fails.clone() {
                return Err(failure);
            }
            state.of(profile).unlocked = false;
            Ok(())
        })
    }

    fn sign_out(&self, profile: Option<&ProfileName>) -> Result<(), Failure> {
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

    fn sync(&self, profile: Option<&ProfileName>) -> Result<Synced, Failure> {
        self.ask("sync", profile, |state| {
            state.of(profile).last_sync = Some("2026-01-15T11:00:00Z".to_owned());
            Ok(Synced {
                items: 3,
                folders: 1,
            })
        })
    }

    fn listing(&self, profile: Option<&ProfileName>, trash: bool) -> Result<Listing, Failure> {
        self.read("item-list", profile, |state| {
            if let Some(failure) = state.listing_fails.clone() {
                return Err(failure);
            }
            let items = state.items.iter().filter(|item| item.trashed == trash);
            Ok(Listing {
                items: items
                    .map(|item| ItemSummary {
                        id: ItemId::new(item.id),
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

    fn item(&self, profile: Option<&ProfileName>, id: &ItemId) -> Result<Item, Failure> {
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

    fn password(
        &self,
        profile: Option<&ProfileName>,
        id: &ItemId,
    ) -> Result<Zeroizing<String>, Failure> {
        self.read("item-get password", profile, |state| {
            found(state, id)?
                .password
                .map(|password| Zeroizing::new(password.to_owned()))
                .ok_or_else(|| Failure::refused(ErrorCode::FieldAbsent))
        })
    }

    fn code(&self, profile: Option<&ProfileName>, id: &ItemId) -> Result<Code, Failure> {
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

fn found<'a>(state: &'a State, id: &ItemId) -> Result<&'a FakeItem, Failure> {
    state
        .items
        .iter()
        .find(|item| item.id == id.as_str())
        .ok_or_else(|| Failure::refused(ErrorCode::NoMatch))
}
