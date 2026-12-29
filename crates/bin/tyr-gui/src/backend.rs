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
    BlockingAgent, ConnectError, LockState, RequestError, SignInOk, Unavailable,
};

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
    /// There is no agent to ask; the text says why. Nothing was sent.
    NoAgent(String),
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
            Self::NoAgent(why) => {
                return format!("tyr-agent cannot be reached: {why}. Start it, then try again.")
                    .into();
            }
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
            _ => return format!("The agent refused the request ({}).", code.as_str()).into(),
        };
        sentence.into()
    }
}

impl From<ConnectError> for Failure {
    fn from(error: ConnectError) -> Self {
        Self::NoAgent(match error {
            ConnectError::Unavailable(Unavailable::NoAgent) => "it is not running".to_owned(),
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
}

/// An agent that lives in the test: one account, with what it accepts.
#[cfg(test)]
pub(crate) mod fake {
    use std::sync::Mutex;

    use super::{Backend, ErrorCode, Failure, SecretBytes, Session, SignIn, SignInFields, Synced};

    pub const PASSWORD: &str = "example-password";
    pub const CODE: &str = "123456";

    #[derive(Default)]
    pub struct State {
        /// What `session` answers, unless `down`.
        pub session: Session,
        /// Whether no agent answers.
        pub down: bool,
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

        fn ask<T>(
            &self,
            request: &'static str,
            profile: Option<&str>,
            answer: impl FnOnce(&mut State) -> Result<T, Failure>,
        ) -> Result<T, Failure> {
            self.state(|state| {
                if state.down {
                    return Err(Failure::NoAgent("it is not running".to_owned()));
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
                    .or_else(|| state.session.server.clone())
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
                state.session = Session {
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

        fn sync(&self, profile: Option<&str>) -> Result<Synced, Failure> {
            self.ask("sync", profile, |state| {
                state.of(profile).last_sync = Some("2026-01-15T11:00:00Z".to_owned());
                Ok(Synced {
                    items: 3,
                    folders: 1,
                })
            })
        }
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
