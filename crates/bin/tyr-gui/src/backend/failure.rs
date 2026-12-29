//! Why a request gave nothing, and the sentence a page shows for it.

use gpui::SharedString;
use tyr_agent_client::{ConnectError, RequestError, Unavailable};

use super::ErrorCode;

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
