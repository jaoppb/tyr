//! Why a request gave nothing, and the sentence a page shows for it. The sentences are this
//! window's own: neither the message of the agent nor the text of an error of the client is
//! shown, since either may carry a path or what was typed (`TM-LEAK-3`).

use gpui::SharedString;
use tyr_agent_client::{Answering, ConnectError, Detail, RequestError, Unavailable, Unsupported};

use super::ErrorCode;

/// Why an agent that may run cannot be asked.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Unreachable {
    /// It speaks another protocol version than this window.
    OtherVersion,
    /// It did not answer the greeting in time.
    Timeout,
    /// It closed the connection before answering.
    Closed,
    /// The place of its socket failed the safety check, so nothing connected.
    UnsafeLocation,
    /// It answered the greeting with something the contract does not allow.
    Protocol,
}

impl Unreachable {
    const fn message(self) -> &'static str {
        match self {
            Self::OtherVersion => {
                "tyr-agent is of another version than this window. Restart it with: tyr agent \
                 restart"
            }
            Self::Timeout => "tyr-agent did not answer in time.",
            Self::Closed => "tyr-agent closed the connection before answering.",
            Self::UnsafeLocation => {
                "The place of the socket of tyr-agent is not safe to use, so it was not opened."
            }
            Self::Protocol => "tyr-agent answered something this window does not understand.",
        }
    }
}

/// Why a request gave nothing.
#[derive(Clone, PartialEq, Eq, Debug)]
pub enum Failure {
    /// No agent runs. Nothing was sent.
    NotRunning,
    /// An agent may run and cannot be asked. Nothing was sent.
    Unreachable(Unreachable),
    /// The agent was not started from the window; the sentence says why.
    NotStarted(&'static str),
    /// The agent refused the request.
    Refused {
        /// The stable error code.
        code: ErrorCode,
        /// What tells the cases of one code apart.
        detail: Option<Detail>,
        /// The request that was refused, where one code means two things.
        answering: Answering,
    },
    /// The request was sent and no usable answer came.
    NoAnswer,
}

impl Failure {
    /// A refusal with this code and no detail.
    #[must_use]
    pub const fn refused(code: ErrorCode) -> Self {
        Self::Refused {
            code,
            detail: None,
            answering: Answering::Request,
        }
    }

    /// A refusal with this code and this detail.
    #[must_use]
    pub const fn detailed(code: ErrorCode, detail: Detail) -> Self {
        Self::Refused {
            code,
            detail: Some(detail),
            answering: Answering::Request,
        }
    }

    /// What `error` says, as the answer to `answering`.
    #[must_use]
    pub fn of(answering: Answering, error: &RequestError) -> Self {
        match error {
            RequestError::Agent { code, .. } => Self::Refused {
                code: *code,
                detail: error.detail(),
                answering,
            },
            RequestError::Oversized => Self::refused(ErrorCode::TooLarge),
            RequestError::Timeout
            | RequestError::Closed
            | RequestError::Protocol(_)
            | RequestError::Unconfirmed => {
                // The person is told one sentence for the four. None of them holds anything of
                // an answer: they are fixed words of the client.
                tracing::warn!(%error, "no usable answer from the agent");
                Self::NoAnswer
            }
        }
    }

    /// What to tell the person. No sentence repeats a value that was typed.
    #[must_use]
    pub fn message(&self) -> SharedString {
        let (code, detail, answering) = match self {
            Self::NotRunning => {
                return "tyr-agent is not running. Start it with: tyr agent start".into();
            }
            Self::Unreachable(why) => return why.message().into(),
            Self::NotStarted(why) => return (*why).into(),
            Self::NoAnswer => return "The agent did not answer. Try again.".into(),
            Self::Refused {
                code,
                detail,
                answering,
            } => (*code, *detail, *answering),
        };
        sentence(code, detail, answering).map_or_else(
            || format!("The agent refused the request ({}).", code.as_str()).into(),
            Into::into,
        )
    }
}

/// The sentence of a refusal, or none for a code this window has no words for.
const fn sentence(
    code: ErrorCode,
    detail: Option<Detail>,
    answering: Answering,
) -> Option<&'static str> {
    Some(match (code, detail) {
        (ErrorCode::WrongPassword, _) => "Wrong master password.",
        (ErrorCode::WrongTotpCode, _) => "Wrong verification code.",
        (ErrorCode::AlreadyLoggedIn, _) => "This profile is already logged in.",
        (ErrorCode::UnsupportedTwoFactor, _) => {
            "This account has no authenticator code as a second factor, the only one tyr supports."
        }
        (ErrorCode::Usage, Some(Detail::ServerRequired)) => "A server is required.",
        (ErrorCode::Usage, Some(Detail::EmailRequired)) => "An email is required.",
        (ErrorCode::Usage, Some(Detail::ServerInvalid)) => {
            "The server must be an https URL; http works for localhost only."
        }
        (ErrorCode::Usage, Some(Detail::EmailInvalid)) => {
            "This does not look like an email address."
        }
        (ErrorCode::Usage, Some(Detail::CaFileInvalid)) => {
            "The CA file must be a PEM file with at least one certificate."
        }
        (ErrorCode::Usage, Some(Detail::TooManyProfiles)) => {
            "The agent already holds as many profiles as it can."
        }
        (ErrorCode::ServerUnreachable, Some(Detail::Certificate)) => {
            "The certificate of the server is not trusted."
        }
        (ErrorCode::ServerUnreachable, Some(Detail::NotUnderstood)) => {
            "The server answered something tyr does not understand."
        }
        (ErrorCode::ServerUnreachable, _) => "The server cannot be reached.",
        (ErrorCode::RateLimited, _) => "The server is refusing requests for now. Try again later.",
        (ErrorCode::ClientVersionRefused, _) => "The server refuses this version of tyr.",
        (ErrorCode::Unsupported, _) => match answering.unsupported() {
            Unsupported::Account => {
                "This account uses a key derivation tyr-agent does not support. Update tyr."
            }
            Unsupported::Request => {
                "tyr-agent is older than this window and does not know this request. Restart it \
                 with: tyr agent restart"
            }
        },
        (ErrorCode::AgentVersionMismatch, _) => {
            "tyr-agent was upgraded while it was running. Restart it with: tyr agent restart"
        }
        (ErrorCode::NotLoggedIn, Some(Detail::AccountChanged)) => {
            "The account of this profile changed while this window was open."
        }
        (ErrorCode::NotLoggedIn, _) => "This profile is not logged in any more.",
        (ErrorCode::SessionExpired, _) => "The session expired. Log in again.",
        (ErrorCode::SyncFailed, _) => "The sync failed.",
        (ErrorCode::StateBusy, _) => "The agent is busy with this profile. Try again.",
        (ErrorCode::StateUnsafe | ErrorCode::StateUnreadable, _) => {
            "The files of this profile cannot be used. To see why, run: tyr auth list"
        }
        (ErrorCode::Locked, _) => "The vault is locked.",
        (ErrorCode::NotSynced, _) => "The vault was never synced. Sync it first.",
        (ErrorCode::NoMatch, _) => "This item is not in the vault any more.",
        // Also what the client says of a request it did not send.
        (ErrorCode::TooLarge, _) => "The request is too large for the agent.",
        (ErrorCode::FieldAbsent, _) => "This item has nothing there.",
        (ErrorCode::TotpUnsupported, _) => {
            "The one-time code of this item is of a kind tyr does not support."
        }
        (ErrorCode::Internal, Some(Detail::ItemUndecryptable)) => "This item cannot be decrypted.",
        (ErrorCode::Internal, Some(Detail::Undecryptable)) => {
            "Nothing of the vault can be decrypted with the key of this account."
        }
        _ => return None,
    })
}

impl From<ConnectError> for Failure {
    fn from(error: ConnectError) -> Self {
        Self::Unreachable(match error {
            ConnectError::Unavailable(Unavailable::NoAgent) => return Self::NotRunning,
            ConnectError::Unavailable(Unavailable::Timeout) => Unreachable::Timeout,
            ConnectError::Unavailable(Unavailable::Closed) => Unreachable::Closed,
            ConnectError::Unavailable(Unavailable::UnsafeLocation(_)) => {
                Unreachable::UnsafeLocation
            }
            ConnectError::VersionMismatch { .. } => Unreachable::OtherVersion,
            ConnectError::Protocol(_) => Unreachable::Protocol,
        })
    }
}

impl From<RequestError> for Failure {
    fn from(error: RequestError) -> Self {
        Self::of(Answering::Request, &error)
    }
}
