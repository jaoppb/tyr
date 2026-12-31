//! What a refusal of the agent means beyond its code (`ipc-contract.md` section 7): the `detail`
//! that tells the cases of one code apart, and the request the answer is for. A client classifies
//! by these and words each case itself; the message of the agent is never shown (`TM-LEAK-3`).

use crate::ErrorCode;

/// Which request an answer is for, where one code of the agent means two things.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Answering {
    /// Any request without a case of its own.
    Request,
    /// `sign-in`, its check included.
    SignIn,
    /// `unlock`.
    Unlock,
    /// `sync`.
    Sync,
    /// The first sync of a `sign-in`: the session is kept.
    FirstSync,
}

/// What `unsupported` says, which depends on the request it answers.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Unsupported {
    /// The account uses a key derivation or a key type the agent does not support.
    Account,
    /// The agent does not implement the request: it is older than its client.
    Request,
}

impl Answering {
    /// What `unsupported` means as the answer to this request.
    #[must_use]
    pub const fn unsupported(self) -> Unsupported {
        match self {
            Self::SignIn | Self::Unlock => Unsupported::Account,
            Self::Request | Self::Sync | Self::FirstSync => Unsupported::Request,
        }
    }
}

/// The `detail` of a refusal: a stable string from a closed list for each code.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Detail {
    /// `usage`: no server was named and none is stored.
    ServerRequired,
    /// `usage`: the server is not a URL the agent accepts.
    ServerInvalid,
    /// `usage`: no email was named and none is stored.
    EmailRequired,
    /// `usage`: the email is not one.
    EmailInvalid,
    /// `usage`: the CA file is not a PEM file with a certificate.
    CaFileInvalid,
    /// `usage`: the agent holds as many profiles as it can.
    TooManyProfiles,
    /// `usage`: a write with an empty value.
    Empty,
    /// `usage`: an edit that changes nothing.
    NoEdit,
    /// `usage`: a permanent delete selected by a URL.
    PermanentByUrl,
    /// `server_unreachable`: the network.
    Network,
    /// `server_unreachable`: the certificate of the server was not accepted.
    Certificate,
    /// `server_unreachable`: the server answered something that is not understood.
    NotUnderstood,
    /// `not_logged_in`: the stamp is stale or missing, so the account changed.
    AccountChanged,
    /// `internal`: nothing of the vault can be decrypted.
    Undecryptable,
    /// `internal`: one item cannot be decrypted.
    ItemUndecryptable,
    /// `no_match`: the selector has the shape of an ID the cache does not hold.
    IdNotCached,
    /// `no_match` and `ambiguous_match`: the selector was of a folder.
    Folder,
    /// `outcome_unknown`: a sign-out interrupted the write.
    SignedOut,
}

impl Detail {
    /// The detail `text` is beside `code`. One that is not on the list of the code is none: the
    /// case is then the code alone, as section 7 asks.
    #[must_use]
    pub fn of(code: ErrorCode, text: Option<&str>) -> Option<Self> {
        Some(match (code, text?) {
            (ErrorCode::Usage, "server_required") => Self::ServerRequired,
            (ErrorCode::Usage, "server_invalid") => Self::ServerInvalid,
            (ErrorCode::Usage, "email_required") => Self::EmailRequired,
            (ErrorCode::Usage, "email_invalid") => Self::EmailInvalid,
            (ErrorCode::Usage, "ca_file_invalid") => Self::CaFileInvalid,
            (ErrorCode::Usage, "too_many_profiles") => Self::TooManyProfiles,
            (ErrorCode::Usage, "empty") => Self::Empty,
            (ErrorCode::Usage, "no_edit") => Self::NoEdit,
            (ErrorCode::Usage, "permanent_by_url") => Self::PermanentByUrl,
            (ErrorCode::ServerUnreachable, "network") => Self::Network,
            (ErrorCode::ServerUnreachable, "certificate") => Self::Certificate,
            (ErrorCode::ServerUnreachable, "not_understood") => Self::NotUnderstood,
            (ErrorCode::NotLoggedIn, "account_changed") => Self::AccountChanged,
            (ErrorCode::Internal, "undecryptable") => Self::Undecryptable,
            (ErrorCode::Internal, "item_undecryptable") => Self::ItemUndecryptable,
            (ErrorCode::NoMatch, "id_not_cached") => Self::IdNotCached,
            (ErrorCode::NoMatch | ErrorCode::AmbiguousMatch, "folder") => Self::Folder,
            (ErrorCode::OutcomeUnknown, "signed_out") => Self::SignedOut,
            _ => return None,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_detail_is_read_only_beside_the_code_it_belongs_to() {
        let of = Detail::of;
        assert_eq!(
            of(ErrorCode::Usage, Some("server_required")),
            Some(Detail::ServerRequired)
        );
        assert_eq!(
            of(ErrorCode::NotLoggedIn, Some("account_changed")),
            Some(Detail::AccountChanged)
        );
        // The same text beside another code says nothing.
        assert_eq!(of(ErrorCode::Internal, Some("account_changed")), None);
        assert_eq!(of(ErrorCode::Usage, Some("certificate")), None);
        assert_eq!(of(ErrorCode::Usage, None), None);
    }

    #[test]
    fn a_detail_the_client_does_not_know_leaves_the_code_alone() {
        assert_eq!(
            Detail::of(ErrorCode::Usage, Some("a_rule_of_tomorrow")),
            None
        );
    }

    #[test]
    fn a_folder_selector_is_told_for_both_codes_of_a_selection() {
        for code in [ErrorCode::NoMatch, ErrorCode::AmbiguousMatch] {
            assert_eq!(Detail::of(code, Some("folder")), Some(Detail::Folder));
        }
    }

    #[test]
    fn unsupported_is_of_the_account_only_where_a_key_is_derived() {
        assert_eq!(Answering::SignIn.unsupported(), Unsupported::Account);
        assert_eq!(Answering::Unlock.unsupported(), Unsupported::Account);
        for request in [Answering::Request, Answering::Sync, Answering::FirstSync] {
            assert_eq!(request.unsupported(), Unsupported::Request);
        }
    }
}
