//! A blocking handle on the agent for the CLI: it owns a current-thread runtime and an [`Agent`],
//! with a typed call for each account request and, until #195 and #196, Vault's decrypt, encrypt,
//! URI match and TOTP code ports over the interim requests.

use std::path::Path;
use std::time::Duration;

use tokio::runtime::{Builder, Runtime};
use tyr_cipherstring::CipherString;
use tyr_ipc::{
    BlobAnswer, BlobContent, BlobItem, CipherAnswer, DecryptGroup as WireGroup, EncryptGroupRef,
    EncryptItemRef, ErrorCode, ItemAnswer, MatchEntry, MatchGroup, SealedBlob, SecretBytes,
};
use tyr_vault::{
    BlobRequest, CodeError, CodeSource, DecryptError, DecryptGroup, Decryptor, DefaultMatch,
    EncryptError, EncryptFieldError, EncryptGroup, EncryptKey, EncryptedGroup, Encryptor,
    FieldError, FieldKind, MatchError, OpenedBlob, TotpCode as VaultCode, TotpSecret, UriAnswer,
    UriGroup, UriMatcher,
};
use tyr_vault_domain::{Blob, Plaintext};

use crate::{
    AccountOk, Agent, AgentStatus, ConnectError, FolderRow, ItemGetOk, ItemGetRequest,
    ItemListRequest, ItemTotpOk, ItemTotpRequest, RequestError, Row, SignInFields, SignInOk,
    Skipped, SyncOk, TotpCode,
};

/// A connected agent that blocks the calling thread on every request.
pub struct BlockingAgent {
    // Declared first so the connection is dropped before the runtime that drives it.
    agent: Agent,
    runtime: Runtime,
}

impl BlockingAgent {
    /// Connect to the agent at `socket` and negotiate the protocol version.
    ///
    /// # Errors
    ///
    /// [`ConnectError`], as [`Agent::connect`]; a runtime that cannot start is
    /// [`ConnectError::Protocol`].
    pub fn connect(socket: &Path) -> Result<Self, ConnectError> {
        let runtime = Builder::new_current_thread()
            .enable_all()
            .build()
            .map_err(|_| ConnectError::Protocol("cannot start the async runtime"))?;
        let agent = runtime.block_on(Agent::connect(socket))?;
        Ok(Self { agent, runtime })
    }

    /// The current code of an item's TOTP secret, as [`Agent::totp`]. Restarts the agent's idle
    /// timer when it answers a code.
    ///
    /// # Errors
    ///
    /// [`RequestError`], as [`Agent::totp`].
    pub fn totp(&mut self, item_key: Option<&str>, secret: &str) -> Result<TotpCode, RequestError> {
        self.runtime.block_on(self.agent.totp(item_key, secret))
    }

    /// As [`Agent::on_slow`].
    pub fn on_slow(&mut self, after: Duration, tell: impl FnOnce() + Send + 'static) {
        self.agent.on_slow(after, tell);
    }

    /// As [`Agent::item_list`].
    ///
    /// # Errors
    ///
    /// [`RequestError`].
    pub fn item_list(
        &mut self,
        request: ItemListRequest,
    ) -> Result<(Vec<Row>, Skipped), RequestError> {
        self.runtime.block_on(self.agent.item_list(request))
    }

    /// As [`Agent::folder_list`].
    ///
    /// # Errors
    ///
    /// [`RequestError`].
    pub fn folder_list(&mut self) -> Result<(Vec<FolderRow>, u64), RequestError> {
        self.runtime.block_on(self.agent.folder_list())
    }

    /// As [`Agent::item_get`].
    ///
    /// # Errors
    ///
    /// [`RequestError`].
    pub fn item_get(&mut self, request: ItemGetRequest) -> Result<ItemGetOk, RequestError> {
        self.runtime.block_on(self.agent.item_get(request))
    }

    /// As [`Agent::item_totp`].
    ///
    /// # Errors
    ///
    /// [`RequestError`].
    pub fn item_totp(&mut self, request: ItemTotpRequest) -> Result<ItemTotpOk, RequestError> {
        self.runtime.block_on(self.agent.item_totp(request))
    }

    /// As [`Agent::status`]. It does not restart the agent's idle timer.
    ///
    /// # Errors
    ///
    /// [`RequestError`].
    pub fn status(&mut self) -> Result<AgentStatus, RequestError> {
        self.runtime.block_on(self.agent.status())
    }

    /// As [`Agent::account`].
    ///
    /// # Errors
    ///
    /// [`RequestError`].
    pub fn account(&mut self) -> Result<AccountOk, RequestError> {
        self.runtime.block_on(self.agent.account())
    }

    /// As [`Agent::check_sign_in`].
    ///
    /// # Errors
    ///
    /// [`RequestError`].
    pub fn check_sign_in(&mut self, fields: &SignInFields) -> Result<(), RequestError> {
        self.runtime.block_on(self.agent.check_sign_in(fields))
    }

    /// As [`Agent::sign_in`].
    ///
    /// # Errors
    ///
    /// [`RequestError`].
    pub fn sign_in(
        &mut self,
        fields: &SignInFields,
        password: &SecretBytes,
        code: Option<&SecretBytes>,
    ) -> Result<SignInOk, RequestError> {
        self.runtime
            .block_on(self.agent.sign_in(fields, password, code))
    }

    /// As [`Agent::sign_out`].
    ///
    /// # Errors
    ///
    /// [`RequestError`].
    pub fn sign_out(&mut self) -> Result<(), RequestError> {
        self.runtime.block_on(self.agent.sign_out())
    }

    /// As [`Agent::sync`].
    ///
    /// # Errors
    ///
    /// [`RequestError`].
    pub fn sync(&mut self) -> Result<SyncOk, RequestError> {
        self.runtime.block_on(self.agent.sync())
    }

    /// As [`Agent::unlock`].
    ///
    /// # Errors
    ///
    /// [`RequestError`].
    pub fn unlock(
        &mut self,
        password: &SecretBytes,
        stamp: Option<&str>,
    ) -> Result<(), RequestError> {
        self.runtime.block_on(self.agent.unlock(password, stamp))
    }

    /// As [`Agent::lock`].
    ///
    /// # Errors
    ///
    /// [`RequestError`].
    pub fn lock(&mut self) -> Result<(), RequestError> {
        self.runtime.block_on(self.agent.lock())
    }
}

fn sealed(blob: &Blob) -> SealedBlob {
    SealedBlob {
        wrapped_cek: blob.wrapped_cek.to_wire(),
        envelope: blob.envelope.clone(),
    }
}

fn plain(bytes: &SecretBytes) -> Plaintext {
    Plaintext::new(bytes.expose_bytes().to_vec())
}

fn opened(content: &BlobContent) -> OpenedBlob {
    OpenedBlob {
        name: plain(&content.name),
        username: content.username.as_ref().map(plain),
        has_password: content.has_password,
        has_totp: content.has_totp,
        password: content.password.as_ref().map(plain),
        uris: content
            .uris
            .iter()
            .flatten()
            .map(|uri| plain(&uri.uri))
            .collect(),
        notes: content.notes.as_ref().map(plain),
    }
}

impl Decryptor for BlockingAgent {
    fn decrypt(
        &mut self,
        groups: &[DecryptGroup<'_>],
    ) -> Result<Vec<Vec<Result<Plaintext, FieldError>>>, DecryptError> {
        let wire: Vec<WireGroup> = groups
            .iter()
            .map(|group| WireGroup {
                item_key: group.item_key.map(CipherString::to_wire),
                items: group.fields.iter().map(|field| field.to_wire()).collect(),
            })
            .collect();
        let answers = self
            .runtime
            .block_on(self.agent.decrypt(&wire))
            .map_err(|error| decrypt_error(&error))?;
        Ok(answers
            .into_iter()
            .map(|group| {
                group
                    .into_iter()
                    .map(|answer| match answer {
                        ItemAnswer::Value(bytes) => {
                            Ok(Plaintext::new(bytes.expose_bytes().to_vec()))
                        }
                        ItemAnswer::Error(_) => Err(FieldError),
                    })
                    .collect()
            })
            .collect())
    }

    fn open_blobs(
        &mut self,
        requests: &[BlobRequest<'_>],
    ) -> Result<Vec<Result<OpenedBlob, FieldError>>, DecryptError> {
        let wire: Vec<BlobItem> = requests
            .iter()
            .map(|request| BlobItem {
                item_key: request.item_key.map(CipherString::to_wire),
                blob: sealed(request.blob),
                password: request.password,
                uris: request.uris,
                notes: request.notes,
            })
            .collect();
        let answers = self
            .runtime
            .block_on(self.agent.open_blobs(&wire))
            .map_err(|error| decrypt_error(&error))?;
        Ok(answers
            .into_iter()
            .map(|answer| match answer {
                BlobAnswer::Content(content) => Ok(opened(&content)),
                BlobAnswer::Error(_) => Err(FieldError),
            })
            .collect())
    }
}

const fn decrypt_error(error: &RequestError) -> DecryptError {
    match error {
        RequestError::Agent {
            code: ErrorCode::Locked,
            ..
        } => DecryptError::Locked,
        RequestError::Timeout | RequestError::Closed => DecryptError::Unavailable,
        RequestError::Agent { .. } | RequestError::Protocol(_) | RequestError::Oversized => {
            DecryptError::Failed
        }
    }
}

impl CodeSource for BlockingAgent {
    fn totp(
        &mut self,
        item_key: Option<&CipherString>,
        secret: TotpSecret<'_>,
    ) -> Result<VaultCode, CodeError> {
        let key = item_key.map(CipherString::to_wire);
        let answer = match secret {
            TotpSecret::Field(secret) => self.totp(key.as_deref(), &secret.to_wire()),
            TotpSecret::Blob(blob) => self
                .runtime
                .block_on(self.agent.totp_blob(key.as_deref(), sealed(blob))),
        }
        .map_err(|error| code_error(&error))?;
        Ok(VaultCode {
            code: Plaintext::new(answer.code.expose_str().as_bytes().to_vec()),
            period: answer.period,
            remaining_secs: answer.remaining_secs,
        })
    }
}

const fn code_error(error: &RequestError) -> CodeError {
    match error {
        RequestError::Agent { code, .. } => match code {
            ErrorCode::Locked => CodeError::Locked,
            ErrorCode::Unsupported => CodeError::Unsupported,
            ErrorCode::InvalidRequest => CodeError::Undecryptable,
            _ => CodeError::Failed,
        },
        RequestError::Timeout | RequestError::Closed => CodeError::Unavailable,
        RequestError::Protocol(_) | RequestError::Oversized => CodeError::Failed,
    }
}

impl UriMatcher for BlockingAgent {
    fn match_uris(
        &mut self,
        target: &str,
        default_match: DefaultMatch,
        groups: &[UriGroup<'_>],
    ) -> Result<Vec<UriAnswer>, MatchError> {
        let wire: Vec<MatchGroup> = groups
            .iter()
            .map(|group| MatchGroup {
                item_key: group.item_key.map(CipherString::to_wire),
                uris: group
                    .uris
                    .iter()
                    .map(|(uri, rule)| MatchEntry {
                        uri: uri.to_wire(),
                        rule: rule.map(i64::from),
                    })
                    .collect(),
                blob: group.blob.map(sealed),
            })
            .collect();
        let answers = self
            .runtime
            .block_on(self.agent.match_uri(target, default_match.number(), &wire))
            .map_err(|error| match_error(&error))?;
        Ok(answers
            .into_iter()
            .map(|answer| {
                // A count that does not fit a `usize` cannot happen; the largest is the safe answer.
                // arch-lint: allow(no-silent-result-drop)
                let unchecked = usize::try_from(answer.unchecked).unwrap_or(usize::MAX);
                UriAnswer {
                    matched: answer.matched,
                    unchecked,
                }
            })
            .collect())
    }
}

const fn match_error(error: &RequestError) -> MatchError {
    match error {
        RequestError::Agent {
            code: ErrorCode::Locked,
            ..
        } => MatchError::Locked,
        RequestError::Timeout | RequestError::Closed => MatchError::Unavailable,
        RequestError::Agent { .. } | RequestError::Protocol(_) | RequestError::Oversized => {
            MatchError::Failed
        }
    }
}

const fn encrypt_error(error: &RequestError) -> EncryptError {
    match error {
        RequestError::Agent {
            code: ErrorCode::Locked,
            ..
        } => EncryptError::Locked,
        RequestError::Agent {
            code: ErrorCode::Unsupported,
            ..
        } => EncryptError::Unsupported,
        RequestError::Agent {
            code: ErrorCode::TooLarge,
            ..
        }
        | RequestError::Oversized => EncryptError::TooLarge,
        RequestError::Timeout | RequestError::Closed => EncryptError::Unavailable,
        RequestError::Agent { .. } | RequestError::Protocol(_) => EncryptError::Failed,
    }
}

/// One result of the answer as the port's type. It reads the code only, never the message: the
/// item key of the port is a parsed type 2 cipherstring, so `unsupported` on a TOTP-marked value
/// can only come from its secret. A cipherstring that is not type 2 is a protocol error.
fn encrypted_field(
    answer: CipherAnswer,
    kind: FieldKind,
) -> Result<Result<CipherString, EncryptFieldError>, EncryptError> {
    match answer {
        CipherAnswer::Cipher(text) | CipherAnswer::Compared { cipher: text, .. } => text
            .parse::<CipherString>()
            .map(Ok)
            .map_err(|_| EncryptError::Failed),
        CipherAnswer::Error(body) => Ok(Err(
            if body.code == ErrorCode::Unsupported && kind == FieldKind::TotpSecret {
                EncryptFieldError::UnsupportedTotp
            } else {
                EncryptFieldError::Failed
            },
        )),
    }
}

impl Encryptor for BlockingAgent {
    fn encrypt(
        &mut self,
        groups: &[EncryptGroup<'_>],
    ) -> Result<Vec<EncryptedGroup>, EncryptError> {
        // The wrapped item keys the wire borrows; the plaintext itself is only borrowed.
        let keys: Vec<Option<String>> = groups
            .iter()
            .map(|group| match group.key {
                EncryptKey::Item(wrapped) => Some(wrapped.to_wire()),
                EncryptKey::User | EncryptKey::New => None,
            })
            .collect();
        let compared: Vec<Vec<Option<String>>> = groups
            .iter()
            .map(|group| {
                group
                    .fields
                    .iter()
                    .map(|field| field.same_as.map(CipherString::to_wire))
                    .collect()
            })
            .collect();
        let wire: Vec<EncryptGroupRef<'_>> = groups
            .iter()
            .zip(&keys)
            .zip(&compared)
            .map(|((group, key), compared)| EncryptGroupRef {
                item_key: key.as_deref(),
                new_item_key: matches!(group.key, EncryptKey::New),
                items: group
                    .fields
                    .iter()
                    .zip(compared)
                    .map(|(field, same_as)| EncryptItemRef {
                        value: field.value.expose_bytes(),
                        totp: field.kind == FieldKind::TotpSecret,
                        same_as: same_as.as_deref(),
                    })
                    .collect(),
            })
            .collect();
        let answer = self
            .runtime
            .block_on(self.agent.encrypt(&wire))
            .map_err(|error| encrypt_error(&error))?;
        answer
            .groups
            .into_iter()
            .zip(groups)
            .map(|(answered, group)| {
                let item_key = answered
                    .item_key
                    .map(|text| text.parse::<CipherString>())
                    .transpose()
                    .map_err(|_| EncryptError::Failed)?;
                let same = answered
                    .results
                    .iter()
                    .enumerate()
                    .filter(|(_, result)| {
                        matches!(result, CipherAnswer::Compared { same: true, .. })
                    })
                    .map(|(index, _)| index)
                    .collect();
                let results = answered
                    .results
                    .into_iter()
                    .zip(&group.fields)
                    .map(|(result, field)| encrypted_field(result, field.kind))
                    .collect::<Result<_, _>>()?;
                Ok(EncryptedGroup {
                    item_key,
                    results,
                    same,
                })
            })
            .collect()
    }
}
