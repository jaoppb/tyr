//! Vault's [`Decryptor`], [`Encryptor`], [`UriMatcher`] and [`CodeSource`] on a slot.
//!
//! Each call takes the key for that call alone, so a lock between two calls makes the next one
//! answer "locked" (`TM-MEM-14`). No call restarts the idle timer: the server does, once, when the
//! request is answered.

use std::sync::Arc;

use tyr_cipherstring::CipherString;
use tyr_keyring::{
    BlobParts, BlobRequest as KeyringBlob, Comparison, EncryptEntry,
    EncryptGroup as KeyringEncrypt, EncryptKey as KeyringKey, EncryptOutcome, Group, GroupOutcome,
    UriEntry,
};
use tyr_keyring_domain::{BlobItemError, ItemError, Locked, TotpError as KeyringTotpError};
use tyr_vault::{
    BlobRequest, CodeError, CodeSource, DecryptError, DecryptGroup, Decryptor, DefaultMatch,
    EncryptError, EncryptFieldError, EncryptGroup, EncryptKey, EncryptedGroup, Encryptor,
    FieldError, FieldKind, MatchError, OpenedBlob, TotpCode, TotpSecret, UriAnswer, UriGroup,
    UriMatcher,
};
use tyr_vault_domain::{Blob, Plaintext};

use crate::slot::KeySlot;

/// The ports of Vault on one slot.
#[derive(Debug, Clone)]
pub struct VaultKeys {
    slot: Arc<KeySlot>,
}

impl VaultKeys {
    /// The ports on `slot`.
    #[must_use]
    pub const fn new(slot: Arc<KeySlot>) -> Self {
        Self { slot }
    }
}

fn wire(cipher: Option<&CipherString>) -> Option<String> {
    cipher.map(CipherString::to_wire)
}

/// The two strings of a blob as Keyring takes them.
struct Sealed {
    wrapped_cek: String,
    envelope: String,
}

impl Sealed {
    fn of(blob: &Blob) -> Self {
        Self {
            wrapped_cek: blob.wrapped_cek.to_wire(),
            envelope: blob.envelope.clone(),
        }
    }

    fn parts(&self) -> BlobParts<'_> {
        BlobParts {
            wrapped_cek: &self.wrapped_cek,
            envelope: &self.envelope,
        }
    }
}

fn plain(bytes: &[u8]) -> Plaintext {
    Plaintext::new(bytes.to_vec())
}

impl Decryptor for VaultKeys {
    fn decrypt(
        &mut self,
        groups: &[DecryptGroup<'_>],
    ) -> Result<Vec<Vec<Result<Plaintext, FieldError>>>, DecryptError> {
        let held: Vec<(Option<String>, Vec<String>)> = groups
            .iter()
            .map(|group| {
                (
                    wire(group.item_key),
                    group.fields.iter().map(|field| field.to_wire()).collect(),
                )
            })
            .collect();
        let refs: Vec<Group<'_>> = held
            .iter()
            .map(|(item_key, items)| Group {
                item_key: item_key.as_deref(),
                items: items.iter().map(String::as_str).collect(),
            })
            .collect();
        let outcomes = self
            .slot
            .with(|keyring| keyring.decrypt(&refs))
            .map_err(|Locked| DecryptError::Locked)?;
        Ok(outcomes
            .into_iter()
            .zip(groups)
            .map(|(outcome, group)| match outcome {
                GroupOutcome::Items(results) => results
                    .into_iter()
                    .map(|result| {
                        result
                            .map(|value| plain(value.expose_bytes()))
                            .map_err(|_| FieldError)
                    })
                    .collect(),
                GroupOutcome::ItemKeyFailed(_) => {
                    group.fields.iter().map(|_| Err(FieldError)).collect()
                }
            })
            .collect())
    }

    fn open_blobs(
        &mut self,
        requests: &[BlobRequest<'_>],
    ) -> Result<Vec<Result<OpenedBlob, FieldError>>, DecryptError> {
        let held: Vec<(Option<String>, Sealed)> = requests
            .iter()
            .map(|request| (wire(request.item_key), Sealed::of(request.blob)))
            .collect();
        let wanted: Vec<KeyringBlob<'_>> = held
            .iter()
            .zip(requests)
            .map(|((item_key, sealed), request)| KeyringBlob {
                item_key: item_key.as_deref(),
                parts: sealed.parts(),
                password: request.password,
                uris: request.uris,
                notes: request.notes,
            })
            .collect();
        let opened = self
            .slot
            .with(|keyring| keyring.open_blobs(&wanted))
            .map_err(|Locked| DecryptError::Locked)?;
        Ok(opened
            .outcomes
            .into_iter()
            .map(|outcome| {
                outcome
                    .map(|blob| OpenedBlob {
                        name: plain(&blob.name),
                        username: blob.username.as_deref().map(|value| plain(value)),
                        has_password: blob.has_password,
                        has_totp: blob.has_totp,
                        password: blob.password.as_deref().map(|value| plain(value)),
                        uris: blob
                            .uris
                            .iter()
                            .flatten()
                            .map(|uri| plain(&uri.uri))
                            .collect(),
                        notes: blob.notes.as_deref().map(|value| plain(value)),
                    })
                    .map_err(|_| FieldError)
            })
            .collect())
    }
}

impl UriMatcher for VaultKeys {
    fn match_uris(
        &mut self,
        target: &str,
        default_match: DefaultMatch,
        groups: &[UriGroup<'_>],
    ) -> Result<Vec<UriAnswer>, MatchError> {
        type Held = (Option<String>, Vec<(String, Option<i64>)>, Option<Sealed>);
        let held: Vec<Held> = groups
            .iter()
            .map(|group| {
                (
                    wire(group.item_key),
                    group
                        .uris
                        .iter()
                        .map(|(uri, rule)| (uri.to_wire(), rule.map(i64::from)))
                        .collect(),
                    group.blob.map(Sealed::of),
                )
            })
            .collect();
        let refs: Vec<tyr_keyring::UriGroup<'_>> = held
            .iter()
            .map(|(item_key, uris, blob)| tyr_keyring::UriGroup {
                item_key: item_key.as_deref(),
                uris: uris
                    .iter()
                    .map(|(uri, rule)| UriEntry { uri, rule: *rule })
                    .collect(),
                blob: blob.as_ref().map(Sealed::parts),
            })
            .collect();
        let found = self
            .slot
            .with(|keyring| keyring.match_uri(target, default_match.number(), &refs))
            .map_err(|Locked| MatchError::Locked)?;
        Ok(found
            .outcomes
            .iter()
            .map(|outcome| UriAnswer {
                matched: outcome.matched,
                unchecked: outcome.unchecked,
            })
            .collect())
    }
}

const fn item_failure(error: ItemError) -> CodeError {
    match error {
        ItemError::UnsupportedType | ItemError::UnknownType => CodeError::Unsupported,
        ItemError::Malformed
        | ItemError::MacMismatch
        | ItemError::InvalidPadding
        | ItemError::InvalidKeyLength => CodeError::Undecryptable,
    }
}

const fn code_failure(error: KeyringTotpError) -> CodeError {
    match error {
        KeyringTotpError::Secret(error)
        | KeyringTotpError::ItemKey(error)
        | KeyringTotpError::Blob(
            BlobItemError::ItemKey(error) | BlobItemError::WrappedKey(error),
        ) => item_failure(error),
        KeyringTotpError::Unsupported | KeyringTotpError::Blob(BlobItemError::Unsupported) => {
            CodeError::Unsupported
        }
        KeyringTotpError::Blob(BlobItemError::Malformed | BlobItemError::Rejected)
        | KeyringTotpError::Absent => CodeError::Undecryptable,
        KeyringTotpError::Internal => CodeError::Failed,
    }
}

impl CodeSource for VaultKeys {
    fn totp(
        &mut self,
        item_key: Option<&CipherString>,
        secret: TotpSecret<'_>,
    ) -> Result<TotpCode, CodeError> {
        let item_key = wire(item_key);
        let computed = match secret {
            TotpSecret::Field(secret) => {
                let secret = secret.to_wire();
                self.slot
                    .with(|keyring| keyring.totp(item_key.as_deref(), &secret))
            }
            TotpSecret::Blob(blob) => {
                let sealed = Sealed::of(blob);
                self.slot
                    .with(|keyring| keyring.totp_blob(item_key.as_deref(), sealed.parts()))
            }
        }
        .map_err(|Locked| CodeError::Locked)?
        .map_err(code_failure)?;
        Ok(TotpCode {
            code: Plaintext::new(computed.code.expose_str().as_bytes().to_vec()),
            period: computed.period,
            remaining_secs: computed.remaining_secs,
        })
    }
}

/// One group as Keyring takes it, with the values it compares against already parsed.
struct HeldGroup<'a> {
    item_key: Option<String>,
    new_key: bool,
    values: Vec<(&'a [u8], bool, Option<Comparison>)>,
}

impl Encryptor for VaultKeys {
    fn encrypt(
        &mut self,
        groups: &[EncryptGroup<'_>],
    ) -> Result<Vec<EncryptedGroup>, EncryptError> {
        let held: Vec<HeldGroup<'_>> = groups
            .iter()
            .map(|group| {
                let values = group
                    .fields
                    .iter()
                    .map(|field| {
                        let same_as = match field.same_as {
                            // A stored value that is not type 2 cannot be compared.
                            Some(stored) => Some(
                                Comparison::parse(&stored.to_wire()).ok_or(EncryptError::Failed)?,
                            ),
                            None => None,
                        };
                        let totp = field.kind == FieldKind::TotpSecret;
                        Ok((field.value.expose_bytes(), totp, same_as))
                    })
                    .collect::<Result<_, EncryptError>>()?;
                Ok(HeldGroup {
                    item_key: match group.key {
                        EncryptKey::Item(wrapped) => Some(wrapped.to_wire()),
                        EncryptKey::User | EncryptKey::New => None,
                    },
                    new_key: matches!(group.key, EncryptKey::New),
                    values,
                })
            })
            .collect::<Result<_, EncryptError>>()?;
        let refs: Vec<KeyringEncrypt<'_>> = held
            .iter()
            .map(|group| KeyringEncrypt {
                key: match (&group.item_key, group.new_key) {
                    (_, true) => KeyringKey::New,
                    (Some(wrapped), false) => KeyringKey::Item(wrapped),
                    (None, false) => KeyringKey::User,
                },
                entries: group
                    .values
                    .iter()
                    .map(|(value, totp, same_as)| EncryptEntry {
                        value,
                        totp: *totp,
                        same_as: same_as.as_ref(),
                    })
                    .collect(),
            })
            .collect();
        let encrypted = self
            .slot
            .with(|keyring| keyring.encrypt(&refs))
            .map_err(|Locked| EncryptError::Locked)?
            .map_err(|_| EncryptError::Failed)?;
        Ok(encrypted
            .outcomes
            .into_iter()
            .zip(groups)
            .map(|(outcome, group)| match outcome {
                EncryptOutcome::ItemKeyFailed(_) => EncryptedGroup {
                    item_key: None,
                    results: group
                        .fields
                        .iter()
                        .map(|_| Err(EncryptFieldError::Failed))
                        .collect(),
                    same: Vec::new(),
                },
                EncryptOutcome::Encrypted {
                    item_key,
                    results,
                    same,
                } => EncryptedGroup {
                    item_key,
                    results: results
                        .into_iter()
                        .zip(&group.fields)
                        .map(|(result, field)| {
                            result.map_err(|_| {
                                if field.kind == FieldKind::TotpSecret {
                                    EncryptFieldError::UnsupportedTotp
                                } else {
                                    EncryptFieldError::Failed
                                }
                            })
                        })
                        .collect(),
                    same: same
                        .iter()
                        .enumerate()
                        .filter(|(_, same)| **same == Some(true))
                        .map(|(index, _)| index)
                        .collect(),
                },
            })
            .collect())
    }
}
