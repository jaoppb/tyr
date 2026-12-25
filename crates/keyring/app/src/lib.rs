//! Keyring use cases. Pure: no I/O, no runtime and no clock reads; time comes from the [`Clock`]
//! port.
//!
//! Stateless use cases ([`derive_user_key`], [`password_hash`]) run the KDF without any keyring
//! lock held; [`Keyring`] holds the user key and the idle deadline. Requirements: `TM-MEM-1`,
//! `TM-MEM-2`, `TM-MEM-3`, `TM-MEM-5`.

use std::sync::Arc;
use std::time::Instant;

use base64ct::{Base64, Encoding};
use tyr_blob::{BlobError, Login, parse_cek, parse_envelope, parse_login};
use tyr_cipherstring::{CipherString, ParseError};
use tyr_crypto::ItemKey;
use tyr_crypto::{DecryptError, HmacAlgorithm, Kdf, MasterKey, UserKey, hmac, open_aes256_gcm};
use tyr_keyring_domain::{
    BlobItemError, Custody, EncryptEntryError, IdleTimeout, ItemError, KdfFailure, KdfParams,
    Locked, TotpError, UnlockError,
};
use zeroize::Zeroizing;

pub use tyr_crypto::{Plaintext, SecretString};
pub use tyr_keyring_domain::LockState;
pub use tyr_otp::Code;

/// The source of time. The agent uses the runtime clock; tests use a fake one.
pub trait Clock: Send + Sync {
    /// The current instant.
    fn now(&self) -> Instant;
}

/// The wall clock, in whole seconds since the UNIX epoch, separate from the monotonic [`Clock`] of
/// the idle timer. The agent uses the system time; tests use a fixed one.
pub trait WallClock: Send + Sync {
    /// Seconds since the UNIX epoch, or `None` when the clock reads a time before it.
    fn unix_secs(&self) -> Option<u64>;
}

/// The random source could not supply bytes. Carries no data (`TM-LEAK-1`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RandomFailure;

/// The source of random bytes for `encrypt`: the IVs and the new item keys. The agent wires the
/// OS source (`tyr-random`); tests script one. Uniqueness of the bytes is the source's property.
pub trait RandomSource: Send + Sync {
    /// Fill `buffer` with random bytes.
    ///
    /// # Errors
    ///
    /// [`RandomFailure`] when the source cannot supply them.
    fn fill(&self, buffer: &mut [u8]) -> Result<(), RandomFailure>;
}

/// An item TOTP code with its timing. The code zeroizes on drop and cannot be printed.
pub struct TotpCode {
    /// The code.
    pub code: Code,
    /// The step in seconds.
    pub period: u32,
    /// Seconds until the code changes, from `period` down to 1.
    pub remaining_secs: u32,
}

/// A user key that was unwrapped and verified. Opaque: the only way to unlock a [`Keyring`].
pub struct VerifiedUserKey(UserKey);

/// An unlock request that passed every check that needs no key: the KDF bounds and the protected
/// key syntax and type. Deriving from it is the only expensive step.
pub struct UnlockPlan {
    kdf: Kdf,
    protected_key: CipherString,
}

impl UnlockPlan {
    /// Run the checks that need no key, before any derivation.
    ///
    /// # Errors
    ///
    /// [`UnlockError`] when the KDF parameters are out of bounds or the protected key is
    /// malformed or not of type 2.
    pub fn new(kdf: KdfParams, protected_key: &str) -> Result<Self, UnlockError> {
        let kdf = kdf.validate().map_err(KdfFailure::from)?;
        let protected_key = protected_key
            .parse::<CipherString>()
            .map_err(|error| match error {
                ParseError::Malformed => UnlockError::InvalidProtectedKey,
                ParseError::UnsupportedType | ParseError::UnknownType => {
                    UnlockError::UnsupportedProtectedKey
                }
            })?;
        Ok(Self { kdf, protected_key })
    }

    /// Run the KDF, unwrap the protected key and verify its MAC. The master key and the stretched
    /// key are dropped, and so zeroized, before this returns (`TM-MEM-1`).
    ///
    /// # Errors
    ///
    /// [`UnlockError::WrongPassword`] on a MAC mismatch, [`UnlockError::InvalidProtectedKey`]
    /// when the verified key is not a 64-byte key, [`UnlockError::Kdf`] when the KDF fails.
    pub fn derive(&self, password: &[u8], email: &str) -> Result<VerifiedUserKey, UnlockError> {
        let master = MasterKey::derive(password, email, &self.kdf).map_err(KdfFailure::from)?;
        let key = master
            .stretch()
            .unwrap_user_key(&self.protected_key)
            .map_err(|error| match error {
                DecryptError::MacMismatch => UnlockError::WrongPassword,
                DecryptError::InvalidPadding | DecryptError::InvalidKeyLength => {
                    UnlockError::InvalidProtectedKey
                }
            })?;
        Ok(VerifiedUserKey(key))
    }
}

/// Derive and verify the user key from the master password.
///
/// # Errors
///
/// [`UnlockError`]; see [`UnlockPlan::new`] and [`UnlockPlan::derive`].
pub fn derive_user_key(
    password: &[u8],
    email: &str,
    kdf: KdfParams,
    protected_key: &str,
) -> Result<VerifiedUserKey, UnlockError> {
    UnlockPlan::new(kdf, protected_key)?.derive(password, email)
}

/// The master password hash of `bitwarden-contracts.md` section 10.3, in base64. The master key
/// and the hash bytes are dropped before this returns (`TM-MEM-1`).
///
/// # Errors
///
/// [`KdfFailure`] when the KDF is refused or fails.
pub fn password_hash(
    password: &[u8],
    email: &str,
    kdf: KdfParams,
) -> Result<SecretString, KdfFailure> {
    let kdf = kdf.validate()?;
    let master = MasterKey::derive(password, email, &kdf)?;
    Ok(master.password_hash(password).to_base64())
}

/// What "report status" answers.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Status {
    /// The lock state.
    pub state: LockState,
    /// The idle timeout.
    pub idle_timeout: IdleTimeout,
}

/// One group of a decrypt batch: an optional wrapped item key and its cipherstrings.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Group<'a> {
    /// The wrapped item key; `None` means the user key.
    pub item_key: Option<&'a str>,
    /// The cipherstrings.
    pub items: Vec<&'a str>,
}

/// The two strings of a blob cipher's `data` (section 22.6).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BlobParts<'a> {
    /// The wrapped content-encryption key, a cipherstring.
    pub wrapped_cek: &'a str,
    /// The envelope, standard base64.
    pub envelope: &'a str,
}

/// One blob to open, and which optional parts are wanted.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BlobRequest<'a> {
    /// The wrapped item key; `None` means the user key.
    pub item_key: Option<&'a str>,
    /// The blob.
    pub parts: BlobParts<'a>,
    /// Return the password.
    pub password: bool,
    /// Return the URIs.
    pub uris: bool,
    /// Return the notes.
    pub notes: bool,
}

/// What a blob answers. The values are wiped on drop. The TOTP secret is never here.
pub struct OpenedBlob {
    /// The name.
    pub name: Zeroizing<Vec<u8>>,
    /// The username.
    pub username: Option<Zeroizing<Vec<u8>>>,
    /// Whether it stores a password.
    pub has_password: bool,
    /// Whether it stores a TOTP secret.
    pub has_totp: bool,
    /// The password, when wanted and stored.
    pub password: Option<Zeroizing<Vec<u8>>>,
    /// The URIs with their rules, when wanted.
    pub uris: Option<Vec<OpenedUri>>,
    /// The notes, when wanted and stored.
    pub notes: Option<Zeroizing<Vec<u8>>>,
}

/// One URI of an opened blob.
pub struct OpenedUri {
    /// The URI.
    pub uri: Zeroizing<Vec<u8>>,
    /// The match rule as stored.
    pub rule: Option<i64>,
}

/// The outcomes of a batch of blobs, in order, and how many were opened.
pub struct OpenedBlobs {
    /// One per blob.
    pub outcomes: Vec<Result<OpenedBlob, BlobItemError>>,
    /// Blobs opened; the idle timer restarts only when this is above zero.
    pub opened: usize,
}

/// One URI of a `match-uri` group: its cipherstring and the rule number the server sent.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UriEntry<'a> {
    /// The URI cipherstring.
    pub uri: &'a str,
    /// The rule number; `None` means the default rule.
    pub rule: Option<i64>,
}

/// One item of a `match-uri` batch.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UriGroup<'a> {
    /// The wrapped item key; `None` means the user key.
    pub item_key: Option<&'a str>,
    /// The item's URIs.
    pub uris: Vec<UriEntry<'a>>,
    /// A blob cipher instead: the URIs are inside it and `uris` is empty.
    pub blob: Option<BlobParts<'a>>,
}

/// What `match-uri` found for one item.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct UriOutcome {
    /// Whether one of the URIs matches the target.
    pub matched: bool,
    /// The URIs that could not be decrypted (or are not UTF-8), and so were not checked.
    pub unchecked: usize,
}

/// The outcomes of a `match-uri` batch, in order, and how many URIs were decrypted in all.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UriMatches {
    /// One outcome per group.
    pub outcomes: Vec<UriOutcome>,
    /// URIs decrypted; the idle timer restarts only when this is above zero.
    pub decrypted: usize,
}

/// The outcome of one group.
pub enum GroupOutcome {
    /// One result per cipherstring, in order.
    Items(Vec<Result<Plaintext, ItemError>>),
    /// The item key could not be unwrapped: every cipherstring of the group fails with it.
    ItemKeyFailed(ItemError),
}

/// The key a group of an `encrypt` batch is encrypted under.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EncryptKey<'a> {
    /// The user key.
    User,
    /// A wrapped item key, a type 2 cipherstring the user key unwraps.
    Item(&'a str),
    /// A fresh item key, made in the agent and returned wrapped under the user key.
    New,
}

/// One value of an `encrypt` group. The bytes are plaintext: the caller owns and zeroizes them.
#[derive(Clone, Copy)]
pub struct EncryptEntry<'a> {
    /// The plaintext bytes.
    pub value: &'a [u8],
    /// Whether the value is a TOTP secret, checked against section 18 before it is encrypted.
    pub totp: bool,
    /// The cipherstring to compare the value with (`ipc-contract.md` section 6.9).
    pub same_as: Option<&'a Comparison>,
}

/// The `same_as` of an entry: a type 2 cipherstring under the key of its group.
pub struct Comparison(CipherString);

impl Comparison {
    /// Read `text`; `None` when it is not a type 2 cipherstring.
    #[must_use]
    pub fn parse(text: &str) -> Option<Self> {
        // Any other text is the one answer `None`; the parse error adds nothing.
        // arch-lint: allow(no-silent-result-drop)
        text.parse().ok().map(Self)
    }
}

/// Whether the two are equal, in time that depends on the lengths only.
fn equal_in_constant_time(left: &[u8], right: &[u8]) -> bool {
    if left.len() != right.len() {
        return false;
    }
    let difference = left
        .iter()
        .zip(right)
        .fold(0_u8, |acc, (a, b)| acc | (a ^ b));
    std::hint::black_box(difference) == 0
}

/// One group of an `encrypt` batch.
pub struct EncryptGroup<'a> {
    /// The key of the group.
    pub key: EncryptKey<'a>,
    /// The values, in order.
    pub entries: Vec<EncryptEntry<'a>>,
}

/// The outcome of one `encrypt` group.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EncryptOutcome {
    /// The supplied item key could not be unwrapped: every value of the group fails with it.
    ItemKeyFailed(ItemError),
    /// The group was encrypted.
    Encrypted {
        /// The new item key, wrapped under the user key; `Some` only for [`EncryptKey::New`].
        item_key: Option<CipherString>,
        /// One result per value, in order.
        results: Vec<Result<CipherString, EncryptEntryError>>,
        /// One per value, in order: whether it equals its `same_as`. `None` for a value without
        /// one, or that was not encrypted.
        same: Vec<Option<bool>>,
    },
}

/// The outcomes of an `encrypt` batch, in order.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Encrypted {
    /// One outcome per group.
    pub outcomes: Vec<EncryptOutcome>,
    /// Values encrypted; the idle timer restarts only when this is above zero.
    pub encrypted: usize,
}

/// A draw from the random source failed (or there is no source): the whole `encrypt` request
/// fails and nothing made so far is returned.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RandomFailed;

/// Fill a zeroizing array of `N` bytes from the source, as one `fill` call.
fn draw<const N: usize>(
    random: Option<&dyn RandomSource>,
) -> Result<Zeroizing<[u8; N]>, RandomFailed> {
    let mut bytes = Zeroizing::new([0_u8; N]);
    random
        .ok_or(RandomFailed)?
        .fill(bytes.as_mut_slice())
        .map_err(|RandomFailure| RandomFailed)?;
    Ok(bytes)
}

/// One result per value, and for each whether it equals its `same_as`.
type Sealed = (
    Vec<Result<CipherString, EncryptEntryError>>,
    Vec<Option<bool>>,
);

/// Encrypt the entries of a group under `key`, drawing one IV per entry in order. An entry marked
/// as a TOTP secret is checked first and refused alone, with no draw. The parsed secret is
/// dropped at once. An entry with a `same_as` is also compared with its plaintext, which is wiped
/// at once; one that cannot be decrypted is not the same.
fn encrypt_entries(
    entries: &[EncryptEntry<'_>],
    random: Option<&dyn RandomSource>,
    encrypt: impl Fn(&[u8], &[u8; 16]) -> CipherString,
    decrypt: impl Fn(&CipherString) -> Result<Plaintext, DecryptError>,
) -> Result<Sealed, RandomFailed> {
    let mut results = Vec::with_capacity(entries.len());
    let mut same = Vec::with_capacity(entries.len());
    for entry in entries {
        if entry.totp && tyr_otp::parse(entry.value).is_err() {
            results.push(Err(EncryptEntryError::UnsupportedTotp));
            same.push(None);
            continue;
        }
        let iv = draw::<16>(random)?;
        same.push(entry.same_as.map(|old| {
            decrypt(&old.0).is_ok_and(|old| equal_in_constant_time(old.expose_bytes(), entry.value))
        }));
        results.push(Ok(encrypt(entry.value, &iv)));
    }
    Ok((results, same))
}

fn encrypted(item_key: Option<CipherString>, (results, same): Sealed) -> EncryptOutcome {
    EncryptOutcome::Encrypted {
        item_key,
        results,
        same,
    }
}

fn encrypt_group(
    key: &UserKey,
    group: &EncryptGroup<'_>,
    random: Option<&dyn RandomSource>,
) -> Result<EncryptOutcome, RandomFailed> {
    match group.key {
        EncryptKey::User => Ok(encrypted(
            None,
            encrypt_entries(
                &group.entries,
                random,
                |value, iv| key.encrypt_field(value, iv),
                |old| key.decrypt_field(old),
            )?,
        )),
        EncryptKey::Item(wrapped) => {
            let unwrapped = wrapped
                .parse::<CipherString>()
                .map_err(item_error)
                .and_then(|wrapped| key.unwrap_item_key(&wrapped).map_err(decrypt_error));
            let item_key = match unwrapped {
                Ok(item_key) => item_key,
                Err(error) => return Ok(EncryptOutcome::ItemKeyFailed(error)),
            };
            Ok(encrypted(
                None,
                encrypt_entries(
                    &group.entries,
                    random,
                    |value, iv| item_key.encrypt_field(value, iv),
                    |old| item_key.decrypt_field(old),
                )?,
            ))
        }
        EncryptKey::New => {
            // Draw order: the 64 bytes of the key, the IV that wraps it, then one IV per value.
            let bytes = draw::<64>(random)?;
            let wrap_iv = draw::<16>(random)?;
            let Ok(item_key) = ItemKey::from_bytes(bytes.as_slice()) else {
                unreachable!("64 drawn bytes are a valid item key")
            };
            let wrapped = key.wrap_item_key(&item_key, &wrap_iv);
            Ok(encrypted(
                Some(wrapped),
                encrypt_entries(
                    &group.entries,
                    random,
                    |value, iv| item_key.encrypt_field(value, iv),
                    |old| item_key.decrypt_field(old),
                )?,
            ))
        }
    }
}

const fn item_error(error: ParseError) -> ItemError {
    match error {
        ParseError::Malformed => ItemError::Malformed,
        ParseError::UnsupportedType => ItemError::UnsupportedType,
        ParseError::UnknownType => ItemError::UnknownType,
    }
}

const fn decrypt_error(error: DecryptError) -> ItemError {
    match error {
        DecryptError::MacMismatch => ItemError::MacMismatch,
        DecryptError::InvalidPadding => ItemError::InvalidPadding,
        DecryptError::InvalidKeyLength => ItemError::InvalidKeyLength,
    }
}

fn decrypt_items(
    group: &Group<'_>,
    decrypt: impl Fn(&CipherString) -> Result<Plaintext, DecryptError>,
) -> GroupOutcome {
    GroupOutcome::Items(
        group
            .items
            .iter()
            .map(|item| {
                item.parse::<CipherString>()
                    .map_err(item_error)
                    .and_then(|cipherstring| decrypt(&cipherstring).map_err(decrypt_error))
            })
            .collect(),
    )
}

fn decrypt_group(key: &UserKey, group: &Group<'_>) -> GroupOutcome {
    let Some(wrapped) = group.item_key else {
        return decrypt_items(group, |cipherstring| key.decrypt_field(cipherstring));
    };
    let unwrapped = wrapped
        .parse::<CipherString>()
        .map_err(item_error)
        .and_then(|wrapped| key.unwrap_item_key(&wrapped).map_err(decrypt_error));
    match unwrapped {
        Ok(item_key) => decrypt_items(group, |cipherstring| item_key.decrypt_field(cipherstring)),
        Err(error) => GroupOutcome::ItemKeyFailed(error),
    }
}

/// The rule of a URI: its own number, else the default; a number that is not a `u8` has no rule.
fn uri_rule(rule: Option<i64>, default_match: u8) -> tyr_uri_match::Rule {
    // A number that is not a `u8` has no rule: that is the answer, not an error.
    // arch-lint: allow(no-silent-result-drop)
    let number = rule.map_or(Some(default_match), |number| u8::try_from(number).ok());
    number.map_or(
        tyr_uri_match::Rule::Unknown,
        tyr_uri_match::Rule::from_number,
    )
}

const fn blob_error(error: BlobError) -> BlobItemError {
    match error {
        BlobError::Malformed => BlobItemError::Malformed,
        BlobError::Algorithm | BlobError::ContentVersion | BlobError::NotALogin => {
            BlobItemError::Unsupported
        }
        BlobError::KeyId | BlobError::Namespace | BlobError::ContentType | BlobError::Padding => {
            BlobItemError::Rejected
        }
    }
}

/// Open one blob and hand its content to `read`: unwrap the item key, then the content-encryption
/// key, check the envelope, decrypt and parse. Every key and the plaintext are dropped, and so
/// zeroized, before this returns (`TM-MEM-3`).
fn with_blob<T>(
    key: &UserKey,
    item_key: Option<&str>,
    parts: BlobParts<'_>,
    read: impl FnOnce(&Login<'_>) -> T,
) -> Result<T, BlobItemError> {
    let group = Group {
        item_key,
        items: vec![parts.wrapped_cek],
    };
    let cek_plaintext = match decrypt_group(key, &group) {
        GroupOutcome::ItemKeyFailed(error) => return Err(BlobItemError::ItemKey(error)),
        GroupOutcome::Items(mut results) => match results.pop() {
            Some(Ok(plaintext)) => plaintext,
            Some(Err(error)) => return Err(BlobItemError::WrappedKey(error)),
            None => return Err(BlobItemError::Malformed),
        },
    };
    let cek = parse_cek(cek_plaintext.expose_bytes()).map_err(blob_error)?;
    let Ok(envelope_bytes) = Base64::decode_vec(parts.envelope) else {
        return Err(BlobItemError::Malformed);
    };
    let envelope = parse_envelope(&envelope_bytes).map_err(blob_error)?;
    envelope.check(&cek).map_err(blob_error)?;
    let plaintext = open_aes256_gcm(
        cek.bytes(),
        envelope.nonce(),
        &envelope.associated_data(),
        envelope.ciphertext(),
    )
    .map_err(|_| BlobItemError::Rejected)?;
    let login = parse_login(plaintext.expose_bytes()).map_err(blob_error)?;
    Ok(read(&login))
}

fn secret(text: &str) -> Zeroizing<Vec<u8>> {
    Zeroizing::new(text.as_bytes().to_vec())
}

fn opened_blob(login: &Login<'_>, wanted: &BlobRequest<'_>) -> OpenedBlob {
    OpenedBlob {
        name: secret(login.name),
        username: login.username.map(secret),
        has_password: login.password.is_some(),
        has_totp: login.totp.is_some(),
        password: login.password.filter(|_| wanted.password).map(secret),
        uris: wanted.uris.then(|| {
            login
                .uris
                .iter()
                .map(|uri| OpenedUri {
                    uri: secret(uri.uri),
                    rule: uri.rule,
                })
                .collect()
        }),
        notes: login.notes.filter(|_| wanted.notes).map(secret),
    }
}

/// The URIs of a blob against `target`; a blob that cannot be opened counts as one unchecked URI.
fn match_blob(
    key: &UserKey,
    target: &str,
    default_match: u8,
    item_key: Option<&str>,
    parts: BlobParts<'_>,
) -> (UriOutcome, usize) {
    let matched = with_blob(key, item_key, parts, |login| {
        login
            .uris
            .iter()
            .any(|uri| tyr_uri_match::matches(uri_rule(uri.rule, default_match), uri.uri, target))
    });
    // Why a blob did not open is not told apart here: it is one URI that was not checked.
    // arch-lint: allow(no-silent-result-drop)
    let matched = matched.ok();
    let opened = usize::from(matched.is_some());
    let outcome = UriOutcome {
        matched: matched == Some(true),
        unchecked: 1 - opened,
    };
    (outcome, opened)
}

fn match_group(
    key: &UserKey,
    target: &str,
    default_match: u8,
    group: &UriGroup<'_>,
) -> (UriOutcome, usize) {
    if let Some(parts) = group.blob {
        return match_blob(key, target, default_match, group.item_key, parts);
    }
    let decrypt_group_input = Group {
        item_key: group.item_key,
        items: group.uris.iter().map(|entry| entry.uri).collect(),
    };
    let GroupOutcome::Items(results) = decrypt_group(key, &decrypt_group_input) else {
        let unchecked = group.uris.len();
        return (
            UriOutcome {
                matched: false,
                unchecked,
            },
            0,
        );
    };
    let (mut matched, mut unchecked, mut decrypted) = (false, 0, 0);
    for (entry, result) in group.uris.iter().zip(results) {
        // A URI that cannot be decrypted or is not UTF-8 is counted as unchecked below.
        let text = match result
            .map(|plaintext| std::str::from_utf8(plaintext.expose_bytes()).map(str::to_owned))
        {
            Ok(Ok(stored)) => Some(stored),
            _ => None,
        };
        match text {
            Some(stored) => {
                decrypted += 1;
                matched |=
                    tyr_uri_match::matches(uri_rule(entry.rule, default_match), &stored, target);
            }
            None => unchecked += 1,
        }
    }
    (UriOutcome { matched, unchecked }, decrypted)
}

fn compute_code(
    plaintext: &[u8],
    wall_clock: Option<&dyn WallClock>,
) -> Result<TotpCode, TotpError> {
    let secret = tyr_otp::parse(plaintext).map_err(|_| TotpError::Unsupported)?;
    let now = wall_clock
        .and_then(WallClock::unix_secs)
        .ok_or(TotpError::Internal)?;
    let algorithm = match secret.algorithm() {
        tyr_otp::Algorithm::Sha1 => HmacAlgorithm::Sha1,
        tyr_otp::Algorithm::Sha256 => HmacAlgorithm::Sha256,
        tyr_otp::Algorithm::Sha512 => HmacAlgorithm::Sha512,
    };
    let digest = hmac(algorithm, secret.key(), &secret.message(now));
    let code =
        tyr_otp::format_code(digest.expose_bytes(), secret.output()).ok_or(TotpError::Internal)?;
    Ok(TotpCode {
        code,
        period: secret.period(),
        remaining_secs: secret.remaining_secs(now),
    })
}

/// The agent's keyring: the custody of the user key and the idle rules. Starts locked.
///
/// Every operation that reads the lock state first locks the key when the deadline has passed.
/// No `Clone` or `Copy`; `Debug` prints the state only.
pub struct Keyring {
    idle_timeout: IdleTimeout,
    clock: Arc<dyn Clock>,
    wall_clock: Option<Arc<dyn WallClock>>,
    random: Option<Arc<dyn RandomSource>>,
    custody: Custody,
}

impl std::fmt::Debug for Keyring {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Keyring")
            .field("custody", &self.custody)
            .finish_non_exhaustive()
    }
}

impl Keyring {
    /// A new keyring, locked, with the configured idle timeout.
    #[must_use]
    pub const fn new(idle_timeout: IdleTimeout, clock: Arc<dyn Clock>) -> Self {
        Self {
            idle_timeout,
            clock,
            wall_clock: None,
            random: None,
            custody: Custody::locked(),
        }
    }

    /// Set the wall clock that `totp` reads. Without one, `totp` fails with
    /// [`TotpError::Internal`].
    #[must_use]
    pub fn with_wall_clock(mut self, wall_clock: Arc<dyn WallClock>) -> Self {
        self.wall_clock = Some(wall_clock);
        self
    }

    /// A new keyring, locked, on the same clocks and random source, with its own idle timeout.
    #[must_use]
    pub fn sibling(&self, idle_timeout: IdleTimeout) -> Self {
        Self {
            idle_timeout,
            clock: Arc::clone(&self.clock),
            wall_clock: self.wall_clock.clone(),
            random: self.random.clone(),
            custody: Custody::locked(),
        }
    }

    /// Change the idle timeout in place; a deadline that runs keeps its time until it is moved.
    pub const fn set_idle_timeout(&mut self, idle_timeout: IdleTimeout) {
        self.idle_timeout = idle_timeout;
    }

    /// The idle timeout.
    #[must_use]
    pub const fn idle_timeout(&self) -> IdleTimeout {
        self.idle_timeout
    }

    /// Set the random source that `encrypt` draws from. Without one, `encrypt` fails as a failed
    /// source does.
    #[must_use]
    pub fn with_random_source(mut self, random: Arc<dyn RandomSource>) -> Self {
        self.random = Some(random);
        self
    }

    /// Lock when the deadline has passed. Returns whether it locked.
    pub fn expire_if_due(&mut self) -> bool {
        self.custody.expire_if_due(self.clock.now())
    }

    /// Use case "report status".
    pub fn report_status(&mut self) -> Status {
        self.expire_if_due();
        Status {
            state: self.custody.lock_state(),
            idle_timeout: self.idle_timeout,
        }
    }

    /// Use case "unlock": hold the verified key and start the idle timer. A previously held key
    /// is dropped.
    pub fn unlock(&mut self, key: VerifiedUserKey) {
        self.expire_if_due();
        let deadline = self.idle_timeout.deadline(self.clock.now());
        self.custody.unlock(key.0, deadline);
    }

    /// Use case "lock": drop the key. Succeeds also when already locked.
    pub fn lock(&mut self) {
        self.custody.lock();
    }

    /// Use case "decrypt": one outcome per group. Does not move the deadline; call
    /// [`Keyring::confirm_decrypt`] once the answer was encoded within the limit.
    ///
    /// # Errors
    ///
    /// [`Locked`] when the agent holds no key.
    pub fn decrypt(&mut self, groups: &[Group<'_>]) -> Result<Vec<GroupOutcome>, Locked> {
        self.expire_if_due();
        let key = self.custody.user_key().ok_or(Locked)?;
        Ok(groups
            .iter()
            .map(|group| decrypt_group(key, group))
            .collect())
    }

    /// Use case "encrypt": one outcome per group, each value encrypted to a type 2 cipherstring
    /// with a fresh IV from the random source. Draws happen in a fixed order: groups in request
    /// order; per group, for a new key the 64 key bytes then the 16 bytes of the IV that wraps it;
    /// then 16 bytes per value, in order, none for a refused TOTP value or for a group whose item
    /// key failed. Every draw is its own `fill` call. Does not move the deadline; call
    /// [`Keyring::confirm_encrypt`] when `encrypted` is above zero and the answer was sent.
    ///
    /// Nothing made outlives the call except the returned cipherstrings: the plain item keys are
    /// dropped (zeroized) here (`TM-MEM-3`).
    ///
    /// # Errors
    ///
    /// [`Locked`] when the agent holds no key. The inner [`RandomFailed`] when any draw failed or
    /// there is no source: nothing is returned then.
    pub fn encrypt(
        &mut self,
        groups: &[EncryptGroup<'_>],
    ) -> Result<Result<Encrypted, RandomFailed>, Locked> {
        self.expire_if_due();
        let key = self.custody.user_key().ok_or(Locked)?;
        let random = self.random.as_deref();
        let mut outcomes = Vec::with_capacity(groups.len());
        let mut encrypted = 0;
        for group in groups {
            match encrypt_group(key, group, random) {
                Ok(outcome) => {
                    if let EncryptOutcome::Encrypted { results, .. } = &outcome {
                        encrypted += results.iter().filter(|result| result.is_ok()).count();
                    }
                    outcomes.push(outcome);
                }
                Err(RandomFailed) => return Ok(Err(RandomFailed)),
            }
        }
        Ok(Ok(Encrypted {
            outcomes,
            encrypted,
        }))
    }

    /// Restart the idle timer after an `encrypt` that encrypted a value and was answered `ok`.
    /// A request that only returned a wrapped key does not restart it.
    pub fn confirm_encrypt(&mut self) {
        self.confirm_decrypt();
    }

    /// Use case "item TOTP code": decrypt `secret` as `decrypt` does (the unwrapped item key, or
    /// the user key), parse it, and compute the code for the current wall-clock second. Does not
    /// move the deadline; call [`Keyring::confirm_totp`] once the answer was encoded within the
    /// limit. Nothing decrypted outlives the call (`TM-MEM-3`).
    ///
    /// # Errors
    ///
    /// [`Locked`] when the agent holds no key. The inner [`TotpError`] when the secret or its key
    /// cannot be decrypted, the secret is not supported, or the clock cannot be read.
    pub fn totp(
        &mut self,
        item_key: Option<&str>,
        secret: &str,
    ) -> Result<Result<TotpCode, TotpError>, Locked> {
        self.expire_if_due();
        let key = self.custody.user_key().ok_or(Locked)?;
        let group = Group {
            item_key,
            items: vec![secret],
        };
        let plaintext = match decrypt_group(key, &group) {
            GroupOutcome::ItemKeyFailed(error) => return Ok(Err(TotpError::ItemKey(error))),
            GroupOutcome::Items(mut results) => match results.pop() {
                Some(Ok(plaintext)) => plaintext,
                Some(Err(error)) => return Ok(Err(TotpError::Secret(error))),
                None => return Ok(Err(TotpError::Internal)),
            },
        };
        let wall_clock = self.wall_clock.as_deref();
        Ok(compute_code(plaintext.expose_bytes(), wall_clock))
    }

    /// Use case "match a URL": decrypt the URIs of each group as `decrypt` does and report whether
    /// one matches `target` under its rule (`default_match` for a URI without one). Plain URIs
    /// live only for the comparison and never leave the call (`TM-MEM-3`). Does not move the
    /// deadline; call [`Keyring::confirm_match_uri`] when `decrypted` is above zero and the answer
    /// was sent.
    ///
    /// # Errors
    ///
    /// [`Locked`] when the agent holds no key.
    pub fn match_uri(
        &mut self,
        target: &str,
        default_match: u8,
        groups: &[UriGroup<'_>],
    ) -> Result<UriMatches, Locked> {
        self.expire_if_due();
        let key = self.custody.user_key().ok_or(Locked)?;
        let mut outcomes = Vec::with_capacity(groups.len());
        let mut decrypted = 0;
        for group in groups {
            let (outcome, count) = match_group(key, target, default_match, group);
            outcomes.push(outcome);
            decrypted += count;
        }
        Ok(UriMatches {
            outcomes,
            decrypted,
        })
    }

    /// Use case "open blob ciphers": one outcome per blob; a failed blob fails alone. The TOTP
    /// secret is never returned. Does not move the deadline; call
    /// [`Keyring::confirm_open_blobs`] when `opened` is above zero and the answer was sent.
    ///
    /// # Errors
    ///
    /// [`Locked`] when the agent holds no key.
    pub fn open_blobs(&mut self, requests: &[BlobRequest<'_>]) -> Result<OpenedBlobs, Locked> {
        self.expire_if_due();
        let key = self.custody.user_key().ok_or(Locked)?;
        let outcomes: Vec<_> = requests
            .iter()
            .map(|wanted| {
                with_blob(key, wanted.item_key, wanted.parts, |login| {
                    opened_blob(login, wanted)
                })
            })
            .collect();
        let opened = outcomes.iter().filter(|outcome| outcome.is_ok()).count();
        Ok(OpenedBlobs { outcomes, opened })
    }

    /// Restart the idle timer after an `open-blob` that opened something and was answered `ok`.
    pub fn confirm_open_blobs(&mut self) {
        self.confirm_decrypt();
    }

    /// As [`Keyring::totp`], with the secret inside a blob cipher.
    ///
    /// # Errors
    ///
    /// [`Locked`] when the agent holds no key. The inner [`TotpError`] when the blob cannot be
    /// opened, stores no secret, or the code cannot be computed.
    pub fn totp_blob(
        &mut self,
        item_key: Option<&str>,
        parts: BlobParts<'_>,
    ) -> Result<Result<TotpCode, TotpError>, Locked> {
        self.expire_if_due();
        let key = self.custody.user_key().ok_or(Locked)?;
        let wall_clock = self.wall_clock.as_deref();
        let computed = with_blob(key, item_key, parts, |login| {
            login
                .totp
                .ok_or(TotpError::Absent)
                .and_then(|totp| compute_code(totp.as_bytes(), wall_clock))
        });
        Ok(computed.map_err(TotpError::Blob).and_then(|code| code))
    }

    /// Restart the idle timer after a `match-uri` that decrypted something and was answered `ok`.
    pub fn confirm_match_uri(&mut self) {
        self.confirm_decrypt();
    }

    /// Restart the idle timer after a `totp` that computed a code and was answered `ok`.
    pub fn confirm_totp(&mut self) {
        self.confirm_decrypt();
    }

    /// Restart the idle timer after a `decrypt` that decrypted something and was answered `ok`.
    pub fn confirm_decrypt(&mut self) {
        if self.expire_if_due() {
            return;
        }
        let deadline = self.idle_timeout.deadline(self.clock.now());
        self.custody.touch(deadline);
    }

    /// The deadline, without reading the clock; `None` when locked or never expiring.
    #[must_use]
    pub const fn deadline(&self) -> Option<Instant> {
        self.custody.deadline()
    }

    /// Whether the key is held, without reading the clock.
    #[must_use]
    pub const fn holds_key(&self) -> bool {
        self.custody.user_key().is_some()
    }
}
