//! Keyring use cases. Pure: no I/O, no runtime and no clock reads; time comes from the [`Clock`]
//! port.
//!
//! Stateless use cases ([`derive_user_key`], [`password_hash`]) run the KDF without any keyring
//! lock held; [`Keyring`] holds the user key and the idle deadline. Requirements: `TM-MEM-1`,
//! `TM-MEM-2`, `TM-MEM-3`, `TM-MEM-5`.

use std::sync::Arc;
use std::time::Instant;

use tyr_cipherstring::{CipherString, ParseError};
use tyr_crypto::{DecryptError, HmacAlgorithm, Kdf, MasterKey, UserKey, hmac};
use tyr_keyring_domain::{
    Custody, IdleTimeout, ItemError, KdfFailure, KdfParams, Locked, TotpError, UnlockError,
};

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

fn match_group(
    key: &UserKey,
    target: &str,
    default_match: u8,
    group: &UriGroup<'_>,
) -> (UriOutcome, usize) {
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
    plaintext: &Plaintext,
    wall_clock: Option<&dyn WallClock>,
) -> Result<TotpCode, TotpError> {
    let secret = tyr_otp::parse(plaintext.expose_bytes()).map_err(|_| TotpError::Unsupported)?;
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
        Ok(compute_code(&plaintext, wall_clock))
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
