//! Keyring use cases with the vectors of `bitwarden-contracts/vectors.json` and a fake clock.
//! No test sleeps: time moves only when the test moves it.

mod support;

use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use support::{Account, Kdf};
use tyr_keyring::{
    Clock, Group, GroupOutcome, Keyring, LockState, UnlockPlan, derive_user_key, password_hash,
};
use tyr_keyring_domain::{IdleTimeout, ItemError, KdfFailure, KdfParams, Locked, UnlockError};

struct FakeClock(Mutex<Instant>);

impl FakeClock {
    fn new() -> Arc<Self> {
        Arc::new(Self(Mutex::new(Instant::now())))
    }

    fn advance(&self, secs: u64) {
        *self.0.lock().unwrap() += Duration::from_secs(secs);
    }
}

impl Clock for FakeClock {
    fn now(&self) -> Instant {
        *self.0.lock().unwrap()
    }
}

const fn params(kdf: Kdf) -> KdfParams {
    match kdf {
        Kdf::Pbkdf2 { iterations } => KdfParams::Pbkdf2 { iterations },
        Kdf::Argon2id {
            iterations,
            memory_mib,
            parallelism,
        } => KdfParams::Argon2id {
            iterations,
            memory_mib,
            parallelism,
        },
    }
}

fn keyring(clock: &Arc<FakeClock>, secs: u64) -> Keyring {
    let timeout = IdleTimeout::new(Duration::from_secs(secs)).unwrap();
    Keyring::new(timeout, Arc::clone(clock) as Arc<dyn Clock>)
}

fn unlocked(account: &Account, keyring: &mut Keyring) {
    let key = derive_user_key(
        account.password.as_bytes(),
        &account.email,
        params(account.kdf),
        &account.protected_key,
    )
    .expect("the vector unlocks");
    keyring.unlock(key);
}

fn one<'a>(item_key: Option<&'a str>, items: &[&'a str]) -> Vec<Group<'a>> {
    vec![Group {
        item_key,
        items: items.to_vec(),
    }]
}

fn items(outcomes: Vec<GroupOutcome>) -> Vec<Result<Vec<u8>, ItemError>> {
    let [GroupOutcome::Items(results)] = <[GroupOutcome; 1]>::try_from(outcomes)
        .ok()
        .expect("one group")
    else {
        panic!("the item key failed")
    };
    results
        .into_iter()
        .map(|result| result.map(|plain| plain.expose_bytes().to_vec()))
        .collect()
}

fn both() -> [Account; 2] {
    [support::pbkdf2(), support::argon2id()]
}

#[test]
fn password_hash_matches_the_vector_for_both_accounts() {
    for account in both() {
        let hash = password_hash(
            account.password.as_bytes(),
            &account.email,
            params(account.kdf),
        )
        .unwrap();
        assert_eq!(hash.expose_str(), account.hash_base64, "{}", account.suffix);
    }
}

#[test]
fn the_email_is_trimmed_and_lowercased() {
    let account = support::argon2id();
    let messy = format!("  {}  ", account.email.to_uppercase());
    let hash = password_hash(account.password.as_bytes(), &messy, params(account.kdf)).unwrap();
    assert_eq!(hash.expose_str(), account.hash_base64);
}

#[test]
fn unlock_then_decrypt_matches_the_vectors_for_both_accounts() {
    for account in both() {
        let clock = FakeClock::new();
        let mut keyring = keyring(&clock, 60);
        unlocked(&account, &mut keyring);
        assert_eq!(keyring.report_status().state, LockState::Unlocked);

        let folder = items(
            keyring
                .decrypt(&one(None, &[&account.folder_cipher]))
                .unwrap(),
        );
        assert_eq!(folder, [Ok(account.folder_plain.clone().into_bytes())]);

        let ciphers: Vec<&str> = account.item_fields.iter().map(|f| f.1.as_str()).collect();
        let fields = items(
            keyring
                .decrypt(&one(Some(&account.wrapped_item_key), &ciphers))
                .unwrap(),
        );
        for ((name, _, plain), result) in account.item_fields.iter().zip(fields) {
            assert_eq!(result, Ok(plain.clone().into_bytes()), "{name}");
        }

        let wrong_key = items(
            keyring
                .decrypt(&one(None, &[&account.under_user_key_rejected]))
                .unwrap(),
        );
        assert_eq!(wrong_key, [Err(ItemError::MacMismatch)]);
    }
}

fn expected_error(class: &str) -> ItemError {
    match class {
        "mac_mismatch" => ItemError::MacMismatch,
        "unsupported_type" => ItemError::UnsupportedType,
        "unknown_type" => ItemError::UnknownType,
        "malformed" => ItemError::Malformed,
        other => panic!("unknown class {other}"),
    }
}

#[test]
fn every_negative_vector_maps_to_its_item_error() {
    for account in both() {
        let clock = FakeClock::new();
        let mut keyring = keyring(&clock, 60);
        unlocked(&account, &mut keyring);
        // The user-key negatives are cipherstrings of the stretched key; sent as items they must
        // be refused by class (the MAC ones fail under the user key too).
        for negative in &account.user_negatives {
            let result = items(
                keyring
                    .decrypt(&one(None, &[&negative.cipherstring]))
                    .unwrap(),
            );
            assert_eq!(
                result,
                [Err(expected_error(&negative.class))],
                "{}",
                negative.name
            );
        }
        for negative in &account.item_negatives {
            let result = items(
                keyring
                    .decrypt(&one(
                        Some(&account.wrapped_item_key),
                        &[&negative.cipherstring],
                    ))
                    .unwrap(),
            );
            assert_eq!(
                result,
                [Err(expected_error(&negative.class))],
                "{}",
                negative.name
            );
        }
    }
}

#[test]
fn a_failed_item_key_fails_its_group_only() {
    let account = support::pbkdf2();
    let clock = FakeClock::new();
    let mut keyring = keyring(&clock, 60);
    unlocked(&account, &mut keyring);
    let groups = vec![
        Group {
            item_key: Some("2.bad"),
            items: vec![&account.folder_cipher],
        },
        Group {
            item_key: None,
            items: vec![&account.folder_cipher],
        },
    ];
    let outcomes = keyring.decrypt(&groups).unwrap();
    assert!(matches!(
        outcomes[0],
        GroupOutcome::ItemKeyFailed(ItemError::Malformed)
    ));
    assert!(matches!(&outcomes[1], GroupOutcome::Items(r) if r[0].is_ok()));
    // A key that is not an item key at all: the folder cipher under the user key.
    let bad = keyring
        .decrypt(&one(
            Some(&account.under_user_key_rejected),
            &[&account.folder_cipher],
        ))
        .unwrap();
    assert!(matches!(
        bad[0],
        GroupOutcome::ItemKeyFailed(ItemError::MacMismatch)
    ));
}

#[test]
fn an_empty_batch_and_empty_groups_are_fine() {
    let account = support::pbkdf2();
    let clock = FakeClock::new();
    let mut keyring = keyring(&clock, 60);
    unlocked(&account, &mut keyring);
    assert!(keyring.decrypt(&[]).unwrap().is_empty());
    assert_eq!(items(keyring.decrypt(&one(None, &[])).unwrap()).len(), 0);
}

#[test]
fn decrypt_while_locked_is_locked() {
    let clock = FakeClock::new();
    let mut keyring = keyring(&clock, 60);
    assert_eq!(keyring.decrypt(&[]).err(), Some(Locked));
}

#[test]
fn a_verified_protected_key_that_is_not_64_bytes_is_invalid_not_a_wrong_password() {
    let account = support::pbkdf2();
    // The MAC verifies (so it is not `WrongPassword`) and the plaintext is 32 bytes.
    let result = derive_user_key(
        account.password.as_bytes(),
        &account.email,
        params(account.kdf),
        support::SHORT_PROTECTED_KEY,
    );
    assert!(matches!(result, Err(UnlockError::InvalidProtectedKey)));
}

#[test]
fn unlock_errors_have_their_codes() {
    let account = support::pbkdf2();
    let kdf = params(account.kdf);
    let wrong = derive_user_key(
        b"not the password",
        &account.email,
        kdf,
        &account.protected_key,
    );
    assert!(matches!(wrong, Err(UnlockError::WrongPassword)));

    let mac_flipped = &account.user_negatives[0];
    assert!(matches!(
        derive_user_key(
            account.password.as_bytes(),
            &account.email,
            kdf,
            &mac_flipped.cipherstring
        ),
        Err(UnlockError::WrongPassword)
    ));
    for negative in &account.user_negatives {
        let result = UnlockPlan::new(kdf, &negative.cipherstring);
        match negative.class.as_str() {
            "malformed" => assert!(matches!(result, Err(UnlockError::InvalidProtectedKey))),
            "unsupported_type" | "unknown_type" => {
                assert!(matches!(result, Err(UnlockError::UnsupportedProtectedKey)));
            }
            _ => assert!(result.is_ok(), "{}", negative.name),
        }
    }
}

#[test]
fn the_checks_that_need_no_key_run_before_the_derivation() {
    // An out-of-range KDF with a malformed key reports the KDF; neither derives anything.
    let refused = UnlockPlan::new(KdfParams::Pbkdf2 { iterations: 4999 }, "garbage").err();
    assert!(matches!(
        refused,
        Some(UnlockError::Kdf(KdfFailure::Refused(_)))
    ));
    // A maximal in-range KDF with an unsupported key returns at once: a derivation would take
    // seconds, and this test would show it.
    let started = Instant::now();
    let unsupported = UnlockPlan::new(
        KdfParams::Pbkdf2 {
            iterations: 10_000_000,
        },
        "0.a|b|c",
    )
    .err();
    assert!(matches!(
        unsupported,
        Some(UnlockError::UnsupportedProtectedKey)
    ));
    assert!(started.elapsed() < Duration::from_secs(1));
    for kdf in [
        KdfParams::Pbkdf2 { iterations: 4999 },
        KdfParams::Pbkdf2 {
            iterations: 10_000_001,
        },
        KdfParams::Argon2id {
            iterations: 1,
            memory_mib: 32,
            parallelism: 2,
        },
        KdfParams::Argon2id {
            iterations: 21,
            memory_mib: 32,
            parallelism: 2,
        },
        KdfParams::Argon2id {
            iterations: 3,
            memory_mib: 15,
            parallelism: 2,
        },
        KdfParams::Argon2id {
            iterations: 3,
            memory_mib: 2049,
            parallelism: 2,
        },
        KdfParams::Argon2id {
            iterations: 3,
            memory_mib: 32,
            parallelism: 0,
        },
        KdfParams::Argon2id {
            iterations: 3,
            memory_mib: 32,
            parallelism: 33,
        },
    ] {
        assert!(
            matches!(
                password_hash(b"pw", "a@b.c", kdf),
                Err(KdfFailure::Refused(_))
            ),
            "{kdf:?}"
        );
    }
}

#[test]
fn a_failed_unlock_keeps_the_held_key_and_the_deadline() {
    let first = support::pbkdf2();
    let clock = FakeClock::new();
    let mut keyring = keyring(&clock, 100);
    unlocked(&first, &mut keyring);
    let deadline = keyring.deadline();
    clock.advance(10);
    let failed = derive_user_key(
        b"nope",
        &first.email,
        params(first.kdf),
        &first.protected_key,
    );
    assert!(failed.is_err());
    assert!(keyring.holds_key());
    assert_eq!(keyring.deadline(), deadline);
    let folder = items(
        keyring
            .decrypt(&one(None, &[&first.folder_cipher]))
            .unwrap(),
    );
    assert_eq!(folder, [Ok(first.folder_plain.into_bytes())]);
}

#[test]
fn a_re_unlock_replaces_the_key_and_restarts_the_timer() {
    let (first, second) = (support::pbkdf2(), support::argon2id());
    let clock = FakeClock::new();
    let mut keyring = keyring(&clock, 100);
    unlocked(&first, &mut keyring);
    clock.advance(60);
    unlocked(&second, &mut keyring);
    clock.advance(60);
    assert_eq!(keyring.report_status().state, LockState::Unlocked);
    let old = items(
        keyring
            .decrypt(&one(None, &[&first.folder_cipher]))
            .unwrap(),
    );
    assert_eq!(old, [Err(ItemError::MacMismatch)]);
    let new = items(
        keyring
            .decrypt(&one(None, &[&second.folder_cipher]))
            .unwrap(),
    );
    assert_eq!(new, [Ok(second.folder_plain.into_bytes())]);
}

#[test]
fn the_idle_timer_follows_the_rules_of_the_contract() {
    let account = support::pbkdf2();
    let clock = FakeClock::new();
    let mut keyring = keyring(&clock, 100);
    assert_eq!(keyring.report_status().state, LockState::Locked);
    assert_eq!(keyring.deadline(), None);

    unlocked(&account, &mut keyring);
    let start = clock.now();
    assert_eq!(keyring.deadline(), Some(start + Duration::from_secs(100)));

    // Status and password-hash never move the deadline.
    clock.advance(50);
    assert_eq!(keyring.report_status().state, LockState::Unlocked);
    password_hash(
        account.password.as_bytes(),
        &account.email,
        params(account.kdf),
    )
    .unwrap();
    assert_eq!(keyring.deadline(), Some(start + Duration::from_secs(100)));

    // A decrypt moves it only when confirmed.
    keyring
        .decrypt(&one(None, &[&account.folder_cipher]))
        .unwrap();
    assert_eq!(keyring.deadline(), Some(start + Duration::from_secs(100)));
    keyring.confirm_decrypt();
    assert_eq!(keyring.deadline(), Some(start + Duration::from_secs(150)));

    // Just before the deadline: unlocked. At the deadline: locked.
    clock.advance(99);
    assert_eq!(keyring.report_status().state, LockState::Unlocked);
    clock.advance(1);
    assert_eq!(keyring.report_status().state, LockState::Locked);
    assert!(!keyring.holds_key());
    assert_eq!(keyring.decrypt(&[]).err(), Some(Locked));
}

#[test]
fn a_confirmation_after_expiry_does_not_revive_the_key() {
    let account = support::pbkdf2();
    let clock = FakeClock::new();
    let mut keyring = keyring(&clock, 10);
    unlocked(&account, &mut keyring);
    keyring.decrypt(&[]).unwrap();
    clock.advance(10);
    keyring.confirm_decrypt();
    assert!(!keyring.holds_key());
}

#[test]
fn lock_drops_the_key_and_a_second_lock_is_fine() {
    let account = support::pbkdf2();
    let clock = FakeClock::new();
    let mut keyring = keyring(&clock, 10);
    unlocked(&account, &mut keyring);
    keyring.lock();
    assert!(!keyring.holds_key());
    keyring.lock();
    assert_eq!(keyring.report_status().state, LockState::Locked);
}

#[test]
fn a_timeout_that_overflows_the_clock_never_expires() {
    let account = support::pbkdf2();
    let clock = FakeClock::new();
    let timeout = IdleTimeout::new(Duration::MAX).unwrap();
    let mut keyring = Keyring::new(timeout, Arc::clone(&clock) as Arc<dyn Clock>);
    unlocked(&account, &mut keyring);
    assert_eq!(keyring.deadline(), None);
    clock.advance(10_000_000);
    assert_eq!(keyring.report_status().state, LockState::Unlocked);
}

#[test]
fn the_expiry_check_without_a_request_locks_at_the_deadline() {
    let account = support::pbkdf2();
    let clock = FakeClock::new();
    let mut keyring = keyring(&clock, 10);
    unlocked(&account, &mut keyring);
    clock.advance(9);
    assert!(!keyring.expire_if_due());
    clock.advance(1);
    assert!(keyring.expire_if_due());
    assert!(!keyring.holds_key());
}

/// `TM-MEM-8`: the key holders implement no `Clone`, and no derived `Debug` or `Display` that
/// could print a key. Checked at compile time; zeroization is asserted by type, never by reading
/// memory.
mod secret_types {
    use std::fmt::{Debug, Display};
    use std::marker::PhantomData;

    use tyr_keyring::{Keyring, VerifiedUserKey};
    use tyr_keyring_domain::Custody;

    macro_rules! implements {
        ($type:ty, $trait:path) => {{
            #[allow(dead_code, reason = "the fallback is only read through its constant")]
            trait Fallback {
                const YES: bool = false;
            }
            impl<T> Fallback for T {}
            struct Probe<T>(PhantomData<T>);
            #[allow(dead_code, reason = "the probe is only read through its constant")]
            impl<T: $trait> Probe<T> {
                const YES: bool = true;
            }
            Probe::<$type>::YES
        }};
    }

    const _: () = {
        assert!(!implements!(VerifiedUserKey, Clone));
        assert!(!implements!(VerifiedUserKey, Debug));
        assert!(!implements!(VerifiedUserKey, Display));
        assert!(!implements!(Custody, Clone));
        assert!(!implements!(Custody, Display));
        assert!(!implements!(Keyring, Clone));
        assert!(!implements!(Keyring, Copy));
        assert!(!implements!(Keyring, Display));
    };

    #[test]
    fn debug_of_the_holders_prints_the_state_only() {
        let clock = super::FakeClock::new();
        let keyring = super::keyring(&clock, 10);
        assert_eq!(
            format!("{keyring:?}"),
            "Keyring { custody: Custody { state: Locked, .. }, .. }"
        );
    }
}
