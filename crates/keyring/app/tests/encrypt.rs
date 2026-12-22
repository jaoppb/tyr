//! The `encrypt` use case with the vectors of `bitwarden-contracts/vectors.json`, a fake clock and
//! a scripted random source. Synthetic values only (`TM-LEAK-7`).

mod support;

use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use support::{Account, Kdf, ScriptedRandom};
use tyr_cipherstring::CipherString;
use tyr_keyring::{
    Clock, Comparison, EncryptEntry, EncryptGroup, EncryptKey, EncryptOutcome, Encrypted, Group,
    GroupOutcome, Keyring, RandomFailed, derive_user_key,
};
use tyr_keyring_domain::{EncryptEntryError, IdleTimeout, ItemError, KdfParams, Locked};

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

fn keyring(clock: &Arc<FakeClock>, random: Option<Arc<ScriptedRandom>>) -> Keyring {
    let timeout = IdleTimeout::new(Duration::from_secs(60)).unwrap();
    let keyring = Keyring::new(timeout, Arc::clone(clock) as Arc<dyn Clock>);
    match random {
        Some(random) => keyring.with_random_source(random),
        None => keyring,
    }
}

fn unlock(account: &Account, keyring: &mut Keyring) {
    let key = derive_user_key(
        account.password.as_bytes(),
        &account.email,
        params(account.kdf),
        &account.protected_key,
    )
    .expect("the vector unlocks");
    keyring.unlock(key);
}

fn both() -> [Account; 2] {
    [support::pbkdf2(), support::argon2id()]
}

const fn entry(value: &[u8]) -> EncryptEntry<'_> {
    EncryptEntry {
        value,
        totp: false,
        same_as: None,
    }
}

const fn totp(value: &[u8]) -> EncryptEntry<'_> {
    EncryptEntry {
        value,
        totp: true,
        same_as: None,
    }
}

const fn group<'a>(key: EncryptKey<'a>, entries: Vec<EncryptEntry<'a>>) -> EncryptGroup<'a> {
    EncryptGroup { key, entries }
}

/// Run one `encrypt` that must reach the end.
fn run(keyring: &mut Keyring, groups: &[EncryptGroup<'_>]) -> Encrypted {
    keyring
        .encrypt(groups)
        .expect("unlocked")
        .expect("the source works")
}

fn encrypted(
    outcome: &EncryptOutcome,
) -> (
    Option<&CipherString>,
    &[Result<CipherString, EncryptEntryError>],
) {
    match outcome {
        EncryptOutcome::Encrypted {
            item_key, results, ..
        } => (item_key.as_ref(), results),
        EncryptOutcome::ItemKeyFailed(error) => panic!("the item key failed: {error}"),
    }
}

fn wires(results: &[Result<CipherString, EncryptEntryError>]) -> Vec<String> {
    results
        .iter()
        .map(|result| result.as_ref().expect("encrypted").to_wire())
        .collect()
}

/// Decrypt `cipherstrings` through the use case of the same keyring.
fn decrypt(
    keyring: &mut Keyring,
    item_key: Option<&str>,
    cipherstrings: &[String],
) -> Vec<Vec<u8>> {
    let items: Vec<&str> = cipherstrings.iter().map(String::as_str).collect();
    let outcomes = keyring
        .decrypt(&[Group { item_key, items }])
        .expect("unlocked");
    let [GroupOutcome::Items(results)] = <[GroupOutcome; 1]>::try_from(outcomes)
        .ok()
        .expect("one group")
    else {
        panic!("the item key failed")
    };
    results
        .into_iter()
        .map(|result| result.expect("decrypts").expose_bytes().to_vec())
        .collect()
}

fn ivs(vectors: &[support::EncryptVector]) -> Vec<Vec<u8>> {
    vectors.iter().map(|vector| vector.iv.clone()).collect()
}

#[test]
fn a_scripted_iv_reproduces_the_user_key_vectors_of_both_accounts() {
    for account in both() {
        let clock = FakeClock::new();
        let random = ScriptedRandom::new(ivs(&account.encrypt_user));
        let mut keyring = keyring(&clock, Some(Arc::clone(&random)));
        unlock(&account, &mut keyring);
        let entries: Vec<_> = account
            .encrypt_user
            .iter()
            .map(|vector| entry(&vector.plaintext))
            .collect();
        let answer = run(&mut keyring, &[group(EncryptKey::User, entries)]);
        let (item_key, results) = encrypted(&answer.outcomes[0]);
        assert!(item_key.is_none());
        let expected: Vec<&str> = account
            .encrypt_user
            .iter()
            .map(|vector| vector.cipherstring.as_str())
            .collect();
        assert_eq!(wires(results), expected, "{}", account.suffix);
        assert_eq!(answer.encrypted, 5);
        assert_eq!(random.calls(), [16; 5]);
    }
}

#[test]
fn a_scripted_iv_reproduces_the_item_key_vectors_of_both_accounts() {
    for account in both() {
        let clock = FakeClock::new();
        let random = ScriptedRandom::new(ivs(&account.encrypt_item));
        let mut keyring = keyring(&clock, Some(Arc::clone(&random)));
        unlock(&account, &mut keyring);
        let entries: Vec<_> = account
            .encrypt_item
            .iter()
            .map(|vector| entry(&vector.plaintext))
            .collect();
        let answer = run(
            &mut keyring,
            &[group(EncryptKey::Item(&account.wrapped_item_key), entries)],
        );
        let (item_key, results) = encrypted(&answer.outcomes[0]);
        assert!(item_key.is_none(), "a supplied key is never returned");
        let expected: Vec<&str> = account
            .encrypt_item
            .iter()
            .map(|vector| vector.cipherstring.as_str())
            .collect();
        assert_eq!(wires(results), expected, "{}", account.suffix);
    }
}

#[test]
fn a_new_key_group_draws_the_key_then_its_wrap_iv_then_one_iv_per_value() {
    for account in both() {
        let clock = FakeClock::new();
        let draws = vec![
            account.wrap.item_key.clone(),
            account.wrap.iv.clone(),
            vec![0x31; 16],
            vec![0x32; 16],
        ];
        let random = ScriptedRandom::new(draws);
        let mut keyring = keyring(&clock, Some(Arc::clone(&random)));
        unlock(&account, &mut keyring);
        let answer = run(
            &mut keyring,
            &[group(
                EncryptKey::New,
                vec![entry(b"first"), entry(b"second")],
            )],
        );
        assert_eq!(random.calls(), [64, 16, 16, 16], "{}", account.suffix);
        let (wrapped, results) = encrypted(&answer.outcomes[0]);
        // The wrap is the vector's cipherstring: the key is the scripted one, wrapped under the
        // user key of the account.
        let wrapped = wrapped.expect("a new key is returned wrapped").to_wire();
        assert_eq!(wrapped, account.wrap.cipherstring, "{}", account.suffix);
        let wires = wires(results);
        assert_eq!(wires[0].parse::<CipherString>().unwrap().iv(), &[0x31; 16]);
        assert_eq!(wires[1].parse::<CipherString>().unwrap().iv(), &[0x32; 16]);
        // The values decrypt under the returned wrapped key, as the CLI will use it later.
        assert_eq!(
            decrypt(&mut keyring, Some(&wrapped), &wires),
            [b"first".to_vec(), b"second".to_vec()]
        );
        assert_eq!(random.left(), 0);
    }
}

#[test]
fn a_new_key_group_with_no_value_still_returns_the_wrapped_key() {
    let account = support::pbkdf2();
    let clock = FakeClock::new();
    let random = ScriptedRandom::new(vec![account.wrap.item_key.clone(), account.wrap.iv.clone()]);
    let mut keyring = keyring(&clock, Some(Arc::clone(&random)));
    unlock(&account, &mut keyring);
    let answer = run(&mut keyring, &[group(EncryptKey::New, vec![])]);
    let (wrapped, results) = encrypted(&answer.outcomes[0]);
    assert_eq!(wrapped.unwrap().to_wire(), account.wrap.cipherstring);
    assert_eq!(results.len(), 0);
    assert_eq!(answer.encrypted, 0);
}

#[test]
fn two_values_of_one_request_use_two_draws_and_never_share_an_iv() {
    let account = support::pbkdf2();
    let clock = FakeClock::new();
    let random = ScriptedRandom::new(vec![vec![0x01; 16], vec![0x02; 16]]);
    let mut keyring = keyring(&clock, Some(random));
    unlock(&account, &mut keyring);
    let answer = run(
        &mut keyring,
        &[group(
            EncryptKey::User,
            vec![entry(b"same"), entry(b"same")],
        )],
    );
    let (_, results) = encrypted(&answer.outcomes[0]);
    let first = results[0].as_ref().unwrap();
    let second = results[1].as_ref().unwrap();
    assert_eq!(first.iv(), &[0x01; 16]);
    assert_eq!(second.iv(), &[0x02; 16]);
    assert_ne!(first.iv(), second.iv());
    assert_ne!(
        first.to_wire(),
        second.to_wire(),
        "the same plaintext differs"
    );
}

#[test]
fn groups_draw_in_request_order() {
    let account = support::pbkdf2();
    let clock = FakeClock::new();
    let random = ScriptedRandom::new(vec![
        vec![0x01; 16],
        account.wrap.item_key.clone(),
        account.wrap.iv.clone(),
        vec![0x02; 16],
        vec![0x03; 16],
    ]);
    let mut keyring = keyring(&clock, Some(Arc::clone(&random)));
    unlock(&account, &mut keyring);
    let answer = run(
        &mut keyring,
        &[
            group(EncryptKey::User, vec![entry(b"a")]),
            group(EncryptKey::New, vec![entry(b"b")]),
            group(EncryptKey::User, vec![entry(b"c")]),
        ],
    );
    assert_eq!(random.calls(), [16, 64, 16, 16, 16]);
    assert_eq!(answer.outcomes.len(), 3);
    assert_eq!(answer.encrypted, 3);
}

#[test]
fn a_failing_draw_fails_the_whole_request_and_returns_nothing() {
    let account = support::pbkdf2();
    // Calls: group 1 (new key): 0 key, 1 wrap IV, 2 value IV; group 2: 3 value IV.
    for failing in [0, 2, 3] {
        let clock = FakeClock::new();
        let draws = vec![
            account.wrap.item_key.clone(),
            account.wrap.iv.clone(),
            vec![0x01; 16],
            vec![0x02; 16],
        ];
        let random = ScriptedRandom::failing_at(draws, failing);
        let mut keyring = keyring(&clock, Some(Arc::clone(&random)));
        unlock(&account, &mut keyring);
        let result = keyring
            .encrypt(&[
                group(EncryptKey::New, vec![entry(b"a")]),
                group(EncryptKey::User, vec![entry(b"b")]),
            ])
            .expect("unlocked");
        assert_eq!(result.err(), Some(RandomFailed), "call {failing}");
        assert_eq!(random.calls().len(), failing + 1, "stops at the failure");
    }
}

#[test]
fn a_keyring_without_a_source_fails_as_a_failed_source_does() {
    let account = support::pbkdf2();
    let clock = FakeClock::new();
    let mut keyring = keyring(&clock, None);
    unlock(&account, &mut keyring);
    assert_eq!(
        keyring
            .encrypt(&[group(EncryptKey::User, vec![entry(b"a")])])
            .expect("unlocked")
            .err(),
        Some(RandomFailed)
    );
    // Nothing to encrypt needs no bytes.
    assert!(keyring.encrypt(&[]).unwrap().is_ok());
}

#[test]
fn an_empty_batch_and_empty_groups_are_fine() {
    let account = support::pbkdf2();
    let clock = FakeClock::new();
    let random = ScriptedRandom::new(vec![]);
    let mut keyring = keyring(&clock, Some(Arc::clone(&random)));
    unlock(&account, &mut keyring);
    assert_eq!(run(&mut keyring, &[]).outcomes.len(), 0);
    let answer = run(&mut keyring, &[group(EncryptKey::User, vec![])]);
    assert_eq!(answer.encrypted, 0);
    assert_eq!(random.calls().len(), 0);
}

/// Entries of section 18 that are accepted, and the exact bytes sent.
const TOTP_ACCEPTED: [&str; 6] = [
    "JBSWY3DPEHPK3PXP",
    "otpauth://totp/x?secret=JBSWY3DPEHPK3PXP&algorithm=SHA256&digits=8&period=60",
    "otpauth://totp/x?secret=JBSWY3DPEHPK3PXP&algorithm=SHA512&digits=7",
    "otpauth://totp/x?secret=JBSWY3DPEHPK3PXP&algorithm=SHA1&digits=6&period=30",
    "steam://JBSWY3DPEHPK3PXP",
    "  JBSWY3DPEHPK3PXP \n",
];

/// Entries that are refused: one per form of section 18.
const TOTP_REFUSED: [(&str, &[u8]); 11] = [
    ("hotp", b"otpauth://hotp/x?secret=JBSWY3DPEHPK3PXP"),
    ("another scheme", b"https://example.test/JBSWY3DPEHPK3PXP"),
    (
        "unknown algorithm",
        b"otpauth://totp/x?secret=JBSWY3DPEHPK3PXP&algorithm=MD5",
    ),
    (
        "digits below 6",
        b"otpauth://totp/x?secret=JBSWY3DPEHPK3PXP&digits=5",
    ),
    (
        "digits above 8",
        b"otpauth://totp/x?secret=JBSWY3DPEHPK3PXP&digits=9",
    ),
    (
        "period 0",
        b"otpauth://totp/x?secret=JBSWY3DPEHPK3PXP&period=0",
    ),
    (
        "period above 86400",
        b"otpauth://totp/x?secret=JBSWY3DPEHPK3PXP&period=86401",
    ),
    ("bad base32", b"not base32 !!"),
    ("zero-byte key", b"========"),
    ("empty", b""),
    ("not UTF-8", &[0xff, 0xfe, 0xfd]),
];

#[test]
fn every_accepted_totp_form_is_encrypted_exactly_as_received() {
    let account = support::pbkdf2();
    let clock = FakeClock::new();
    let random = ScriptedRandom::new(vec![vec![0x07; 16]; TOTP_ACCEPTED.len()]);
    let mut keyring = keyring(&clock, Some(Arc::clone(&random)));
    unlock(&account, &mut keyring);
    for text in TOTP_ACCEPTED {
        let answer = run(
            &mut keyring,
            &[group(EncryptKey::User, vec![totp(text.as_bytes())])],
        );
        let (_, results) = encrypted(&answer.outcomes[0]);
        // Untrimmed: it decrypts to the bytes sent.
        assert_eq!(
            decrypt(&mut keyring, None, &wires(results)),
            [text.as_bytes().to_vec()],
            "{text:?}"
        );
        assert_eq!(answer.encrypted, 1);
    }
    assert_eq!(random.calls().len(), TOTP_ACCEPTED.len());
}

#[test]
fn every_refused_totp_form_fails_alone_with_no_draw_and_is_fine_without_the_mark() {
    let account = support::pbkdf2();
    let clock = FakeClock::new();
    // Per form: one IV for the neighbour and one for the unmarked copy.
    let random = ScriptedRandom::new(vec![vec![0x01; 16]; TOTP_REFUSED.len() * 2]);
    let mut keyring = keyring(&clock, Some(Arc::clone(&random)));
    unlock(&account, &mut keyring);
    for (label, bytes) in TOTP_REFUSED {
        let before = random.calls().len();
        let answer = run(
            &mut keyring,
            &[group(
                EncryptKey::User,
                vec![totp(bytes), entry(b"neighbour")],
            )],
        );
        let (_, results) = encrypted(&answer.outcomes[0]);
        assert_eq!(
            results[0].as_ref().err(),
            Some(&EncryptEntryError::UnsupportedTotp),
            "{label}"
        );
        assert!(results[1].is_ok(), "{label}");
        assert_eq!(
            random.calls()[before..],
            [16],
            "{label}: a refused entry draws nothing"
        );
        assert_eq!(answer.encrypted, 1, "{label}");
        // The same bytes without the mark are encrypted.
        let again = run(&mut keyring, &[group(EncryptKey::User, vec![entry(bytes)])]);
        let (_, results) = encrypted(&again.outcomes[0]);
        assert_eq!(
            decrypt(&mut keyring, None, &wires(results)),
            [bytes.to_vec()],
            "{label}"
        );
    }
}

#[test]
fn a_refused_totp_value_keeps_the_wrapped_new_key_of_its_group() {
    let account = support::pbkdf2();
    let clock = FakeClock::new();
    let random = ScriptedRandom::new(vec![account.wrap.item_key.clone(), account.wrap.iv.clone()]);
    let mut keyring = keyring(&clock, Some(random));
    unlock(&account, &mut keyring);
    let answer = run(
        &mut keyring,
        &[group(EncryptKey::New, vec![totp(b"otpauth://hotp/x")])],
    );
    let (wrapped, results) = encrypted(&answer.outcomes[0]);
    assert!(wrapped.is_some());
    assert!(results[0].is_err());
    assert_eq!(answer.encrypted, 0);
}

fn failed_item_key_cases(account: &Account) -> Vec<(String, ItemError)> {
    let mut cases = vec![
        ("not a cipherstring".to_owned(), ItemError::Malformed),
        (
            account.user_negatives[0].cipherstring.clone(),
            ItemError::MacMismatch,
        ),
        (
            account.under_user_key_rejected.clone(),
            ItemError::MacMismatch,
        ),
    ];
    for negative in &account.user_negatives {
        let expected = match negative.class.as_str() {
            "mac_mismatch" => ItemError::MacMismatch,
            "unsupported_type" => ItemError::UnsupportedType,
            "unknown_type" => ItemError::UnknownType,
            "malformed" => ItemError::Malformed,
            other => panic!("unknown class {other}"),
        };
        cases.push((negative.cipherstring.clone(), expected));
    }
    cases
}

#[test]
fn a_supplied_item_key_that_fails_fails_its_whole_group_with_no_draw() {
    let account = support::pbkdf2();
    let cases = failed_item_key_cases(&account);
    let clock = FakeClock::new();
    // The only draw of each request belongs to its second group, which is answered.
    let random = ScriptedRandom::new(vec![vec![0x09; 16]; cases.len()]);
    let mut keyring = keyring(&clock, Some(Arc::clone(&random)));
    unlock(&account, &mut keyring);
    for (index, (bad_key, expected)) in cases.into_iter().enumerate() {
        let answer = run(
            &mut keyring,
            &[
                group(
                    EncryptKey::Item(&bad_key),
                    vec![entry(b"a"), totp(b"JBSWY3DPEHPK3PXP")],
                ),
                group(EncryptKey::User, vec![entry(b"b")]),
            ],
        );
        assert_eq!(
            answer.outcomes[0],
            EncryptOutcome::ItemKeyFailed(expected),
            "{bad_key}"
        );
        assert!(encrypted(&answer.outcomes[1]).1[0].is_ok());
        assert_eq!(
            random.calls().len(),
            index + 1,
            "one draw per request, none for the failed group"
        );
        assert_eq!(answer.encrypted, 1);
    }
}

#[test]
fn a_supplied_item_key_with_an_invalid_padding_or_the_wrong_length_fails_its_group() {
    let account = support::pbkdf2();
    let clock = FakeClock::new();
    // A MAC-valid cipherstring of 12 bytes (a field, not a key): made by the use case itself.
    let random = ScriptedRandom::new(vec![vec![0x01; 16]]);
    let mut keyring = keyring(&clock, Some(random));
    unlock(&account, &mut keyring);
    let short = run(
        &mut keyring,
        &[group(EncryptKey::User, vec![entry(b"not a key")])],
    );
    let short_key = wires(encrypted(&short.outcomes[0]).1).remove(0);
    for (bad_key, expected) in [
        (short_key, ItemError::InvalidKeyLength),
        (
            support::BAD_PADDING_UNDER_PBKDF2_USER_KEY.to_owned(),
            ItemError::InvalidPadding,
        ),
    ] {
        let answer = run(
            &mut keyring,
            &[group(EncryptKey::Item(&bad_key), vec![entry(b"a")])],
        );
        assert_eq!(answer.outcomes[0], EncryptOutcome::ItemKeyFailed(expected));
    }
}

#[test]
fn encrypt_while_locked_is_locked_also_after_the_deadline() {
    let account = support::pbkdf2();
    let clock = FakeClock::new();
    let mut keyring = keyring(&clock, Some(ScriptedRandom::new(vec![])));
    assert_eq!(keyring.encrypt(&[]).err(), Some(Locked));
    unlock(&account, &mut keyring);
    assert!(keyring.encrypt(&[]).is_ok());
    clock.advance(60);
    assert_eq!(keyring.encrypt(&[]).err(), Some(Locked));
}

#[test]
fn encrypt_alone_never_moves_the_deadline_and_confirm_does() {
    let account = support::pbkdf2();
    let clock = FakeClock::new();
    let random = ScriptedRandom::new(vec![vec![0x01; 16]]);
    let mut keyring = keyring(&clock, Some(random));
    unlock(&account, &mut keyring);
    let deadline = keyring.deadline().expect("a deadline");
    clock.advance(30);
    run(&mut keyring, &[group(EncryptKey::User, vec![entry(b"a")])]);
    assert_eq!(keyring.deadline(), Some(deadline));
    keyring.confirm_encrypt();
    assert_eq!(keyring.deadline(), Some(deadline + Duration::from_secs(30)));
}

const fn compared<'a>(value: &'a [u8], old: &'a Comparison) -> EncryptEntry<'a> {
    EncryptEntry {
        value,
        totp: false,
        same_as: Some(old),
    }
}

fn same(outcome: &EncryptOutcome) -> &[Option<bool>] {
    match outcome {
        EncryptOutcome::Encrypted { same, .. } => same,
        EncryptOutcome::ItemKeyFailed(error) => panic!("the item key failed: {error}"),
    }
}

/// `same_as` says whether the stored cipherstring holds the value, under the key of the group; a
/// cipherstring that does not decrypt is not the same, and a value without one says nothing.
#[test]
fn a_value_is_compared_with_same_as_under_the_key_of_its_group() {
    for account in both() {
        let clock = FakeClock::new();
        let random = ScriptedRandom::new(vec![vec![7; 16]; 6]);
        let mut keyring = keyring(&clock, Some(random));
        unlock(&account, &mut keyring);
        let user = &account.encrypt_user[0];
        let item = &account.encrypt_item[0];
        let user_old = Comparison::parse(&user.cipherstring).expect("type 2");
        let item_old = Comparison::parse(&item.cipherstring).expect("type 2");
        let answer = run(
            &mut keyring,
            &[
                group(
                    EncryptKey::User,
                    vec![
                        compared(&user.plaintext, &user_old),
                        compared(b"something else", &user_old),
                        // Under the item key, so the user key cannot open it.
                        compared(&item.plaintext, &item_old),
                        entry(&user.plaintext),
                    ],
                ),
                group(
                    EncryptKey::Item(&account.wrapped_item_key),
                    vec![compared(&item.plaintext, &item_old)],
                ),
            ],
        );
        assert_eq!(
            same(&answer.outcomes[0]),
            [Some(true), Some(false), Some(false), None],
            "{}",
            account.suffix
        );
        assert_eq!(same(&answer.outcomes[1]), [Some(true)]);
        assert_eq!(answer.encrypted, 5);
    }
}

#[test]
fn only_a_type_2_cipherstring_is_a_comparison() {
    for text in ["", "a note", "0.aXY=|Y3Q=", "2.a|b|c"] {
        assert!(Comparison::parse(text).is_none(), "{text}");
    }
}
