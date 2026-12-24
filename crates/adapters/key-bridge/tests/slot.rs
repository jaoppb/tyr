//! The slot and Identity's ports on it, with the two accounts of the vectors (`TM-LEAK-7`).

// arch-lint: allow(allow-dep) reason="test-only edge"
#[path = "../../../keyring/app/tests/support/mod.rs"]
mod vectors;

use std::sync::Arc;
use std::sync::mpsc;
use std::thread;
use std::time::{Duration, Instant};

use tyr_identity::{CustodyError, KeyCustody, PasswordHasher};
use tyr_identity_domain::{Email, Kdf, KdfParams, MasterPassword, ProtectedUserKey};
use tyr_key_bridge::{KdfTurn, KeySlot, SlotKeys};
use tyr_keyring::{Clock, Keyring, LockState};
use tyr_keyring_domain::IdleTimeout;
use vectors::Account;

struct RealClock;

impl Clock for RealClock {
    fn now(&self) -> Instant {
        Instant::now()
    }
}

fn slot() -> Arc<KeySlot> {
    let idle = IdleTimeout::new(Duration::from_mins(15)).unwrap();
    KeySlot::new(Keyring::new(idle, Arc::new(RealClock)))
}

const fn kdf(account: &Account) -> KdfParams {
    match account.kdf {
        vectors::Kdf::Pbkdf2 { iterations } => KdfParams::Pbkdf2 { iterations },
        vectors::Kdf::Argon2id {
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

fn unlock(keys: &mut SlotKeys, account: &Account, password: &str) -> Result<(), CustodyError> {
    let email = Email::parse(&account.email).unwrap();
    let protected: ProtectedUserKey = account.protected_key.parse().unwrap();
    let key = keys.derive(
        &MasterPassword::new(password.as_bytes().to_vec()),
        &email,
        &kdf(account),
        &protected,
    )?;
    keys.install(key)
}

#[test]
fn both_accounts_unlock_and_hash_and_a_wrong_password_holds_nothing() {
    for account in [vectors::pbkdf2(), vectors::argon2id()] {
        let slot = slot();
        let mut keys = SlotKeys::new(Arc::clone(&slot), KdfTurn::new());
        assert_eq!(
            unlock(&mut keys, &account, "not the password"),
            Err(CustodyError::WrongPassword)
        );
        assert!(!slot.holds_key());
        let email = Email::parse(&account.email).unwrap();
        let hash = keys
            .password_hash(
                &MasterPassword::new(account.password.as_bytes().to_vec()),
                &email,
                &Kdf::Known(kdf(&account)),
            )
            .unwrap();
        assert_eq!(hash.expose_str(), account.hash_base64);
        unlock(&mut keys, &account, &account.password).unwrap();
        assert!(slot.holds_key(), "{}", account.suffix);
        keys.lock().unwrap();
        assert!(!slot.holds_key());
    }
}

#[test]
fn an_unknown_or_refused_kdf_is_unsupported_without_deriving() {
    let account = vectors::pbkdf2();
    let turn = KdfTurn::new();
    let mut keys = SlotKeys::new(slot(), Arc::clone(&turn));
    let _held = turn.take();
    let email = Email::parse(&account.email).unwrap();
    let password = MasterPassword::new(b"synthetic".to_vec());
    for kdf in [
        Kdf::Unknown,
        Kdf::Known(KdfParams::Pbkdf2 { iterations: 1 }),
    ] {
        assert_eq!(
            keys.password_hash(&password, &email, &kdf).err(),
            Some(CustodyError::Unsupported)
        );
    }
}

#[test]
fn lock_and_status_do_not_wait_for_a_derivation_and_a_second_one_waits_its_turn() {
    let account = vectors::pbkdf2();
    let slot = slot();
    let turn = KdfTurn::new();
    let held = turn.take();
    let (done, finished) = mpsc::channel();
    let mut keys = SlotKeys::new(Arc::clone(&slot), Arc::clone(&turn));
    let waiter = thread::spawn(move || {
        let result = unlock(&mut keys, &account, &account.password);
        done.send(()).unwrap();
        result
    });
    assert!(finished.recv_timeout(Duration::from_millis(100)).is_err());
    slot.lock();
    assert_eq!(slot.status().state, LockState::Locked);
    drop(held);
    finished.recv_timeout(Duration::from_secs(60)).unwrap();
    waiter.join().unwrap().unwrap();
    assert!(slot.holds_key());
}

#[test]
fn a_stopped_slot_takes_no_key() {
    let account = vectors::pbkdf2();
    let slot = slot();
    let mut keys = SlotKeys::new(Arc::clone(&slot), KdfTurn::new());
    slot.stop();
    assert_eq!(
        unlock(&mut keys, &account, &account.password),
        Err(CustodyError::Failed)
    );
    assert!(!slot.holds_key());
}
