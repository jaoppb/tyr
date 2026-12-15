//! The use cases against fakes of both ports. Synthetic values only (`TM-LEAK-7`).

use std::cell::RefCell;
use std::rc::Rc;

use tyr_identity::{
    CredentialPrompt, CustodyError, KeyCustody, LocalState, PromptError, SignOutCleanup,
    SignOutError, StateError, UnlockError, account_status, sign_out, unlock,
};
use tyr_identity_domain::{
    Account, DeviceId, Email, KdfParams, MasterPassword, ProtectedUserKey, RefreshToken, ServerUrl,
    Session, TotpCode,
};

const KEY: &str = "2.AAAAAAAAAAAAAAAAAAAAAA==|AAAAAAAAAAAAAAAAAAAAAA==|AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=";

fn account() -> Account {
    Account {
        server: ServerUrl::parse("https://vault.example.test").unwrap(),
        email: Email::parse("user@example.test").unwrap(),
        device_id: DeviceId::parse("0a1b2c3d-0000-4000-8000-0123456789ab").unwrap(),
        ca_file: None,
    }
}

fn session() -> Session {
    Session {
        refresh_token: RefreshToken::new("sentinel".to_owned()),
        kdf: KdfParams::Pbkdf2 { iterations: 1 },
        protected_key: KEY.parse::<ProtectedUserKey>().unwrap(),
    }
}

type Log = Rc<RefCell<Vec<&'static str>>>;

#[derive(Default)]
struct Fake {
    account: Option<Account>,
    session: Option<Session>,
    log: Log,
    fail_load: Option<StateError>,
}

impl LocalState for Fake {
    fn load_account(&self) -> Result<Option<Account>, StateError> {
        self.fail_load.map_or_else(|| Ok(self.account.clone()), Err)
    }
    fn load_session(&self) -> Result<Option<Session>, StateError> {
        if let Some(error) = self.fail_load {
            return Err(error);
        }
        Ok(self.session.as_ref().map(|s| Session {
            refresh_token: RefreshToken::new(s.refresh_token.expose_str().to_owned()),
            kdf: s.kdf,
            protected_key: s.protected_key.clone(),
        }))
    }
    fn save_account(&mut self, account: &Account) -> Result<(), StateError> {
        self.account = Some(account.clone());
        Ok(())
    }
    fn save_session(&mut self, _: &Session) -> Result<(), StateError> {
        Ok(())
    }
    fn delete_session(&mut self) -> Result<(), StateError> {
        self.log.borrow_mut().push("delete");
        self.session = None;
        Ok(())
    }
}

struct Custody {
    log: Log,
    result: Result<(), CustodyError>,
}

impl KeyCustody for Custody {
    fn unlock(
        &mut self,
        _: &MasterPassword,
        _: &Email,
        _: &KdfParams,
        _: &ProtectedUserKey,
    ) -> Result<(), CustodyError> {
        self.log.borrow_mut().push("unlock");
        self.result
    }
    fn lock(&mut self) -> Result<(), CustodyError> {
        self.log.borrow_mut().push("lock");
        self.result
    }
}

struct Cleanup {
    log: Log,
    result: Result<(), StateError>,
}

impl SignOutCleanup for Cleanup {
    fn forget(&mut self) -> Result<(), StateError> {
        self.log.borrow_mut().push("forget");
        self.result
    }
}

fn cleanup(state: &Fake) -> Cleanup {
    Cleanup {
        log: Rc::clone(&state.log),
        result: Ok(()),
    }
}

#[test]
fn status_has_three_answers() {
    let mut state = Fake::default();
    let none = account_status(&state).unwrap();
    assert!(!none.logged_in && none.account.is_none());

    state.account = Some(account());
    let out = account_status(&state).unwrap();
    assert!(!out.logged_in);
    assert_eq!(out.account, Some(account()));

    state.session = Some(session());
    let on = account_status(&state).unwrap();
    assert!(on.logged_in);
    assert_eq!(on.account, Some(account()));
}

#[test]
fn a_session_without_an_account_is_unreadable() {
    let state = Fake {
        session: Some(session()),
        ..Fake::default()
    };
    assert_eq!(account_status(&state).unwrap_err(), StateError::Unreadable);
}

#[test]
fn state_errors_pass_through() {
    let state = Fake {
        fail_load: Some(StateError::Unsafe),
        ..Fake::default()
    };
    assert_eq!(account_status(&state).unwrap_err(), StateError::Unsafe);
}

#[test]
fn sign_out_locks_before_it_deletes_and_keeps_the_account() {
    let mut state = Fake {
        account: Some(account()),
        session: Some(session()),
        ..Fake::default()
    };
    let mut custody = Custody {
        log: Rc::clone(&state.log),
        result: Ok(()),
    };
    let mut cleanup = cleanup(&state);
    sign_out(&mut state, Some(&mut custody), &mut cleanup).unwrap();
    assert_eq!(*state.log.borrow(), ["lock", "forget", "delete"]);
    assert!(state.session.is_none());
    assert_eq!(state.account, Some(account()));
}

#[test]
fn a_lock_error_stops_with_the_session_kept() {
    for error in [
        CustodyError::Unavailable,
        CustodyError::WrongPassword,
        CustodyError::Unsupported,
        CustodyError::Failed,
    ] {
        let mut state = Fake {
            account: Some(account()),
            session: Some(session()),
            ..Fake::default()
        };
        let mut custody = Custody {
            log: Rc::clone(&state.log),
            result: Err(error),
        };
        let mut cleanup = cleanup(&state);
        let result = sign_out(&mut state, Some(&mut custody), &mut cleanup);
        assert_eq!(result.unwrap_err(), SignOutError::Custody(error));
        assert!(state.session.is_some());
        // Neither the cleanup nor the deletion ran.
        assert_eq!(*state.log.borrow(), ["lock"]);
    }
}

#[test]
fn no_session_is_not_signed_in() {
    let mut state = Fake {
        account: Some(account()),
        ..Fake::default()
    };
    let mut custody = Custody {
        log: Rc::clone(&state.log),
        result: Ok(()),
    };
    let mut cleanup = cleanup(&state);
    assert_eq!(
        sign_out(&mut state, Some(&mut custody), &mut cleanup).unwrap_err(),
        SignOutError::NotSignedIn
    );
    assert_eq!(*state.log.borrow(), [] as [&str; 0]);
}

#[test]
fn without_custody_the_session_is_just_deleted() {
    let mut state = Fake {
        account: Some(account()),
        session: Some(session()),
        ..Fake::default()
    };
    let mut cleanup = cleanup(&state);
    sign_out(&mut state, None::<&mut Custody>, &mut cleanup).unwrap();
    assert_eq!(*state.log.borrow(), ["forget", "delete"]);
    assert!(state.session.is_none());
    assert_eq!(state.account, Some(account()));
}

#[test]
fn a_cleanup_error_stops_with_the_session_kept() {
    for error in [StateError::Unsafe, StateError::Unreadable, StateError::Io] {
        let mut state = Fake {
            account: Some(account()),
            session: Some(session()),
            ..Fake::default()
        };
        let mut custody = Custody {
            log: Rc::clone(&state.log),
            result: Ok(()),
        };
        let mut cleanup = Cleanup {
            log: Rc::clone(&state.log),
            result: Err(error),
        };
        let result = sign_out(&mut state, Some(&mut custody), &mut cleanup);
        assert_eq!(result.unwrap_err(), SignOutError::State(error));
        assert!(state.session.is_some());
        assert_eq!(*state.log.borrow(), ["lock", "forget"]);
    }
}

struct Prompt {
    log: Log,
    result: Result<(), PromptError>,
}

impl CredentialPrompt for Prompt {
    fn email(&mut self) -> Result<String, PromptError> {
        Err(PromptError::Failed)
    }
    fn master_password(&mut self) -> Result<MasterPassword, PromptError> {
        self.log.borrow_mut().push("ask");
        self.result
            .map(|()| MasterPassword::new(b"sentinel-password".to_vec()))
    }
    fn totp_code(&mut self) -> Result<TotpCode, PromptError> {
        Err(PromptError::Failed)
    }
}

/// A keeper that records what the handover received.
struct Keeper {
    log: Log,
    result: Result<(), CustodyError>,
    seen: Option<(Vec<u8>, String, KdfParams, String)>,
}

impl KeyCustody for Keeper {
    fn unlock(
        &mut self,
        password: &MasterPassword,
        email: &Email,
        kdf: &KdfParams,
        protected_key: &ProtectedUserKey,
    ) -> Result<(), CustodyError> {
        self.log.borrow_mut().push("unlock");
        self.seen = Some((
            password.expose_bytes().to_vec(),
            email.as_str().to_owned(),
            *kdf,
            protected_key.to_wire(),
        ));
        self.result
    }
    fn lock(&mut self) -> Result<(), CustodyError> {
        Err(CustodyError::Failed)
    }
}

fn keeper(state: &Fake, result: Result<(), CustodyError>) -> Keeper {
    Keeper {
        log: Rc::clone(&state.log),
        result,
        seen: None,
    }
}

fn prompt(state: &Fake, result: Result<(), PromptError>) -> Prompt {
    Prompt {
        log: Rc::clone(&state.log),
        result,
    }
}

fn signed_in() -> Fake {
    Fake {
        account: Some(account()),
        session: Some(session()),
        ..Fake::default()
    }
}

#[test]
fn unlock_hands_over_the_prompted_password_and_the_sessions_key() {
    let state = signed_in();
    let mut keeper = keeper(&state, Ok(()));
    unlock(&state, &mut keeper, &mut prompt(&state, Ok(()))).unwrap();
    assert_eq!(*state.log.borrow(), ["ask", "unlock"]);
    let (password, email, kdf, key) = keeper.seen.unwrap();
    assert_eq!(password, b"sentinel-password");
    assert_eq!(email, "user@example.test");
    assert_eq!(kdf, KdfParams::Pbkdf2 { iterations: 1 });
    assert_eq!(key, KEY);
}

#[test]
fn unlock_not_signed_in_asks_and_calls_nothing() {
    for state in [
        Fake::default(),
        Fake {
            account: Some(account()),
            ..Fake::default()
        },
    ] {
        let mut keeper = keeper(&state, Ok(()));
        let error = unlock(&state, &mut keeper, &mut prompt(&state, Ok(()))).unwrap_err();
        assert_eq!(error, UnlockError::NotSignedIn);
        assert!(state.log.borrow().is_empty());
    }
}

#[test]
fn unlock_a_session_without_an_account_is_unreadable() {
    let state = Fake {
        session: Some(session()),
        ..Fake::default()
    };
    let mut keeper = keeper(&state, Ok(()));
    let error = unlock(&state, &mut keeper, &mut prompt(&state, Ok(()))).unwrap_err();
    assert_eq!(error, UnlockError::State(StateError::Unreadable));
    assert!(state.log.borrow().is_empty());
}

#[test]
fn unlock_state_errors_pass_through() {
    for failure in [StateError::Unsafe, StateError::Unreadable, StateError::Io] {
        let state = Fake {
            fail_load: Some(failure),
            ..Fake::default()
        };
        let mut keeper = keeper(&state, Ok(()));
        let error = unlock(&state, &mut keeper, &mut prompt(&state, Ok(()))).unwrap_err();
        assert_eq!(error, UnlockError::State(failure));
        assert!(state.log.borrow().is_empty());
    }
}

#[test]
fn unlock_prompt_errors_skip_the_handover() {
    for failure in [
        PromptError::Unavailable,
        PromptError::Cancelled,
        PromptError::TooLong,
        PromptError::Failed,
    ] {
        let state = signed_in();
        let mut keeper = keeper(&state, Ok(()));
        let error = unlock(&state, &mut keeper, &mut prompt(&state, Err(failure))).unwrap_err();
        assert_eq!(error, UnlockError::Prompt(failure));
        assert_eq!(*state.log.borrow(), ["ask"]);
    }
}

#[test]
fn unlock_custody_errors_pass_through_as_they_are() {
    for failure in [
        CustodyError::Unavailable,
        CustodyError::WrongPassword,
        CustodyError::Unsupported,
        CustodyError::Failed,
    ] {
        let state = signed_in();
        let mut keeper = keeper(&state, Err(failure));
        let error = unlock(&state, &mut keeper, &mut prompt(&state, Ok(()))).unwrap_err();
        assert_eq!(error, UnlockError::Custody(failure));
    }
}

#[test]
fn unlock_does_not_write_the_state() {
    let state = signed_in();
    let mut keeper = keeper(&state, Ok(()));
    unlock(&state, &mut keeper, &mut prompt(&state, Ok(()))).unwrap();
    assert!(!state.log.borrow().contains(&"delete"));
}
