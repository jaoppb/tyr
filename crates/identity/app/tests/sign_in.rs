//! `sign_in` and `refresh_session` against fakes of every port. Synthetic values only
//! (`TM-LEAK-7`).

use std::cell::{Cell, RefCell};
use std::collections::VecDeque;
use std::path::PathBuf;
use std::rc::Rc;

use tyr_identity::{
    CustodyError, DeviceIds, Endpoint, GrantOutcome, KeyCustody, LocalState, LockError,
    PasswordHasher, RefreshError, ServerAccess, ServerError, SignInError, SignInOutcome,
    SignInRequest, StateError, StateLock, check_sign_in, refresh_session, sign_in,
};
use tyr_identity_domain::{
    AccessToken, Account, CaFile, DeviceId, Email, Kdf, KdfParams, MasterPassword,
    MasterPasswordHash, ProtectedUserKey, RefreshToken, ServerUrl, Session, TotpCode,
};

const KEY: &str = "2.AAAAAAAAAAAAAAAAAAAAAA==|AAAAAAAAAAAAAAAAAAAAAA==|AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=";
const PBKDF2: KdfParams = KdfParams::Pbkdf2 {
    iterations: 600_000,
};

type Log = Rc<RefCell<Vec<String>>>;

fn note(log: &Log, entry: &str) {
    log.borrow_mut().push(entry.to_owned());
}

fn server_url(text: &str) -> ServerUrl {
    ServerUrl::parse(text).unwrap()
}

fn email(text: &str) -> Email {
    Email::parse(text).unwrap()
}

fn device(text: &str) -> DeviceId {
    DeviceId::parse(text).unwrap()
}

const STORED_DEVICE: &str = "0a1b2c3d-0000-4000-8000-0123456789ab";
const NEW_DEVICE: &str = "ffffffff-0000-4000-8000-0123456789ab";

fn stored_account() -> Account {
    Account {
        server: server_url("https://stored.example.test"),
        email: email("stored@example.test"),
        device_id: device(STORED_DEVICE),
        ca_file: Some(CaFile::new(PathBuf::from("/stored/ca.pem")).unwrap()),
    }
}

struct State {
    account: Option<Account>,
    session: Option<Session>,
    log: Log,
    fail_save_session: bool,
    saved_accounts: Vec<Account>,
    /// Set by the lock when it is taken.
    locked: Rc<Cell<bool>>,
    /// Another login finished while this one waited for the lock.
    login_while_waiting: bool,
}

struct Lock {
    log: Log,
    locked: Rc<Cell<bool>>,
    busy: bool,
}

impl StateLock for Lock {
    type Guard = ();
    fn acquire(&self) -> Result<(), LockError> {
        note(&self.log, "acquire");
        if self.busy {
            return Err(LockError::Busy);
        }
        self.locked.set(true);
        Ok(())
    }
}

impl State {
    fn new(log: &Log) -> Self {
        Self {
            account: None,
            session: None,
            log: Rc::clone(log),
            fail_save_session: false,
            saved_accounts: Vec::new(),
            locked: Rc::default(),
            login_while_waiting: false,
        }
    }
}

fn copy_session(session: &Session) -> Session {
    Session {
        refresh_token: RefreshToken::new(session.refresh_token.expose_str().to_owned()),
        kdf: session.kdf,
        protected_key: session.protected_key.clone(),
    }
}

impl LocalState for State {
    fn load_account(&self) -> Result<Option<Account>, StateError> {
        if self.locked.get() && self.login_while_waiting {
            return Ok(Some(stored_account()));
        }
        Ok(self.account.clone())
    }
    fn load_session(&self) -> Result<Option<Session>, StateError> {
        if self.locked.get() && self.login_while_waiting {
            return Ok(Some(Session {
                refresh_token: RefreshToken::new("first-login".to_owned()),
                kdf: PBKDF2,
                protected_key: KEY.parse().unwrap(),
            }));
        }
        Ok(self.session.as_ref().map(copy_session))
    }
    fn save_account(&mut self, account: &Account) -> Result<(), StateError> {
        note(&self.log, "save_account");
        self.saved_accounts.push(account.clone());
        self.account = Some(account.clone());
        Ok(())
    }
    fn save_session(&mut self, session: &Session) -> Result<(), StateError> {
        note(&self.log, "save_session");
        if self.fail_save_session {
            return Err(StateError::Io);
        }
        self.session = Some(copy_session(session));
        Ok(())
    }
    fn delete_session(&mut self) -> Result<(), StateError> {
        self.session = None;
        Ok(())
    }
}

#[derive(Default)]
struct Calls {
    endpoints: Vec<(String, Option<PathBuf>)>,
    emails: Vec<String>,
    devices: Vec<String>,
    codes: Vec<Option<String>>,
    hashes: Vec<String>,
}

struct Server {
    log: Log,
    kdf: Result<Kdf, ServerError>,
    grants: VecDeque<Result<GrantOutcome, ServerError>>,
    refresh: Result<(&'static str, &'static str), ServerError>,
    calls: Rc<RefCell<Calls>>,
    ca_file_usable: bool,
}

impl Server {
    fn new(log: &Log) -> Self {
        Self {
            log: Rc::clone(log),
            kdf: Ok(Kdf::Known(PBKDF2)),
            grants: VecDeque::new(),
            refresh: Ok(("access-2", "refresh-2")),
            calls: Rc::default(),
            ca_file_usable: true,
        }
    }

    fn record(&self, endpoint: &Endpoint<'_>) {
        self.calls.borrow_mut().endpoints.push((
            endpoint.server.as_str().to_owned(),
            endpoint.ca_file.map(|ca| ca.as_path().to_owned()),
        ));
    }
}

fn signed_in() -> GrantOutcome {
    GrantOutcome::SignedIn {
        access_token: AccessToken::new("access-1".to_owned()),
        refresh_token: RefreshToken::new("refresh-1".to_owned()),
        protected_key: KEY.parse().unwrap(),
    }
}

impl ServerAccess for Server {
    fn ca_file_usable(&self, _: &CaFile) -> bool {
        note(&self.log, "ca_file");
        self.ca_file_usable
    }

    fn prelogin(&mut self, endpoint: &Endpoint<'_>, email: &Email) -> Result<Kdf, ServerError> {
        note(&self.log, "prelogin");
        self.record(endpoint);
        self.calls
            .borrow_mut()
            .emails
            .push(email.as_str().to_owned());
        self.kdf
    }

    fn password_grant(
        &mut self,
        endpoint: &Endpoint<'_>,
        _: &Email,
        hash: &MasterPasswordHash,
        device: &DeviceId,
        code: Option<&TotpCode>,
    ) -> Result<GrantOutcome, ServerError> {
        note(&self.log, "grant");
        self.record(endpoint);
        let mut calls = self.calls.borrow_mut();
        calls.devices.push(device.as_str().to_owned());
        calls.hashes.push(hash.expose_str().to_owned());
        calls
            .codes
            .push(code.map(|code| code.expose_str().to_owned()));
        drop(calls);
        self.grants.pop_front().expect("a scripted grant")
    }

    fn refresh(
        &mut self,
        endpoint: &Endpoint<'_>,
        token: &RefreshToken,
    ) -> Result<(AccessToken, RefreshToken), ServerError> {
        note(&self.log, &format!("refresh:{}", token.expose_str()));
        self.record(endpoint);
        self.refresh.map(|(access, refresh)| {
            (
                AccessToken::new(access.to_owned()),
                RefreshToken::new(refresh.to_owned()),
            )
        })
    }
}

struct Agent {
    log: Log,
    hash: Result<&'static str, CustodyError>,
    unlock: Result<(), CustodyError>,
}

impl Agent {
    fn new(log: &Log) -> Self {
        Self {
            log: Rc::clone(log),
            hash: Ok("hash-1"),
            unlock: Ok(()),
        }
    }
}

impl PasswordHasher for Agent {
    fn password_hash(
        &mut self,
        password: &MasterPassword,
        _: &Email,
        _: &Kdf,
    ) -> Result<MasterPasswordHash, CustodyError> {
        assert_eq!(password.expose_bytes(), b"synthetic-password");
        note(&self.log, "hash");
        self.hash
            .map(|hash| MasterPasswordHash::new(hash.to_owned()))
    }
}

impl KeyCustody for Agent {
    type Derived = ();

    fn derive(
        &mut self,
        _: &MasterPassword,
        _: &Email,
        kdf: &KdfParams,
        _: &ProtectedUserKey,
    ) -> Result<(), CustodyError> {
        assert_eq!(*kdf, PBKDF2);
        self.unlock
    }

    fn install(&mut self, (): ()) -> Result<(), CustodyError> {
        note(&self.log, "unlock");
        Ok(())
    }

    fn lock(&mut self) -> Result<(), CustodyError> {
        note(&self.log, "lock");
        Ok(())
    }
}

struct Devices(Log, u32);

impl DeviceIds for Devices {
    fn generate(&mut self) -> Result<DeviceId, StateError> {
        note(&self.0, "generate");
        self.1 += 1;
        Ok(device(NEW_DEVICE))
    }
}

struct World {
    log: Log,
    state: State,
    server: Server,
    agent: Agent,
    code: Option<&'static str>,
    ca_file_usable: bool,
    devices: Devices,
    lock: Lock,
}

impl World {
    fn new() -> Self {
        let log = Log::default();
        let state = State::new(&log);
        let state_locked = Rc::clone(&state.locked);
        Self {
            state,
            server: Server::new(&log),
            agent: Agent::new(&log),
            code: Some("123456"),
            ca_file_usable: true,
            devices: Devices(Rc::clone(&log), 0),
            lock: Lock {
                log: Rc::clone(&log),
                locked: Rc::clone(&state_locked),
                busy: false,
            },
            log,
        }
    }

    fn outcome(&mut self, request: SignInRequest) -> Result<SignInOutcome<()>, SignInError> {
        self.server.ca_file_usable = self.ca_file_usable;
        let code = self.code.map(|code| TotpCode::new(code.to_owned()));
        sign_in(
            request,
            &MasterPassword::new(b"synthetic-password".to_vec()),
            code.as_ref(),
            &mut self.state,
            &mut self.server,
            &mut self.agent,
            &mut self.devices,
            &self.lock,
        )
    }

    fn run(&mut self, request: SignInRequest) -> Result<tyr_identity::SignedIn<()>, SignInError> {
        match self.outcome(request)? {
            SignInOutcome::SignedIn(signed_in) => Ok(signed_in),
            SignInOutcome::SecondFactorRequired => panic!("a code was wanted"),
        }
    }

    fn check(&mut self, request: SignInRequest) -> Result<(), SignInError> {
        self.server.ca_file_usable = self.ca_file_usable;
        check_sign_in(request, &self.state, &self.server)
    }

    fn log(&self) -> Vec<String> {
        self.log.borrow().clone()
    }
}

fn first_login() -> SignInRequest {
    SignInRequest {
        server: Some(server_url("https://new.example.test")),
        email: Some(email("new@example.test")),
        ca_file: None,
    }
}

fn nothing_written(world: &World) {
    assert!(world.state.session.is_none());
    assert_eq!(world.state.saved_accounts, []);
}

#[test]
fn the_steps_run_in_order_and_nothing_is_written_before_the_unlock() {
    let mut world = World::new();
    world.server.grants.push_back(Ok(signed_in()));
    let done = world.run(first_login()).unwrap();
    assert_eq!(done.email.as_str(), "new@example.test");
    assert_eq!(done.access_token.expose_str(), "access-1");
    assert_eq!(
        world.log(),
        [
            "prelogin",
            "hash",
            "generate",
            "grant",
            "acquire",
            "unlock",
            "save_account",
            "save_session"
        ]
    );
    let session = world.state.session.as_ref().unwrap();
    assert_eq!(session.refresh_token.expose_str(), "refresh-1");
    assert_eq!(session.kdf, PBKDF2);
    let account = world.state.account.as_ref().unwrap();
    assert_eq!(account.server.as_str(), "https://new.example.test");
    assert_eq!(account.device_id.as_str(), NEW_DEVICE);
    assert_eq!(world.server.calls.borrow().hashes, ["hash-1"]);
}

#[test]
fn a_session_that_exists_is_already_signed_in() {
    let mut world = World::new();
    world.state.account = Some(stored_account());
    world.state.session = Some(Session {
        refresh_token: RefreshToken::new("x".to_owned()),
        kdf: PBKDF2,
        protected_key: KEY.parse().unwrap(),
    });
    assert_eq!(
        world.run(first_login()).unwrap_err(),
        SignInError::AlreadySignedIn
    );
    assert_eq!(world.log(), [] as [String; 0]);
}

#[test]
fn a_first_login_without_a_server_needs_one() {
    let mut world = World::new();
    let request = SignInRequest {
        server: None,
        ..first_login()
    };
    assert_eq!(world.run(request).unwrap_err(), SignInError::ServerRequired);
    assert_eq!(world.log(), [] as [String; 0]);
}

#[test]
fn the_stored_server_email_ca_file_and_device_are_reused() {
    let mut world = World::new();
    world.state.account = Some(stored_account());
    world.server.grants.push_back(Ok(signed_in()));
    world.run(SignInRequest::default()).unwrap();
    let calls = world.server.calls.borrow();
    assert_eq!(calls.emails, ["stored@example.test"]);
    assert_eq!(
        calls.endpoints[0],
        (
            "https://stored.example.test".to_owned(),
            Some(PathBuf::from("/stored/ca.pem"))
        )
    );
    assert_eq!(calls.devices, [STORED_DEVICE]);
    drop(calls);
    assert!(!world.log().contains(&"generate".to_owned()));
    assert!(!world.log().contains(&"ask_email".to_owned()));
}

#[test]
fn a_named_server_does_not_inherit_the_stored_ca_file() {
    let mut world = World::new();
    world.state.account = Some(stored_account());
    world.server.grants.push_back(Ok(signed_in()));
    let request = SignInRequest {
        server: Some(server_url("https://other.example.test")),
        ..SignInRequest::default()
    };
    world.run(request).unwrap();
    assert!(world.server.calls.borrow().endpoints[0].1.is_none());
    assert!(world.state.account.as_ref().unwrap().ca_file.is_none());
}

#[test]
fn a_ca_file_flag_replaces_the_stored_one_without_a_server() {
    let mut world = World::new();
    world.state.account = Some(stored_account());
    world.server.grants.push_back(Ok(signed_in()));
    let request = SignInRequest {
        ca_file: Some(CaFile::new(PathBuf::from("/new/ca.pem")).unwrap()),
        ..SignInRequest::default()
    };
    world.run(request).unwrap();
    assert_eq!(
        world.server.calls.borrow().endpoints[0].1,
        Some(PathBuf::from("/new/ca.pem"))
    );
}

#[test]
fn a_first_login_without_an_email_needs_one() {
    let mut world = World::new();
    let request = SignInRequest {
        email: None,
        ..first_login()
    };
    assert_eq!(world.run(request).unwrap_err(), SignInError::EmailRequired);
    assert_eq!(world.log(), [] as [String; 0]);
    nothing_written(&world);
}

#[test]
fn the_check_refuses_what_needs_no_password_and_contacts_nothing() {
    let mut world = World::new();
    world.check(first_login()).unwrap();
    assert_eq!(world.log(), [] as [String; 0]);

    let request = SignInRequest {
        server: None,
        ..first_login()
    };
    assert_eq!(
        world.check(request).unwrap_err(),
        SignInError::ServerRequired
    );
    let request = SignInRequest {
        email: None,
        ..first_login()
    };
    assert_eq!(
        world.check(request).unwrap_err(),
        SignInError::EmailRequired
    );

    let ca_file = SignInRequest {
        ca_file: Some(CaFile::new(PathBuf::from("/new/ca.pem")).unwrap()),
        ..first_login()
    };
    world.ca_file_usable = false;
    assert_eq!(
        world.check(ca_file).unwrap_err(),
        SignInError::CaFileUnusable
    );
    assert_eq!(world.log(), ["ca_file"]);

    world.state.account = Some(stored_account());
    world.state.session = Some(Session {
        refresh_token: RefreshToken::new("refresh-0".to_owned()),
        kdf: PBKDF2,
        protected_key: KEY.parse().unwrap(),
    });
    assert_eq!(
        world.check(first_login()).unwrap_err(),
        SignInError::AlreadySignedIn
    );
    assert_eq!(world.log(), ["ca_file"]);
}

#[test]
fn a_second_factor_with_no_code_is_asked_for_and_writes_nothing() {
    let mut world = World::new();
    world.code = None;
    world
        .server
        .grants
        .push_back(Ok(GrantOutcome::SecondFactorRequired {
            totp_offered: true,
        }));
    assert!(matches!(
        world.outcome(first_login()),
        Ok(SignInOutcome::SecondFactorRequired)
    ));
    nothing_written(&world);
    assert!(!world.log().contains(&"unlock".to_owned()));
    assert!(!world.log().contains(&"acquire".to_owned()));
}

#[test]
fn an_account_that_wants_no_second_factor_ignores_the_code() {
    let mut world = World::new();
    world.server.grants.push_back(Ok(signed_in()));
    world.run(first_login()).unwrap();
    assert_eq!(world.server.calls.borrow().codes, [None]);
}

#[test]
fn the_totp_round_repeats_the_grant_with_the_code_and_the_same_device() {
    let mut world = World::new();
    world
        .server
        .grants
        .push_back(Ok(GrantOutcome::SecondFactorRequired {
            totp_offered: true,
        }));
    world.server.grants.push_back(Ok(signed_in()));
    world.run(first_login()).unwrap();
    let calls = world.server.calls.borrow();
    assert_eq!(calls.codes, [None, Some("123456".to_owned())]);
    assert_eq!(calls.devices, [NEW_DEVICE, NEW_DEVICE]);
    drop(calls);
    assert_eq!(world.log().iter().filter(|e| *e == "generate").count(), 1);
}

#[test]
fn a_second_factor_without_totp_is_unsupported_and_asks_for_no_code() {
    let mut world = World::new();
    world
        .server
        .grants
        .push_back(Ok(GrantOutcome::SecondFactorRequired {
            totp_offered: false,
        }));
    assert_eq!(
        world.run(first_login()).unwrap_err(),
        SignInError::UnsupportedSecondFactor
    );
    assert_eq!(world.server.calls.borrow().codes.len(), 1);
    nothing_written(&world);
}

#[test]
fn a_rejected_first_grant_is_a_wrong_password_and_a_rejected_second_a_wrong_code() {
    let mut world = World::new();
    world.server.grants.push_back(Err(ServerError::Rejected));
    assert_eq!(
        world.run(first_login()).unwrap_err(),
        SignInError::WrongPassword
    );
    nothing_written(&world);

    let mut world = World::new();
    world
        .server
        .grants
        .push_back(Ok(GrantOutcome::SecondFactorRequired {
            totp_offered: true,
        }));
    world.server.grants.push_back(Err(ServerError::Rejected));
    assert_eq!(
        world.run(first_login()).unwrap_err(),
        SignInError::WrongTotpCode
    );
    nothing_written(&world);

    let mut world = World::new();
    world
        .server
        .grants
        .push_back(Ok(GrantOutcome::SecondFactorRequired {
            totp_offered: true,
        }));
    world
        .server
        .grants
        .push_back(Ok(GrantOutcome::SecondFactorRequired {
            totp_offered: true,
        }));
    assert_eq!(
        world.run(first_login()).unwrap_err(),
        SignInError::WrongTotpCode
    );
    assert_eq!(
        world.server.calls.borrow().codes.len(),
        2,
        "one attempt, no retry"
    );
    nothing_written(&world);
}

#[test]
fn server_failures_pass_through_at_each_call_and_leave_the_state_alone() {
    for error in [
        ServerError::RateLimited,
        ServerError::Unreachable,
        ServerError::Certificate,
        ServerError::NotUnderstood,
        ServerError::ClientVersionRefused,
    ] {
        let mut world = World::new();
        world.server.kdf = Err(error);
        assert_eq!(
            world.run(first_login()).unwrap_err(),
            SignInError::Server(error)
        );
        nothing_written(&world);

        let mut world = World::new();
        world.server.grants.push_back(Err(error));
        assert_eq!(
            world.run(first_login()).unwrap_err(),
            SignInError::Server(error)
        );
        nothing_written(&world);
        assert!(!world.log().contains(&"unlock".to_owned()));
    }
}

#[test]
fn an_unknown_kdf_fails_at_the_hash_before_any_grant() {
    let mut world = World::new();
    world.server.kdf = Ok(Kdf::Unknown);
    world.agent.hash = Err(CustodyError::Unsupported);
    assert_eq!(
        world.run(first_login()).unwrap_err(),
        SignInError::Custody(CustodyError::Unsupported)
    );
    assert_eq!(world.log(), ["prelogin", "hash"]);
}

#[test]
fn a_key_that_does_not_verify_is_key_rejected_and_nothing_is_written() {
    let mut world = World::new();
    world.server.grants.push_back(Ok(signed_in()));
    world.agent.unlock = Err(CustodyError::WrongPassword);
    assert_eq!(
        world.run(first_login()).unwrap_err(),
        SignInError::KeyRejected
    );
    nothing_written(&world);

    for error in [
        CustodyError::Unavailable,
        CustodyError::Unsupported,
        CustodyError::Failed,
    ] {
        let mut world = World::new();
        world.server.grants.push_back(Ok(signed_in()));
        world.agent.unlock = Err(error);
        assert_eq!(
            world.run(first_login()).unwrap_err(),
            SignInError::Custody(error)
        );
        nothing_written(&world);
    }
}

#[test]
fn a_hash_failure_stops_before_the_grant() {
    let mut world = World::new();
    world.agent.hash = Err(CustodyError::Unavailable);
    assert_eq!(
        world.run(first_login()).unwrap_err(),
        SignInError::Custody(CustodyError::Unavailable)
    );
    assert!(!world.log().contains(&"grant".to_owned()));
}

#[test]
fn a_failed_session_write_locks_the_agent() {
    let mut world = World::new();
    world.server.grants.push_back(Ok(signed_in()));
    world.state.fail_save_session = true;
    assert_eq!(
        world.run(first_login()).unwrap_err(),
        SignInError::State(StateError::Io)
    );
    assert_eq!(world.log().last().unwrap(), "lock");
    assert!(world.state.session.is_none());
}

fn logged_in_world() -> World {
    let mut world = World::new();
    world.state.account = Some(stored_account());
    world.state.session = Some(Session {
        refresh_token: RefreshToken::new("refresh-0".to_owned()),
        kdf: PBKDF2,
        protected_key: KEY.parse().unwrap(),
    });
    world
}

#[test]
fn a_refresh_replaces_the_token_and_keeps_the_kdf_and_key() {
    let mut world = logged_in_world();
    let access = refresh_session(&mut world.state, &mut world.server).unwrap();
    assert_eq!(access.expose_str(), "access-2");
    assert_eq!(world.log(), ["refresh:refresh-0", "save_session"]);
    let session = world.state.session.as_ref().unwrap();
    assert_eq!(session.refresh_token.expose_str(), "refresh-2");
    assert_eq!(session.kdf, PBKDF2);
    assert_eq!(session.protected_key.to_wire(), KEY);
    assert_eq!(
        world.server.calls.borrow().endpoints[0].1,
        Some(PathBuf::from("/stored/ca.pem"))
    );
}

#[test]
fn a_rejected_refresh_expires_the_session_but_keeps_the_file() {
    let mut world = logged_in_world();
    world.server.refresh = Err(ServerError::Rejected);
    assert_eq!(
        refresh_session(&mut world.state, &mut world.server).unwrap_err(),
        RefreshError::SessionExpired
    );
    assert_eq!(
        world
            .state
            .session
            .as_ref()
            .unwrap()
            .refresh_token
            .expose_str(),
        "refresh-0"
    );
    world.server.refresh = Err(ServerError::Unreachable);
    assert_eq!(
        refresh_session(&mut world.state, &mut world.server).unwrap_err(),
        RefreshError::Server(ServerError::Unreachable)
    );
}

#[test]
fn refreshing_without_a_session_is_not_signed_in() {
    let mut world = World::new();
    assert_eq!(
        refresh_session(&mut world.state, &mut world.server).unwrap_err(),
        RefreshError::NotSignedIn
    );
    world.state.account = Some(stored_account());
    assert_eq!(
        refresh_session(&mut world.state, &mut world.server).unwrap_err(),
        RefreshError::NotSignedIn
    );
    assert_eq!(world.log(), [] as [String; 0]);
}

#[test]
fn a_busy_lock_gives_nothing_to_the_agent_and_writes_nothing() {
    let mut world = World::new();
    world.server.grants.push_back(Ok(signed_in()));
    world.lock.busy = true;
    assert_eq!(
        world.run(first_login()).unwrap_err(),
        SignInError::StateBusy
    );
    nothing_written(&world);
    assert_eq!(world.log().last().unwrap(), "acquire");
    assert!(!world.log().contains(&"unlock".to_owned()));
}

#[test]
fn a_login_that_waited_behind_another_is_already_signed_in() {
    let mut world = World::new();
    world.server.grants.push_back(Ok(signed_in()));
    world.state.login_while_waiting = true;
    assert_eq!(
        world.run(first_login()).unwrap_err(),
        SignInError::AlreadySignedIn
    );
    assert!(!world.log().contains(&"unlock".to_owned()));
    assert_eq!(world.state.saved_accounts, []);
}

#[test]
fn the_lock_is_taken_after_the_grant() {
    let mut world = World::new();
    world.server.grants.push_back(Ok(signed_in()));
    world.run(first_login()).unwrap();
    let log = world.log();
    let at = |name: &str| log.iter().position(|e| e == name).unwrap();
    assert!(at("grant") < at("acquire"));
    assert!(at("acquire") < at("unlock"));
}
