//! The requests that run a use case: the account ones and the sync (`ipc-contract.md` sections
//! 6.4 to 6.11). Each reads the disk or uses the network on a blocking thread, and runs to its
//! end whether or not its CLI is still there (section 8.2). Nothing of a request is logged above
//! debug, and no secret at any level (`TM-LEAK-1`, `TM-LEAK-2`).

use std::cell::Cell;
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::path::PathBuf;
use std::sync::{Arc, MutexGuard};

use tokio::task::spawn_blocking;
use tracing::{Instrument, Span};
use tyr_identity::{
    CustodyError, KeyCustody, LocalState, LockError, PasswordHasher, ServerError, SignInError,
    SignInOutcome, SignInRequest, SignOutError, StateError, StateLock, UnlockError, account_status,
    check_sign_in, sign_in, sign_out,
};
use tyr_identity_domain::{
    CaFile, Email, Kdf, KdfParams, MasterPassword, MasterPasswordHash, ProtectedUserKey, ServerUrl,
    TotpCode as IdentityCode,
};
use tyr_ipc::{
    AccountOk, ErrorBody, ErrorCode, LockState, Payload, ProfileRow, ProfilesOk, SecretBytes,
    SignIn, SignInOk, SignedOutOk, StatusOk, SyncOk, Unlock,
};
use tyr_key_bridge::SlotKeys;
use tyr_keyring_domain::LockState as DomainLockState;
use tyr_vault::{StoreError, SyncError, SyncReport};
use tyr_vault_domain::SyncTime;

use crate::backend::Backend;
use crate::background::{Ended, Requested, draw, now};
use crate::channel::Event as ChannelEvent;
use crate::connection::Peer;
use crate::current::Current;
use crate::memory::{Commit, Forget, View};
use crate::profile::{SyncAnswer, SyncReceiver, SyncSender};
use crate::scheduler::{RunId, Trigger};
use crate::state::Entry;
use crate::token::SharedToken;

/// What a use-case request answers.
pub type Reply = Result<Payload, ErrorBody>;

pub fn failed(code: ErrorCode, message: &str) -> ErrorBody {
    ErrorBody {
        code,
        message: message.to_owned(),
        detail: None,
        stamp: None,
        candidates: Box::default(),
        skipped: None,
        synced: None,
    }
}

pub fn detailed(code: ErrorCode, detail: &str, message: &str) -> ErrorBody {
    ErrorBody {
        detail: Some(detail.to_owned()),
        ..failed(code, message)
    }
}

pub fn internal() -> ErrorBody {
    failed(ErrorCode::Internal, "the request failed")
}

pub fn state_error(error: StateError) -> ErrorBody {
    match error {
        StateError::Unsafe => failed(ErrorCode::StateUnsafe, "the state is unsafe"),
        StateError::Unreadable | StateError::Io => {
            failed(ErrorCode::StateUnreadable, "the state cannot be read")
        }
    }
}

pub fn store_error(error: StoreError) -> ErrorBody {
    state_error(match error {
        StoreError::Unsafe => StateError::Unsafe,
        StoreError::Unreadable => StateError::Unreadable,
        StoreError::Io => StateError::Io,
    })
}

/// The line of an account action that failed: the code and nothing else of the error
/// (`TM-LEAK-1`). The span of the profile says whose it was.
pub fn log_failed(action: &str, code: ErrorCode) {
    tracing::warn!(code = %code.as_str(), "{action} failed");
}

pub fn busy() -> ErrorBody {
    failed(
        ErrorCode::StateBusy,
        "another sync or change of this vault is running",
    )
}

pub fn not_logged_in() -> ErrorBody {
    failed(ErrorCode::NotLoggedIn, "not signed in")
}

pub fn unreachable(detail: &str) -> ErrorBody {
    detailed(
        ErrorCode::ServerUnreachable,
        detail,
        "the server cannot be used",
    )
}

pub fn rate_limited() -> ErrorBody {
    failed(ErrorCode::RateLimited, "the server is limiting requests")
}

pub fn usage(detail: &str) -> ErrorBody {
    detailed(ErrorCode::Usage, detail, "a field was refused")
}

fn server_error(error: ServerError) -> ErrorBody {
    match error {
        ServerError::RateLimited => rate_limited(),
        ServerError::ClientVersionRefused => failed(
            ErrorCode::ClientVersionRefused,
            "the server requires a newer client",
        ),
        ServerError::Unreachable => unreachable("network"),
        ServerError::Certificate => unreachable("certificate"),
        // A `400` is read by the use case; one that reaches here has no known meaning.
        ServerError::Rejected | ServerError::NotUnderstood => unreachable("not_understood"),
    }
}

fn sign_in_error(error: SignInError) -> ErrorBody {
    match error {
        SignInError::AlreadySignedIn => {
            failed(ErrorCode::AlreadyLoggedIn, "a session exists already")
        }
        SignInError::ServerRequired => usage("server_required"),
        SignInError::EmailRequired => usage("email_required"),
        SignInError::CaFileUnusable => usage("ca_file_invalid"),
        SignInError::State(error) => state_error(error),
        SignInError::StateBusy => busy(),
        SignInError::Server(error) => server_error(error),
        SignInError::WrongPassword => failed(ErrorCode::WrongPassword, "wrong password"),
        SignInError::WrongTotpCode => failed(ErrorCode::WrongTotpCode, "wrong two-factor code"),
        SignInError::UnsupportedSecondFactor => {
            failed(ErrorCode::UnsupportedTwoFactor, "unsupported second factor")
        }
        SignInError::Custody(CustodyError::Unsupported) => failed(
            ErrorCode::Unsupported,
            "the key derivation is not supported",
        ),
        SignInError::Custody(CustodyError::WrongPassword) => {
            failed(ErrorCode::WrongPassword, "wrong password")
        }
        SignInError::Custody(_) | SignInError::KeyRejected => internal(),
    }
}

fn sync_error(error: SyncError) -> ErrorBody {
    match error {
        SyncError::NotSignedIn => not_logged_in(),
        SyncError::SessionExpired => failed(ErrorCode::SessionExpired, "the session expired"),
        SyncError::RateLimited => rate_limited(),
        SyncError::Unreachable => unreachable("network"),
        SyncError::Certificate => unreachable("certificate"),
        SyncError::Failed => failed(ErrorCode::SyncFailed, "the sync failed"),
        SyncError::State(error) => store_error(error),
    }
}

/// Run `work` on a blocking thread. It runs to its end even when nobody waits for it.
pub async fn blocking<T: Send + 'static>(
    work: impl FnOnce() -> Result<T, ErrorBody> + Send + 'static,
) -> Result<T, ErrorBody> {
    let span = Span::current();
    match spawn_blocking(move || span.in_scope(work)).await {
        Ok(result) => result,
        Err(error) => {
            tracing::warn!(%error, "a use case did not finish");
            Err(internal())
        }
    }
}

/// Load the profile when it is not loaded; a state error is the answer of the request.
pub fn loaded<B: Backend>(entry: &Entry<B>) -> Result<(), ErrorBody> {
    entry.load().map_err(state_error)
}

/// The account and whether it is signed in, and the stamp that goes with it.
pub fn account_and_stamp<B: Backend>(
    entry: &Arc<Entry<B>>,
) -> Result<(tyr_identity::AccountStatus, Option<String>), ErrorBody> {
    loaded(entry)?;
    // Held across the read, so that the stamp answers what was read.
    let stamp = entry.profile.stamp();
    let status = account_status(&View::held(entry)).map_err(state_error)?;
    let value = stamp.value().map(str::to_owned);
    drop(stamp);
    Ok((status, value))
}

/// `status`: the idle deadline first, which the slot applies with its own mutex and no blocking
/// thread (`TM-MEM-14`); then the state. It does not restart the idle timer.
pub async fn status<B: Backend>(entry: Arc<Entry<B>>) -> Reply {
    let key = entry.slot().status();
    blocking(move || {
        let (status, stamp) = account_and_stamp(&entry)?;
        let last_sync = tyr_vault::last_sync(&View::held(&entry))
            .map_err(store_error)?
            .map(SyncTime::to_rfc3339);
        Ok(Payload::Status(StatusOk {
            logged_in: status.logged_in,
            stamp,
            state: match key.state {
                DomainLockState::Locked => LockState::Locked,
                DomainLockState::Unlocked => LockState::Unlocked,
            },
            idle_timeout_secs: key.idle_timeout.as_secs(),
            last_sync,
            background_sync: entry.background.report(status.logged_in),
            notifications: entry.channel.state(status.logged_in),
        }))
    })
    .await
}

/// `account`: what `auth status` prints.
pub async fn account<B: Backend>(entry: Arc<Entry<B>>) -> Reply {
    blocking(move || {
        let (status, stamp) = account_and_stamp(&entry)?;
        let (server, email) = status.account.map_or((None, None), |account| {
            (
                Some(account.server.as_str().to_owned()),
                Some(account.email.as_str().to_owned()),
            )
        });
        Ok(Payload::Account(AccountOk {
            logged_in: status.logged_in,
            server,
            email,
            stamp,
        }))
    })
    .await
}

/// The three fields of a sign-in, parsed into the domain types.
fn request_of(sign_in: &SignIn) -> Result<SignInRequest, ErrorBody> {
    let server = sign_in
        .server
        .as_deref()
        .map(|text| ServerUrl::parse(text).map_err(|_| usage("server_invalid")))
        .transpose()?;
    let email = sign_in
        .email
        .as_deref()
        .map(|text| Email::parse(text).map_err(|_| usage("email_invalid")))
        .transpose()?;
    let ca_file = sign_in
        .ca_file
        .as_deref()
        .map(|path| CaFile::new(PathBuf::from(path)).map_err(|_| usage("ca_file_invalid")))
        .transpose()?;
    Ok(SignInRequest {
        server,
        email,
        ca_file,
    })
}

fn password_of(secret: &SecretBytes) -> MasterPassword {
    MasterPassword::new(secret.expose_bytes().to_vec())
}

fn code_of(secret: &SecretBytes) -> Result<IdentityCode, ErrorBody> {
    std::str::from_utf8(secret.expose_bytes())
        .map(|text| IdentityCode::new(text.to_owned()))
        .map_err(|_| failed(ErrorCode::InvalidRequest, "the code is not text"))
}

/// The answer of a sync. A count that does not fit a `u64` cannot happen; the largest is the safe
/// answer.
fn answer_of(report: &SyncReport) -> SyncOk {
    // A count past `u64` cannot exist.
    // arch-lint: allow(no-silent-result-drop)
    let count = |number: usize| u64::try_from(number).unwrap_or(u64::MAX);
    SyncOk {
        items: count(report.items),
        folders: count(report.folders),
        synced_at: report.synced_at.to_rfc3339(),
        skipped: u64::from(report.dropped),
        unreadable: u64::from(report.blobs),
    }
}

/// Wait for the run behind `receiver`.
async fn joined(mut receiver: SyncReceiver) -> Reply {
    // The borrow of the channel ends with this block; a sender that is gone without an answer is a
    // run that panicked.
    let answer = {
        // arch-lint: allow(no-silent-result-drop)
        let waited = receiver.wait_for(Option::is_some).await.ok();
        waited.and_then(|answer| (*answer).clone())
    };
    answer.map_or_else(|| Err(internal()), |answer| answer.map(Payload::Sync))
}

/// `sync`: join the run of the profile when one runs, otherwise start one as a task of its own,
/// so that it ends when the CLI is gone (P4 of #192). A caller that closes its connection stops
/// waiting, and a run nobody waits for any more does not start.
pub async fn sync<B: Backend>(entry: Arc<Entry<B>>, peer: &Peer) -> Reply {
    let receiver = match entry.background.sync_requested(now(entry.backend())) {
        Requested::Joined(receiver) => receiver,
        Requested::Started {
            run,
            sender,
            receiver,
        } => {
            start_run(&entry, Trigger::Command, run, sender);
            receiver
        }
    };
    tokio::select! {
        reply = joined(receiver) => reply,
        () = peer.closed() => Err(internal()),
    }
}

/// A run as its task holds it: one that is dropped before it ended is not joined any more.
struct Registered<B: Backend> {
    entry: Arc<Entry<B>>,
    run: RunId,
    ended: bool,
}

impl<B: Backend> Drop for Registered<B> {
    fn drop(&mut self) {
        if !self.ended {
            let at = now(self.entry.backend());
            self.entry.background.abandoned(self.run, at);
        }
    }
}

/// Run `run` as a task of its own, which waits for its turn and answers those that wait for it.
/// A run that was joined keeps the trigger it was started with.
pub fn start_run<B: Backend>(
    entry: &Arc<Entry<B>>,
    trigger: Trigger,
    run: RunId,
    sender: SyncSender,
) {
    let registered = Registered {
        entry: Arc::clone(entry),
        run,
        ended: false,
    };
    let run = queued_run(registered, trigger, sender).instrument(entry.span());
    drop(tokio::spawn(run));
}

/// One run: its turn in the queue, within the bound, then the sync on a blocking thread.
#[allow(
    clippy::significant_drop_tightening,
    reason = "the turn is held until the run has ended"
)]
async fn queued_run<B: Backend>(
    mut registered: Registered<B>,
    trigger: Trigger,
    sender: SyncSender,
) {
    let entry = Arc::clone(&registered.entry);
    // A profile in the error mode is loaded again first: loading it moves the epoch, and the run
    // starts under the epoch that results.
    let worker = Arc::clone(&entry);
    // arch-lint: allow(no-error-swallowing)
    if let Err(body) = blocking(move || loaded(&worker)).await {
        // The run records and answers the state's error.
        tracing::debug!(code = ?body.code, "the state cannot be used");
    }
    let epoch = entry.profile.stamp().epoch();
    let turn = tokio::time::timeout(
        entry.backend().queue_wait(),
        Arc::clone(&entry.profile.queue).lock_owned(),
    )
    .await;
    let answer = match turn {
        Err(_) => Err(busy()),
        // Only the entry of the profile holds a receiver: the callers are gone, and a sync that
        // nobody started is not one of them.
        Ok(_) if trigger == Trigger::Command && sender.receiver_count() <= 1 => Err(busy()),
        Ok(turn) => {
            let worker = Arc::clone(&entry);
            let span = Span::current();
            let run = spawn_blocking(move || {
                let _span = span.entered();
                let _turn = turn;
                // A run that panics is a failed run: the timer must not be left with nothing
                // due. The panic hook has printed it; its payload is not read.
                match catch_unwind(AssertUnwindSafe(|| run_sync(&worker, epoch))) {
                    Ok(answer) => answer,
                    Err(_payload) => Err(internal()),
                }
            });
            match run.await {
                Ok(answer) => answer,
                Err(error) => {
                    tracing::warn!(%error, "a sync did not finish");
                    Err(internal())
                }
            }
        }
    };
    // The scheduler logs the failed runs of the timer, except those it takes for no run at all;
    // one of them that a request joined is a failed sync for that request.
    if let Err(body) = &answer
        && (trigger != Trigger::Timer
            || (matches!(body.code, ErrorCode::NotLoggedIn | ErrorCode::StateBusy)
                && sender.receiver_count() > 1))
    {
        log_failed("sync", body.code);
    }
    report(
        &entry,
        epoch,
        trigger,
        Some(registered.run),
        &answer,
        || {
            // Nobody may be left to hear it.
            // arch-lint: allow(no-silent-result-drop)
            sender.send(Some(answer.clone())).ok();
        },
    );
    // Only now: a panic up to here leaves the run abandoned, not in flight for ever.
    registered.ended = true;
}

/// Tell the scheduler how a sync ended, and then `answer` it. A sync of an account that is gone
/// says nothing about the schedule: the background state was reset already.
pub fn report<B: Backend>(
    entry: &Entry<B>,
    epoch: u64,
    trigger: Trigger,
    run: Option<RunId>,
    answer: &SyncAnswer,
    respond: impl FnOnce(),
) {
    let jitter = draw(entry.backend());
    let at = now(entry.backend());
    let commit = entry.commit_lock();
    let ended = Ended {
        run,
        trigger,
        answer: (entry.profile.stamp().epoch() == epoch).then_some(answer),
    };
    let current = ended.answer.is_some();
    entry.background.ended(&ended, at, jitter, respond);
    // A rejected sync closes the channel.
    if current && entry.background.stopped() {
        entry.channel.send(ChannelEvent::SessionRejected, at);
    }
    drop(commit);
}

/// One sync of the account of `epoch`, in the turn the caller has. An account that is gone, at
/// any point of it, is `not_logged_in`: nothing more was sent and nothing was stored.
pub fn run_sync<B: Backend>(entry: &Arc<Entry<B>>, epoch: u64) -> SyncAnswer {
    loaded(entry)?;
    let mut view = View::since(entry, epoch);
    let (Some(account), Some(session)) = (
        view.load_account().map_err(state_error)?,
        view.load_session().map_err(state_error)?,
    ) else {
        return Err(not_logged_in());
    };
    let backend = entry.backend();
    let current = Current::new(entry, epoch);
    let refresher = backend.tokens(View::since(entry, epoch));
    let mut tokens = current.guard(SharedToken::new(entry, epoch, refresher));
    let mut server = current.guard(backend.vault_server(&account));
    let result = tyr_vault::sync(
        &mut tokens,
        &mut server,
        &backend.key_check(&session),
        &backend.reader(),
        &mut view,
        &backend.clock(),
    );
    if current.signed_out() {
        return Err(not_logged_in());
    }
    result.map(|report| answer_of(&report)).map_err(|error| {
        tracing::debug!(%error, "sync failed");
        sync_error(error)
    })
}

/// The limit of 8 profiles, as the table knows it. A use case asks, and reaches no other profile.
pub struct Limit {
    /// The sign-in would create a ninth profile.
    pub full: bool,
    /// Step 3 of the commit: admit the profile; `false` when 8 exist already.
    pub admit: Box<dyn Fn() -> bool + Send>,
}

/// `sign-in`: the check, or the sign-in with its first sync (`ipc-contract.md` section 6.7).
pub async fn sign_in_request<B: Backend>(
    entry: Arc<Entry<B>>,
    request: Box<SignIn>,
    limit: Limit,
) -> Reply {
    let worker = Arc::clone(&entry);
    let signed_in = blocking(move || run_sign_in(&worker, &request, &limit)).await;
    entry.rearm();
    let stamp = match signed_in? {
        Committed::Answer(payload) => return Ok(payload),
        Committed::SignedIn { stamp } => stamp,
    };
    // A run that started before this commit is another session's: this one takes its place, and
    // asks for a turn like any sync.
    let Requested::Started {
        run,
        sender,
        receiver,
    } = entry.background.login_started(now(entry.backend()))
    else {
        return Err(internal());
    };
    start_run(&entry, Trigger::Login, run, sender);
    // After the first sync was asked for, so that it is not taken for the channel's.
    entry
        .channel
        .send(ChannelEvent::SessionReady, now(entry.backend()));
    let (sync, sync_error) = match joined(receiver).await {
        Ok(Payload::Sync(sync)) => (Some(sync), None),
        Ok(_) => return Err(internal()),
        Err(error) => (None, Some(Box::new(error))),
    };
    Ok(Payload::SignIn(Box::new(SignInOk::SignedIn {
        stamp,
        sync,
        sync_error,
    })))
}

/// What the commit of a sign-in ended with.
enum Committed {
    /// An answer as it is: the check, or a second factor asked for.
    Answer(Payload),
    SignedIn {
        stamp: String,
    },
}

#[allow(
    clippy::significant_drop_tightening,
    reason = "the guard of the commit lock is held until the epoch moved"
)]
fn run_sign_in<B: Backend>(
    entry: &Arc<Entry<B>>,
    request: &SignIn,
    limit: &Limit,
) -> Result<Committed, ErrorBody> {
    let parsed = request_of(request)?;
    loaded(entry)?;
    // A profile that does not exist has no session, so the order of the contract holds.
    if limit.full {
        return Err(usage(TOO_MANY));
    }
    let backend = entry.backend();
    let mut state = View::held(entry);
    let mut server = backend.server();
    let Some(password) = request.password.as_ref() else {
        check_sign_in(parsed, &state, &server).map_err(sign_in_error)?;
        return Ok(Committed::Answer(Payload::Empty));
    };
    let password = password_of(password);
    let code = request.totp_code.as_ref().map(code_of).transpose()?;
    let mut keys = ProfileKeys(Arc::clone(entry));
    let admitting = Admitting {
        entry,
        admit: &limit.admit,
        refused: Cell::new(false),
    };
    let outcome = sign_in(
        parsed,
        &password,
        code.as_ref(),
        &mut state,
        &mut server,
        &mut keys,
        &mut backend.devices(),
        &admitting,
    )
    .map_err(|error| {
        tracing::debug!(%error, "sign-in failed");
        if admitting.refused.get() {
            return usage(TOO_MANY);
        }
        if matches!(error, SignInError::State(_)) {
            entry.profile.stamp().end();
            entry
                .channel
                .send(ChannelEvent::SessionEnded, now(entry.backend()));
        }
        sign_in_error(error)
    })?;
    drop(password);
    let SignInOutcome::SignedIn(signed_in) = outcome else {
        return Ok(Committed::Answer(Payload::SignIn(Box::new(
            SignInOk::TwoFactorRequired,
        ))));
    };
    // The guard of the commit lock is held until the epoch moved.
    let tyr_identity::SignedIn {
        guard,
        access_token,
        ..
    } = signed_in;
    let bytes = backend.random_bytes().map_err(|_| internal())?;
    entry.session_ended();
    let mut held = entry.profile.stamp();
    let stamp = held.draw(bytes);
    held.hold(&access_token);
    drop(held);
    drop(guard);
    tracing::info!("signed in");
    Ok(Committed::SignedIn { stamp })
}

const TOO_MANY: &str = "too_many_profiles";

/// The commit lock of a sign-in, with the admission of a new profile taken under it (6.5).
struct Admitting<'a, B> {
    entry: &'a Entry<B>,
    admit: &'a (dyn Fn() -> bool + Send),
    refused: Cell<bool>,
}

impl<'a, B: Backend> StateLock for Admitting<'a, B> {
    type Guard = MutexGuard<'a, ()>;

    fn acquire(&self) -> Result<Self::Guard, LockError> {
        let guard = self.entry.commit_lock();
        if !(self.admit)() {
            self.refused.set(true);
            return Err(LockError::Busy);
        }
        // A new profile has its directories from its admission on (6.5, step 3).
        if !self.entry.is_known() {
            self.entry.backend().create_profile(self.entry.name())?;
        }
        Ok(guard)
    }
}

/// The key custody of a sign-in: the slot is looked up at each use, since the admission gives the
/// profile its slot after the derivation.
struct ProfileKeys<B>(Arc<Entry<B>>);

impl<B: Backend> ProfileKeys<B> {
    fn keys(&self) -> SlotKeys {
        SlotKeys::new(self.0.slot(), Arc::clone(&self.0.agent.turn))
    }
}

impl<B: Backend> PasswordHasher for ProfileKeys<B> {
    fn password_hash(
        &mut self,
        password: &MasterPassword,
        email: &Email,
        kdf: &Kdf,
    ) -> Result<MasterPasswordHash, CustodyError> {
        self.keys().password_hash(password, email, kdf)
    }
}

impl<B: Backend> KeyCustody for ProfileKeys<B> {
    type Derived = <SlotKeys as KeyCustody>::Derived;

    fn derive(
        &mut self,
        password: &MasterPassword,
        email: &Email,
        kdf: &KdfParams,
        protected_key: &ProtectedUserKey,
    ) -> Result<Self::Derived, CustodyError> {
        self.keys().derive(password, email, kdf, protected_key)
    }

    fn install(&mut self, key: Self::Derived) -> Result<(), CustodyError> {
        // A key only goes into a slot of the block, which is the memory that was protected.
        if !self.0.has_slot() {
            return Err(CustodyError::Failed);
        }
        self.keys().install(key)
    }

    fn lock(&mut self) -> Result<(), CustodyError> {
        self.keys().lock()
    }
}

fn unlock_error(error: UnlockError) -> ErrorBody {
    match error {
        UnlockError::NotSignedIn => not_logged_in(),
        UnlockError::State(error) => state_error(error),
        UnlockError::StateBusy => busy(),
        UnlockError::AccountChanged => account_changed(),
        UnlockError::Custody(CustodyError::WrongPassword) => {
            failed(ErrorCode::WrongPassword, "wrong master password")
        }
        UnlockError::Custody(CustodyError::Unsupported) => failed(
            ErrorCode::Unsupported,
            "the key derivation is not supported",
        ),
        UnlockError::Custody(CustodyError::Unavailable | CustodyError::Failed) => internal(),
    }
}

pub fn account_changed() -> ErrorBody {
    detailed(
        ErrorCode::NotLoggedIn,
        "account_changed",
        "the account changed",
    )
}

/// `unlock` (`ipc-contract.md` section 6.9): the stamp before anything, and again under the commit
/// lock, so that a password typed for one account never unlocks another. No session is
/// `not_logged_in`, and a stale or missing stamp the same with a detail. It never waits behind a
/// sync or a write.
pub async fn unlock_request<B: Backend>(entry: Arc<Entry<B>>, request: Unlock) -> Reply {
    let rearm = Arc::clone(&entry);
    let reply = blocking(move || {
        let (status, current) = account_and_stamp(&entry)?;
        if !status.logged_in {
            return Err(not_logged_in());
        }
        let stamp = request
            .stamp
            .filter(|stamp| current.as_deref() == Some(stamp));
        let Some(stamp) = stamp else {
            return Err(account_changed());
        };
        let password = password_of(&request.password);
        // The request, password included, is dropped (and wiped) here (`TM-MEM-12`).
        drop(request.password);
        let mut keys = ProfileKeys(Arc::clone(&entry));
        let still_current = || entry.profile.stamp().value() == Some(stamp.as_str());
        tyr_identity::unlock(
            &View::held(&entry),
            &mut keys,
            &password,
            &still_current,
            &Commit(&entry),
        )
        .map_err(|error| {
            tracing::debug!(%error, "unlock failed");
            unlock_error(error)
        })?;
        Ok(Payload::Empty)
    })
    .await;
    rearm.rearm();
    match &reply {
        Ok(_) => tracing::info!("unlocked"),
        Err(body) => log_failed("unlock", body.code),
    }
    reply
}

/// `sign-out`: the key first, then under the commit lock the epoch, the cache and the session. It
/// waits for no request to the server.
pub async fn sign_out_request<B: Backend>(entry: Arc<Entry<B>>) -> Reply {
    let rearm = Arc::clone(&entry);
    let reply = blocking(move || {
        sign_out_profile(&entry)?;
        Ok(Payload::Empty)
    })
    .await;
    rearm.rearm();
    if let Err(body) = &reply {
        log_failed("sign-out", body.code);
    }
    reply
}

/// Sign one profile out, on the thread of the caller.
pub fn sign_out_profile<B: Backend>(entry: &Arc<Entry<B>>) -> Result<(), ErrorBody> {
    loaded(entry)?;
    let mut state = View::held(entry);
    let mut cleanup = Forget(View::held(entry));
    let mut keys = SlotKeys::new(entry.slot(), Arc::clone(&entry.agent.turn));
    let mut ended = false;
    let outcome = sign_out(
        &mut state,
        Some(&mut keys),
        &mut cleanup,
        &Commit(entry),
        || {
            entry.profile.stamp().end();
            entry.session_ended();
            ended = true;
        },
    );
    if outcome.is_ok() {
        tracing::info!("signed out");
    }
    outcome.map_err(|error| {
        // Half done: the disk may still hold the session, so the state is read again, as at
        // start, and its background work goes on.
        if ended {
            entry.unload();
            // The sign-out's own error is the answer; a state that cannot be read now is
            // reported by the next request.
            // arch-lint: allow(no-error-swallowing)
            if let Err(load) = entry.load() {
                tracing::debug!(%load, "the state cannot be used");
            }
        }
        tracing::debug!(%error, "sign-out failed");
        match error {
            SignOutError::NotSignedIn => not_logged_in(),
            SignOutError::State(StateError::Io) | SignOutError::Custody(_) => internal(),
            SignOutError::State(error) => state_error(error),
            SignOutError::StateBusy => busy(),
        }
    })
}

/// `sign-out` with `all`, once every key was dropped: every profile that has a session, in the
/// order of the names, each under its own commit lock. A failure does not stop the others. A
/// profile that cannot be used, or the defect `above` them, is answered with its state error, so
/// that a success means no profile the agent holds has a token on disk.
pub async fn sign_out_all<B: Backend>(
    entries: Vec<Arc<Entry<B>>>,
    above: Option<StateError>,
) -> Reply {
    blocking(move || {
        let mut signed_out = 0_u64;
        let mut failures: Vec<ErrorBody> = above.map(state_error).into_iter().collect();
        // A defect above the profiles is no profile's: its line names none.
        if let Some(body) = failures.first() {
            log_failed("sign-out", body.code);
        }
        for entry in entries {
            entry.span().in_scope(|| match sign_out_profile(&entry) {
                Ok(()) => signed_out += 1,
                Err(body) if body.code == ErrorCode::NotLoggedIn => {}
                Err(body) => {
                    log_failed("sign-out", body.code);
                    failures.push(body);
                }
            });
            entry.rearm();
        }
        // A state error first: it is what says that a token may be left.
        // None of them is a state error: the first is the answer.
        // arch-lint: allow(no-silent-result-drop)
        let worst = failures
            .iter()
            .position(|body| {
                matches!(
                    body.code,
                    ErrorCode::StateUnsafe | ErrorCode::StateUnreadable
                )
            })
            // arch-lint: allow(no-silent-result-drop)
            .unwrap_or_default();
        if !failures.is_empty() {
            return Err(failures.swap_remove(worst));
        }
        if signed_out == 0 {
            return Err(not_logged_in());
        }
        Ok(Payload::SignedOut(SignedOutOk { signed_out }))
    })
    .await
}

/// The row of a profile; `None` when it has no account any more.
fn row<B: Backend>(entry: &Arc<Entry<B>>) -> Result<Option<ProfileRow>, ErrorBody> {
    let mut row = ProfileRow {
        profile: entry.name().to_owned(),
        logged_in: None,
        server: None,
        email: None,
        state: None,
        sync_failure: None,
        sync_stopped: None,
        notifications: None,
        error: None,
    };
    let status =
        loaded(entry).and_then(|()| account_status(&View::held(entry)).map_err(state_error));
    match status {
        Ok(status) => {
            let Some(account) = status.account else {
                return Ok(None);
            };
            row.logged_in = Some(status.logged_in);
            row.server = Some(account.server.as_str().to_owned());
            row.email = Some(account.email.as_str().to_owned());
            row.state = Some(match entry.slot().status().state {
                DomainLockState::Locked => LockState::Locked,
                DomainLockState::Unlocked => LockState::Unlocked,
            });
            if status.logged_in {
                let (failure, stopped) = entry.background.health();
                row.sync_failure = failure;
                row.sync_stopped = Some(stopped);
                row.notifications = Some(entry.channel.state(true));
            }
        }
        Err(body)
            if matches!(
                body.code,
                ErrorCode::StateUnsafe | ErrorCode::StateUnreadable
            ) =>
        {
            row.error = Some(body.code);
        }
        Err(body) => return Err(body),
    }
    Ok(Some(row))
}

/// `profiles` (`ipc-contract.md` section 6.6): every profile that exists, by name. A defect above
/// them is the answer, since the list cannot be complete; the defect of one is its row.
pub async fn profiles<B: Backend>(entries: Vec<Arc<Entry<B>>>, above: Option<StateError>) -> Reply {
    blocking(move || {
        if let Some(error) = above {
            return Err(state_error(error));
        }
        let mut rows = Vec::new();
        for entry in entries {
            if let Some(row) = entry.span().in_scope(|| row(&entry))? {
                rows.push(row);
            }
        }
        Ok(Payload::Profiles(ProfilesOk {
            last: true,
            profiles: rows,
        }))
    })
    .await
}
