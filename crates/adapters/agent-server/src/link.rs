//! The driver of the channel machine of one profile: it gives [`Machine`] its events, wakes it for
//! a retry, and keeps one thread that holds the connection (`crate-layout.md` section 6). The
//! thread gets its token from the profile's single flight, tells the scheduler of every change and
//! every new connection, and reports how the connection ended. A close from here shuts the socket
//! down and waits for nothing; what a connection that was closed still says is ignored.

use std::panic::{AssertUnwindSafe, catch_unwind};
use std::sync::mpsc::{Receiver, Sender, channel};
use std::sync::{Arc, Mutex, MutexGuard};

use tokio::runtime::Handle;
use tokio::sync::Notify;
use tokio::task::JoinHandle;
use tyr_identity::LocalState;
use tyr_identity_domain::AccessToken;
use tyr_ipc::NotificationState;
use tyr_vault::{
    AccessTokenSource, Closer, ConnectError, NotificationConnection, NotificationSource,
    NotificationTiming, Signal, TokenError,
};

use crate::backend::Backend;
use crate::background::{draw, now};
use crate::channel::{Effect, Event, Machine};
use crate::memory::View;
use crate::scheduler::Moment;
use crate::state::Shared;
use crate::token::SharedToken;

/// What the thread of the connection is told.
enum Command {
    Connect(u64),
    Stop,
}

struct Inner {
    machine: Machine,
    /// Ends the open connection.
    closer: Option<Closer>,
}

impl Inner {
    fn close(&mut self) {
        if let Some(close) = self.closer.take() {
            close();
        }
    }
}

/// The channel state of one profile.
pub struct Link {
    inner: Mutex<Inner>,
    changed: Notify,
    commands: Sender<Command>,
    /// Taken by the thread when the server starts.
    waiting: Mutex<Option<Receiver<Command>>>,
}

const fn state_name(state: NotificationState) -> &'static str {
    match state {
        NotificationState::Off => "off",
        NotificationState::Connecting => "connecting",
        NotificationState::Connected => "connected",
        NotificationState::Unavailable => "unavailable",
    }
}

fn guard<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    match mutex.lock() {
        Ok(guard) => guard,
        Err(poisoned) => poisoned.into_inner(),
    }
}

impl Link {
    pub fn new(timing: Option<NotificationTiming>) -> Self {
        let (commands, waiting) = channel();
        Self {
            inner: Mutex::new(Inner {
                machine: Machine::new(timing),
                closer: None,
            }),
            changed: Notify::new(),
            commands,
            waiting: Mutex::new(Some(waiting)),
        }
    }

    fn command(&self, command: Command) {
        // The thread is gone only when the server is: there is nothing left to tell.
        // arch-lint: allow(no-silent-result-drop)
        self.commands.send(command).ok();
    }

    /// Give the machine one event and carry out what comes out.
    fn handle(&self, event: Event, now: Moment) {
        let mut inner = guard(&self.inner);
        let before = inner.machine.state(true);
        let effect = inner.machine.handle(event, now);
        let after = inner.machine.state(true);
        if before != after {
            tracing::info!(state = state_name(after), "notification channel");
        }
        match effect {
            Some(Effect::Connect { attempt }) => {
                inner.close();
                self.command(Command::Connect(attempt));
            }
            Some(Effect::Close) => inner.close(),
            None => {}
        }
    }

    /// An event of the agent, after which the driver looks again at what is due.
    pub fn send(&self, event: Event, now: Moment) {
        self.handle(event, now);
        self.changed.notify_one();
    }

    fn wants(&self, attempt: u64) -> bool {
        guard(&self.inner).machine.wants(attempt)
    }

    /// The attempt connected; `false` when it is stale and has to be dropped.
    fn opened(&self, attempt: u64, closer: Closer, now: Moment) -> bool {
        let mut inner = guard(&self.inner);
        if !inner.machine.wants(attempt) {
            return false;
        }
        inner.machine.handle(Event::Opened { attempt }, now);
        inner.closer = Some(closer);
        drop(inner);
        tracing::info!(state = "connected", "notification channel");
        true
    }

    /// Close the connection and end the thread, waiting for neither.
    pub fn stop(&self) {
        guard(&self.inner).close();
        self.command(Command::Stop);
    }

    pub fn state(&self, logged_in: bool) -> NotificationState {
        guard(&self.inner).machine.state(logged_in)
    }
}

/// Start the thread of the connection and the task that wakes the machine for a retry.
pub fn spawn_channel<B: Backend>(shared: Arc<Shared<B>>) -> JoinHandle<()> {
    let taken = guard(&shared.channel.waiting).take();
    if let Some(commands) = taken {
        let worker = Arc::clone(&shared);
        let runtime = Handle::current();
        let spawned = std::thread::Builder::new()
            .name("tyr-notifications".to_owned())
            .spawn(move || run(&worker, &runtime, &commands));
        // Without the thread there is no channel; the timer goes on.
        // arch-lint: allow(no-error-swallowing)
        if let Err(error) = spawned {
            tracing::warn!(%error, "cannot start the notification thread");
        }
    }
    tokio::spawn(async move {
        let link = &shared.channel;
        loop {
            let wait = guard(&link.inner).machine.wait(now(&shared.backend));
            match wait {
                None => link.changed.notified().await,
                Some(wait) => {
                    tokio::select! {
                        () = tokio::time::sleep(wait) => {}
                        () = link.changed.notified() => {}
                    }
                }
            }
            // Not `send`: a wake changes nothing to wake for.
            link.handle(Event::Woke, now(&shared.backend));
        }
    })
}

/// The thread: one connection at a time, until it is told to stop.
fn run<B: Backend>(shared: &Arc<Shared<B>>, runtime: &Handle, commands: &Receiver<Command>) {
    // The clock of the runtime, which tests pause.
    let _clock = runtime.enter();
    while let Ok(Command::Connect(attempt)) = commands.recv() {
        // A panic would leave the channel "connecting" for ever; the panic hook has printed it.
        if catch_unwind(AssertUnwindSafe(|| hold(shared, attempt))).is_err() {
            failed(shared, attempt);
        }
    }
}

fn failed<B: Backend>(shared: &Shared<B>, attempt: u64) {
    let jitter = draw(&shared.backend);
    let event = Event::Failed {
        attempt,
        draw: jitter,
    };
    shared.channel.send(event, now(&shared.backend));
}

/// Run `tell` if the account of `epoch` is still the profile's.
fn while_current<B: Backend>(shared: &Shared<B>, epoch: u64, tell: impl FnOnce(Moment)) {
    let commit = shared.commit_lock();
    if shared.profile.stamp().epoch() == epoch {
        tell(now(&shared.backend));
    }
    drop(commit);
}

/// Why an attempt has no connection.
enum Refused {
    /// The server ended the session.
    Session,
    Unavailable,
}

impl From<TokenError> for Refused {
    fn from(error: TokenError) -> Self {
        if error == TokenError::SessionExpired {
            Self::Session
        } else {
            tracing::debug!(%error, "no access token for the channel");
            Self::Unavailable
        }
    }
}

/// Connect with the profile's token; a refused one is renewed once (section 23.8).
fn open<B: Backend, S: NotificationSource<AccessToken>>(
    shared: &Arc<Shared<B>>,
    epoch: u64,
    source: &S,
) -> Result<S::Connection, Refused> {
    let refresher = shared.backend.tokens(View::since(shared, epoch));
    let mut tokens = SharedToken::new(shared, epoch, refresher);
    // The account of `epoch` is compared before each request.
    let connect = |token: &AccessToken| {
        if shared.profile.stamp().epoch() == epoch {
            source.connect(token)
        } else {
            Err(ConnectError::Unavailable)
        }
    };
    let token = tokens.current()?;
    match connect(&token) {
        Ok(connection) => Ok(connection),
        Err(ConnectError::Unauthorized) => {
            drop(token);
            let token = tokens.renew()?;
            connect(&token).map_err(|_| Refused::Unavailable)
        }
        Err(ConnectError::Unavailable) => Err(Refused::Unavailable),
    }
}

/// One attempt, and the connection for as long as it lasts.
fn hold<B: Backend>(shared: &Arc<Shared<B>>, attempt: u64) {
    if !shared.channel.wants(attempt) {
        return;
    }
    let epoch = shared.profile.stamp().epoch();
    let account = View::held(shared).load_account();
    let Ok(Some(account)) = account else {
        failed(shared, attempt);
        return;
    };
    let source = shared.backend.notifications(&account);
    let mut connection = match open(shared, epoch, &source) {
        Ok(connection) => connection,
        Err(Refused::Unavailable) => {
            failed(shared, attempt);
            return;
        }
        Err(Refused::Session) => {
            while_current(shared, epoch, |at| {
                shared.background.session_rejected(at);
                shared.channel.send(Event::SessionRejected, at);
            });
            return;
        }
    };
    if !shared
        .channel
        .opened(attempt, connection.closer(), now(&shared.backend))
    {
        return;
    }
    // Every new connection counts as one notification: what changed before it was not announced.
    while_current(shared, epoch, |at| shared.background.notified(at));
    loop {
        match connection.next() {
            Signal::Changed => {
                while_current(shared, epoch, |at| shared.background.notified(at));
            }
            Signal::OwnChange => {}
            Signal::Dropped => break,
        }
    }
    let jitter = draw(&shared.backend);
    let event = Event::Dropped {
        attempt,
        draw: jitter,
    };
    shared.channel.send(event, now(&shared.backend));
}
