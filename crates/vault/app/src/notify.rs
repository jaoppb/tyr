//! The change signal: the port over the server's notification channel
//! (`bitwarden-contracts.md` section 23). No identifier, date or type number of a notification
//! crosses it (`TM-NET-8`).

/// Why a connection could not be had.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum ConnectError {
    /// The server refused the access token.
    #[error("the access token was refused")]
    Unauthorized,
    /// The channel cannot be used now.
    #[error("the notification channel cannot be used")]
    Unavailable,
}

/// What a connection says.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Signal {
    /// The vault changed.
    Changed,
    /// The change was a write of this agent's own device.
    OwnChange,
    /// The connection is over; nothing more comes.
    Dropped,
}

/// Where the notification channel of one account is opened. The account's device identifier is
/// given when the source is built.
pub trait NotificationSource<Token> {
    /// An open connection.
    type Connection: NotificationConnection;

    /// Connect with `token`, blocking until the channel is open or cannot be.
    ///
    /// # Errors
    ///
    /// [`ConnectError`].
    fn connect(&self, token: &Token) -> Result<Self::Connection, ConnectError>;
}

/// Ends a connection from another thread, without waiting.
pub type Closer = Box<dyn Fn() + Send + Sync>;

/// An open notification channel.
pub trait NotificationConnection {
    /// Block until the next signal. After [`Signal::Dropped`] there is none.
    fn next(&mut self) -> Signal;

    /// A handle that ends this connection, so that a blocked [`next`](Self::next) returns.
    fn closer(&self) -> Closer;
}
