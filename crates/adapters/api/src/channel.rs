//! The notification channel of a Vaultwarden server (`bitwarden-contracts.md` section 23): a
//! WebSocket over the same TLS rules as every request (`TM-NET-1` to `TM-NET-6`), with the
//! `SignalR` hub protocol in its `MessagePack` form.
//!
//! The access token goes in the `Authorization` header only, no redirect is followed and no proxy
//! variable is read. Every deadline is absolute, so that a server which sends one byte at a time
//! cannot extend it. Nothing a server sends is logged but the type number of a notification.

mod decode;

use std::io::{self, Read, Write};
use std::net::{Shutdown, TcpStream, ToSocketAddrs};
use std::sync::Arc;
use std::time::{Duration, Instant};

use rustls::pki_types::{CertificateDer, ServerName};
use rustls::{ClientConfig, ClientConnection, RootCertStore, StreamOwned};
use tungstenite::client::{IntoClientRequest, client_with_config};
use tungstenite::http::{HeaderValue, Uri, header};
use tungstenite::protocol::WebSocketConfig;
use tungstenite::{HandshakeError, Message, WebSocket};
use tyr_identity_domain::{AccessToken, CaFile, DeviceId, ServerUrl};
use tyr_vault::{Closer, ConnectError, NotificationConnection, NotificationSource, Signal};
use zeroize::Zeroizing;

use crate::client::read_ca_file;

/// The largest WebSocket frame and message read (section 23.9).
const MAX_MESSAGE: usize = 64 * 1024;

/// The buffer a connection reads into.
const READ_BUFFER: usize = 4 * 1024;

/// The handshake request of the hub protocol, with its record separator.
const HANDSHAKE: &str = "{\"protocol\":\"messagepack\",\"version\":1}\u{1e}";

/// The whole handshake response.
const HANDSHAKE_RESPONSE: &[u8] = b"{}\x1e";

/// The absolute deadlines of a connection (`TM-NET-7`).
#[derive(Debug, Clone, Copy)]
pub struct Deadlines {
    /// To connect and receive the upgrade answer.
    pub connect: Duration,
    /// To receive the handshake response.
    pub handshake: Duration,
    /// The longest wait for the next complete frame.
    pub idle: Duration,
}

impl Default for Deadlines {
    fn default() -> Self {
        Self {
            connect: Duration::from_secs(30),
            handshake: Duration::from_secs(30),
            idle: Duration::from_secs(45),
        }
    }
}

/// The channel of one account.
#[derive(Debug, Clone)]
pub struct HttpNotifications {
    server: ServerUrl,
    ca_file: Option<CaFile>,
    device: DeviceId,
    deadlines: Deadlines,
}

impl HttpNotifications {
    /// The channel of `server` for the device `device`, trusting `ca_file` in addition to the
    /// bundled roots (`TM-NET-4`).
    #[must_use]
    pub fn new(server: ServerUrl, ca_file: Option<CaFile>, device: DeviceId) -> Self {
        Self {
            server,
            ca_file,
            device,
            deadlines: Deadlines::default(),
        }
    }

    /// The same channel with other deadlines, so that a test can show them without waiting that
    /// long.
    #[must_use]
    pub const fn with_deadlines(mut self, deadlines: Deadlines) -> Self {
        self.deadlines = deadlines;
        self
    }
}

/// A TCP stream whose reads and writes end at a fixed instant.
struct Deadline {
    tcp: TcpStream,
    until: Instant,
}

impl Deadline {
    /// The time left, or a time-out error.
    fn remaining(&self) -> io::Result<Duration> {
        let left = self.until.saturating_duration_since(Instant::now());
        if left.is_zero() {
            Err(io::ErrorKind::TimedOut.into())
        } else {
            Ok(left)
        }
    }
}

/// A socket time-out is `WouldBlock` on Linux, which the handshake would take for "try again".
fn timed_out(error: io::Error) -> io::Error {
    if error.kind() == io::ErrorKind::WouldBlock {
        io::ErrorKind::TimedOut.into()
    } else {
        error
    }
}

impl Read for Deadline {
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        self.tcp.set_read_timeout(Some(self.remaining()?))?;
        self.tcp.read(buffer).map_err(timed_out)
    }
}

impl Write for Deadline {
    fn write(&mut self, buffer: &[u8]) -> io::Result<usize> {
        self.tcp.set_write_timeout(Some(self.remaining()?))?;
        self.tcp.write(buffer).map_err(timed_out)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.tcp.flush()
    }
}

/// The stream of a connection: plain on loopback, TLS otherwise.
enum Stream {
    Plain(Deadline),
    Tls(Box<StreamOwned<ClientConnection, Deadline>>),
}

impl Stream {
    fn deadline(&mut self) -> &mut Deadline {
        match self {
            Self::Plain(stream) => stream,
            Self::Tls(stream) => &mut stream.sock,
        }
    }
}

impl Read for Stream {
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        match self {
            Self::Plain(stream) => stream.read(buffer),
            Self::Tls(stream) => stream.read(buffer),
        }
    }
}

impl Write for Stream {
    fn write(&mut self, buffer: &[u8]) -> io::Result<usize> {
        match self {
            Self::Plain(stream) => stream.write(buffer),
            Self::Tls(stream) => stream.write(buffer),
        }
    }

    fn flush(&mut self) -> io::Result<()> {
        match self {
            Self::Plain(stream) => stream.flush(),
            Self::Tls(stream) => stream.flush(),
        }
    }
}

/// An open channel.
pub struct Channel {
    socket: WebSocket<Stream>,
    closing: Arc<TcpStream>,
    device: DeviceId,
    idle: Duration,
}

impl std::fmt::Debug for Channel {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Channel").finish_non_exhaustive()
    }
}

/// Why one attempt failed.
enum Attempt {
    /// The certificate was not accepted: the other roots may accept it.
    Certificate,
    Failed(ConnectError),
}

/// Any failure that is not about the certificate or the token.
fn unavailable<E>(_: E) -> Attempt {
    Attempt::Failed(ConnectError::Unavailable)
}

/// Where the server is, and the hub's URL.
struct Target {
    uri: Uri,
    host: String,
    port: u16,
    tls: bool,
}

fn target(server: &ServerUrl) -> Option<Target> {
    let text = server.as_str();
    let (tls, rest) = match text.strip_prefix("https://") {
        Some(rest) => (true, rest),
        None => (false, text.strip_prefix("http://")?),
    };
    let scheme = if tls { "wss" } else { "ws" };
    // A URL that does not parse cannot be connected to.
    let Ok(uri) = format!("{scheme}://{rest}/notifications/hub").parse::<Uri>() else {
        return None;
    };
    let host = uri.host()?.trim_matches(['[', ']']).to_owned();
    let port = match uri.port_u16() {
        Some(port) => port,
        None if tls => 443,
        None => 80,
    };
    Some(Target {
        uri,
        host,
        port,
        tls,
    })
}

/// The roots of one attempt: the bundled ones, or only those of the CA file.
fn roots(ca: Option<&[CertificateDer<'static>]>) -> Option<RootCertStore> {
    let mut store = RootCertStore::empty();
    match ca {
        None => store.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned()),
        Some(certificates) => {
            for certificate in certificates {
                // A certificate that is no root makes the file unusable.
                if store.add(certificate.clone()).is_err() {
                    return None;
                }
            }
        }
    }
    Some(store)
}

fn tcp(host: &str, port: u16, until: Instant) -> Result<TcpStream, Attempt> {
    // The resolver's own time-out is not bounded here: `std` offers none, and nothing waits for
    // this thread.
    let addresses = (host, port).to_socket_addrs().map_err(unavailable)?;
    for address in addresses {
        let left = until.saturating_duration_since(Instant::now());
        if left.is_zero() {
            break;
        }
        match TcpStream::connect_timeout(&address, left) {
            Ok(stream) => return Ok(stream),
            // The next address may answer.
            // arch-lint: allow(no-error-swallowing)
            Err(error) => tracing::debug!(%error, "an address did not answer"),
        }
    }
    Err(Attempt::Failed(ConnectError::Unavailable))
}

/// The TLS handshake, run to its end before anything is sent over it.
fn tls(
    mut socket: Deadline,
    host: &str,
    ca: Option<&[CertificateDer<'static>]>,
) -> Result<Stream, Attempt> {
    let roots = roots(ca).ok_or(Attempt::Failed(ConnectError::Unavailable))?;
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let config = ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(unavailable)?
        .with_root_certificates(roots)
        .with_no_client_auth();
    let name = ServerName::try_from(host.to_owned()).map_err(unavailable)?;
    let mut connection = ClientConnection::new(Arc::new(config), name).map_err(unavailable)?;
    while connection.is_handshaking() {
        connection.complete_io(&mut socket).map_err(|error| {
            if error
                .get_ref()
                .is_some_and(<dyn std::error::Error + Send + Sync>::is::<rustls::Error>)
            {
                Attempt::Certificate
            } else {
                Attempt::Failed(ConnectError::Unavailable)
            }
        })?;
    }
    Ok(Stream::Tls(Box::new(StreamOwned::new(connection, socket))))
}

/// The upgrade request: the access token in the header and nowhere else.
fn upgrade_request(
    uri: Uri,
    token: &AccessToken,
) -> Result<tungstenite::handshake::client::Request, Attempt> {
    let mut request = uri.into_client_request().map_err(unavailable)?;
    let mut bearer = Zeroizing::new(String::with_capacity(
        "Bearer ".len() + token.expose_str().len(),
    ));
    bearer.push_str("Bearer ");
    bearer.push_str(token.expose_str());
    let mut value = HeaderValue::from_str(&bearer).map_err(unavailable)?;
    value.set_sensitive(true);
    request.headers_mut().insert(header::AUTHORIZATION, value);
    Ok(request)
}

fn refusal<S>(error: &HandshakeError<S>) -> Attempt
where
    S: tungstenite::handshake::HandshakeRole,
{
    let unauthorized = matches!(
        error,
        HandshakeError::Failure(tungstenite::Error::Http(response))
            if response.status().as_u16() == 401
    );
    Attempt::Failed(if unauthorized {
        ConnectError::Unauthorized
    } else {
        ConnectError::Unavailable
    })
}

/// The handshake of the hub protocol. A notification that arrives before its response says
/// nothing new: every connection is followed by a sync.
fn hub_handshake(socket: &mut WebSocket<Stream>) -> Result<(), Attempt> {
    socket.send(Message::text(HANDSHAKE)).map_err(unavailable)?;
    loop {
        match socket.read().map_err(unavailable)? {
            Message::Binary(bytes) if bytes.as_ref() == HANDSHAKE_RESPONSE => return Ok(()),
            Message::Ping(_) => socket.flush().map_err(unavailable)?,
            Message::Close(_) => return Err(Attempt::Failed(ConnectError::Unavailable)),
            _ => {}
        }
    }
}

impl HttpNotifications {
    fn attempt(
        &self,
        token: &AccessToken,
        ca: Option<&[CertificateDer<'static>]>,
    ) -> Result<Channel, Attempt> {
        let target = target(&self.server).ok_or(Attempt::Failed(ConnectError::Unavailable))?;
        let until = Instant::now() + self.deadlines.connect;
        let stream = tcp(&target.host, target.port, until)?;
        let closing = Arc::new(stream.try_clone().map_err(unavailable)?);
        let socket = Deadline { tcp: stream, until };
        let stream = if target.tls {
            tls(socket, &target.host, ca)?
        } else {
            Stream::Plain(socket)
        };
        let config = WebSocketConfig::default()
            .read_buffer_size(READ_BUFFER)
            .write_buffer_size(0)
            .max_frame_size(Some(MAX_MESSAGE))
            .max_message_size(Some(MAX_MESSAGE));
        let request = upgrade_request(target.uri, token)?;
        let (mut socket, _) =
            client_with_config(request, stream, Some(config)).map_err(|error| refusal(&error))?;
        socket.get_mut().deadline().until = Instant::now() + self.deadlines.handshake;
        hub_handshake(&mut socket)?;
        Ok(Channel {
            socket,
            closing,
            device: self.device.clone(),
            idle: self.deadlines.idle,
        })
    }
}

impl NotificationSource<AccessToken> for HttpNotifications {
    type Connection = Channel;

    /// The CA file of the account first, the bundled roots only after a certificate failure; an
    /// unusable CA file is not skipped (`bitwarden-contracts.md` section 8.1).
    fn connect(&self, token: &AccessToken) -> Result<Channel, ConnectError> {
        let failed = |attempt| match attempt {
            Attempt::Certificate => ConnectError::Unavailable,
            Attempt::Failed(error) => error,
        };
        if let Some(file) = &self.ca_file {
            let certificates: Vec<_> = read_ca_file(file.as_path())
                .map_err(|_| ConnectError::Unavailable)?
                .iter()
                .map(|certificate| CertificateDer::from(certificate.der().to_vec()))
                .collect();
            match self.attempt(token, Some(&certificates)) {
                Err(Attempt::Certificate) => {}
                first => return first.map_err(failed),
            }
        }
        self.attempt(token, None).map_err(failed)
    }
}

impl NotificationConnection for Channel {
    fn next(&mut self) -> Signal {
        self.socket.get_mut().deadline().until = Instant::now() + self.idle;
        loop {
            let message = match self.socket.read() {
                Ok(message) => message,
                Err(error) => {
                    // The text of an error may repeat what the server sent: only its kind.
                    tracing::debug!(kind = kind_of(&error), "the channel ended");
                    return Signal::Dropped;
                }
            };
            // A complete frame: the server is there.
            self.socket.get_mut().deadline().until = Instant::now() + self.idle;
            match message {
                Message::Binary(bytes) => match decode::read(&bytes, self.device.as_str()) {
                    decode::Outcome::Changed => return Signal::Changed,
                    decode::Outcome::OwnChange => return Signal::OwnChange,
                    decode::Outcome::Close => return Signal::Dropped,
                    decode::Outcome::Nothing => {}
                },
                // The pong that was queued goes out at once.
                Message::Ping(_) => {
                    if self.socket.flush().is_err() {
                        return Signal::Dropped;
                    }
                }
                Message::Close(_) => {
                    // The reply to the close is best effort: the connection is over either way.
                    // arch-lint: allow(no-error-swallowing)
                    if let Err(error) = self.socket.flush() {
                        tracing::debug!(kind = kind_of(&error), "close not answered");
                    }
                    return Signal::Dropped;
                }
                Message::Text(_) | Message::Pong(_) | Message::Frame(_) => {}
            }
        }
    }

    fn closer(&self) -> Closer {
        let socket = Arc::clone(&self.closing);
        Box::new(move || {
            // A socket that is closed already needs nothing.
            // arch-lint: allow(no-error-swallowing)
            if let Err(error) = socket.shutdown(Shutdown::Both) {
                tracing::debug!(%error, "the socket was closed already");
            }
        })
    }
}

const fn kind_of(error: &tungstenite::Error) -> &'static str {
    match error {
        tungstenite::Error::ConnectionClosed | tungstenite::Error::AlreadyClosed => "closed",
        tungstenite::Error::Io(_) => "io",
        tungstenite::Error::Capacity(_) => "over_limit",
        tungstenite::Error::Protocol(_) | tungstenite::Error::Utf8(_) => "protocol",
        _ => "other",
    }
}
