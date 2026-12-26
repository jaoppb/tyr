//! The notification channel against a scripted server that writes raw bytes: every row of
//! `bitwarden-contracts.md` section 23.8, the limits of 23.9 and the deadlines. Synthetic values
//! only (`TM-LEAK-7`).

mod support;

use std::net::{SocketAddr, TcpListener, TcpStream};
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::mpsc::{Receiver, channel};
use std::thread;
use std::time::{Duration, Instant};

use support::mock::Stream;
use support::tls::{Ca, wrap};
use tungstenite::handshake::derive_accept_key;
use tyr_api::{Deadlines, HttpNotifications};
use tyr_identity_domain::{AccessToken, CaFile, DeviceId, ServerUrl};
use tyr_vault::{ConnectError, NotificationConnection, NotificationSource, Signal};

const DEVICE: &str = "0a1b2c3d-0000-4000-8000-0123456789ab";
const LIMIT: usize = 64 * 1024;
const HANDSHAKE_RESPONSE: &[u8] = b"{}\x1e";

/// An unmasked frame of the server.
fn frame(first: u8, payload: &[u8]) -> Vec<u8> {
    let mut bytes = vec![first];
    match payload.len() {
        length @ 0..126 => bytes.push(u8::try_from(length).unwrap()),
        length @ 126..65536 => {
            bytes.push(126);
            bytes.extend(u16::try_from(length).unwrap().to_be_bytes());
        }
        length => {
            bytes.push(127);
            bytes.extend((length as u64).to_be_bytes());
        }
    }
    bytes.extend_from_slice(payload);
    bytes
}

fn binary(payload: &[u8]) -> Vec<u8> {
    frame(0x82, payload)
}

/// A framed notification of `kind` of another device.
fn notification(kind: u8) -> Vec<u8> {
    let mut body = vec![0x95, 0x01, 0x80, 0xc0, 0xae];
    body.extend_from_slice(b"ReceiveMessage");
    body.extend([0x91, 0x81, 0xa4]);
    body.extend_from_slice(b"Type");
    body.push(kind);
    let mut bytes = vec![u8::try_from(body.len()).unwrap()];
    bytes.append(&mut body);
    bytes
}

/// The head of the request, up to the blank line.
fn read_head(stream: &mut dyn Stream) -> String {
    let mut head = Vec::new();
    let mut byte = [0];
    while !head.ends_with(b"\r\n\r\n") {
        if !matches!(stream.read(&mut byte), Ok(1)) {
            break;
        }
        head.push(byte[0]);
    }
    String::from_utf8(head).unwrap()
}

/// A masked frame of the client: the opcode and the payload.
fn read_frame(stream: &mut dyn Stream) -> Option<(u8, Vec<u8>)> {
    let mut start = [0; 2];
    stream.read_exact(&mut start).ok()?;
    let length = usize::from(start[1] & 0x7f);
    assert!(length < 126, "the client sends short frames only");
    assert_eq!(start[1] & 0x80, 0x80, "a client frame is masked");
    let mut mask = [0; 4];
    stream.read_exact(&mut mask).ok()?;
    let mut payload = vec![0; length];
    stream.read_exact(&mut payload).ok()?;
    for (index, byte) in payload.iter_mut().enumerate() {
        *byte ^= mask[index % 4];
    }
    Some((start[0] & 0x0f, payload))
}

fn switching(head: &str) -> String {
    let key = head
        .lines()
        .find_map(|line| {
            let (name, value) = line.split_once(':')?;
            name.eq_ignore_ascii_case("sec-websocket-key")
                .then(|| value.trim())
        })
        .expect("a key");
    format!(
        "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\
         Sec-WebSocket-Accept: {}\r\n\r\n",
        derive_accept_key(key.as_bytes())
    )
}

/// Upgrade, take the handshake request and answer it.
fn open(stream: &mut dyn Stream) -> String {
    let head = read_head(stream);
    stream.write_all(switching(&head).as_bytes()).unwrap();
    let (opcode, request) = read_frame(stream).expect("the handshake request");
    assert_eq!(opcode, 1, "a text message");
    assert_eq!(request, b"{\"protocol\":\"messagepack\",\"version\":1}\x1e");
    stream.write_all(&binary(HANDSHAKE_RESPONSE)).unwrap();
    head
}

/// Wait until the client goes away.
fn hold(stream: &mut dyn Stream) {
    let mut sink = [0; 256];
    while matches!(stream.read(&mut sink), Ok(1..)) {}
}

type Wrap = Box<dyn Fn(TcpStream) -> Option<Box<dyn Stream>> + Send>;

/// A server that runs `script` on every connection; what the script returns arrives on the
/// channel.
fn serve<T: Send + 'static>(
    wrap: Wrap,
    script: impl Fn(&mut dyn Stream) -> T + Send + 'static,
) -> (SocketAddr, Receiver<T>) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    let (sent, received) = channel();
    thread::spawn(move || {
        for socket in listener.incoming() {
            let Some(mut stream) = socket.ok().and_then(&wrap) else {
                continue;
            };
            let value = script(stream.as_mut());
            if sent.send(value).is_err() {
                break;
            }
        }
    });
    (address, received)
}

fn plain<T: Send + 'static>(
    script: impl Fn(&mut dyn Stream) -> T + Send + 'static,
) -> (SocketAddr, Receiver<T>) {
    serve(
        Box::new(|socket| Some(Box::new(socket) as Box<dyn Stream>)),
        script,
    )
}

fn source(url: &str, ca_file: Option<CaFile>, deadlines: Deadlines) -> HttpNotifications {
    HttpNotifications::new(
        ServerUrl::parse(url).unwrap(),
        ca_file,
        DeviceId::parse(DEVICE).unwrap(),
    )
    .with_deadlines(deadlines)
}

fn loopback(address: SocketAddr) -> HttpNotifications {
    source(
        &format!("http://127.0.0.1:{}", address.port()),
        None,
        Deadlines::default(),
    )
}

fn token() -> AccessToken {
    AccessToken::new("SYNTHETIC-ACCESS".to_owned())
}

/// The signals of a connection to a server that runs `after` once the channel is open.
fn signals(after: impl Fn(&mut dyn Stream) + Send + 'static, count: usize) -> Vec<Signal> {
    let (address, _received) = plain(move |stream| {
        open(stream);
        after(stream);
        hold(stream);
    });
    let mut channel = loopback(address).connect(&token()).expect("open");
    (0..count).map(|_| channel.next()).collect()
}

fn closes(bytes: Vec<u8>) {
    assert_eq!(
        signals(move |stream| stream.write_all(&bytes).unwrap(), 1),
        [Signal::Dropped]
    );
}

#[test]
fn the_token_is_in_the_header_only_and_the_base_path_is_kept() {
    let (address, heads) = plain(|stream| open(stream));
    let url = format!("http://127.0.0.1:{}/vault", address.port());
    let _channel = source(&url, None, Deadlines::default())
        .connect(&token())
        .expect("open");
    let head = heads.recv().unwrap();
    assert!(
        head.starts_with("GET /vault/notifications/hub HTTP/1.1\r\n"),
        "{head}"
    );
    assert!(
        head.to_ascii_lowercase()
            .contains("authorization: bearer synthetic-access")
    );
    assert_eq!(head.matches("SYNTHETIC-ACCESS").count(), 1);
}

#[test]
fn notifications_arrive_and_ignored_ones_do_not() {
    let said = signals(
        |stream| {
            stream.write_all(&frame(0x81, b"text is ignored")).unwrap();
            stream.write_all(&binary(&notification(12))).unwrap();
            stream.write_all(&binary(&[1, 0xc1])).unwrap();
            stream.write_all(&binary(&notification(1))).unwrap();
            stream.write_all(&binary(&notification(11))).unwrap();
        },
        2,
    );
    assert_eq!(said, [Signal::Changed, Signal::Changed]);
}

#[test]
fn a_ping_is_answered_at_once_with_its_payload() {
    let (address, pongs) = plain(|stream| {
        open(stream);
        stream.write_all(&frame(0x89, &[2, 0x91, 6])).unwrap();
        read_frame(stream)
    });
    let mut channel = loopback(address).connect(&token()).expect("open");
    let reader = thread::spawn(move || channel.next());
    assert_eq!(
        pongs.recv_timeout(Duration::from_secs(10)).unwrap(),
        Some((10, vec![2, 0x91, 6]))
    );
    assert_eq!(reader.join().unwrap(), Signal::Dropped);
}

#[test]
fn a_401_is_unauthorized_and_every_other_answer_is_unavailable() {
    for (status, expected) in [
        ("401 Unauthorized", ConnectError::Unauthorized),
        ("200 OK", ConnectError::Unavailable),
        ("403 Forbidden", ConnectError::Unavailable),
        ("404 Not Found", ConnectError::Unavailable),
        ("429 Too Many Requests", ConnectError::Unavailable),
        ("500 Internal Server Error", ConnectError::Unavailable),
    ] {
        let (address, _received) = plain(move |stream| {
            read_head(stream);
            let answer = format!("HTTP/1.1 {status}\r\nContent-Length: 0\r\n\r\n");
            stream.write_all(answer.as_bytes()).unwrap();
        });
        let error = loopback(address).connect(&token()).err();
        assert_eq!(error, Some(expected), "{status}");
    }
}

#[test]
fn a_redirect_is_not_followed() {
    let (target, followed) = plain(|stream| read_head(stream));
    let (address, _received) = plain(move |stream| {
        read_head(stream);
        let answer = format!(
            "HTTP/1.1 302 Found\r\nLocation: http://127.0.0.1:{}/\r\nContent-Length: 0\r\n\r\n",
            target.port()
        );
        stream.write_all(answer.as_bytes()).unwrap();
    });
    assert_eq!(
        loopback(address).connect(&token()).err(),
        Some(ConnectError::Unavailable)
    );
    assert!(followed.recv_timeout(Duration::from_millis(200)).is_err());
}

#[test]
fn a_wrong_or_missing_upgrade_header_is_unavailable() {
    for (from, to) in [
        ("Upgrade: websocket\r\n", ""),
        ("Connection: Upgrade\r\n", ""),
        ("Sec-WebSocket-Accept: ", "Sec-WebSocket-Accept: x"),
    ] {
        let (address, _received) = plain(move |stream| {
            let head = read_head(stream);
            let answer = switching(&head).replace(from, to);
            stream.write_all(answer.as_bytes()).unwrap();
            hold(stream);
        });
        assert_eq!(
            loopback(address).connect(&token()).err(),
            Some(ConnectError::Unavailable),
            "{from}"
        );
    }
}

#[test]
fn an_upgrade_answer_over_the_header_limits_is_refused() {
    for extra in [
        "X-Long: ".to_owned() + &"a".repeat(70_000) + "\r\n",
        "X-Many: a\r\n".repeat(200),
    ] {
        let (address, _received) = plain(move |stream| {
            let head = read_head(stream);
            let answer = switching(&head).replace("\r\n\r\n", &format!("\r\n{extra}\r\n"));
            // The client may hang up before the whole of it is written.
            stream.write_all(answer.as_bytes()).ok();
            hold(stream);
        });
        assert_eq!(
            loopback(address).connect(&token()).err(),
            Some(ConnectError::Unavailable)
        );
    }
}

#[test]
fn the_end_of_the_connection_and_a_close_frame_drop_it() {
    let (address, ended) = plain(|stream| {
        open(stream);
    });
    let mut channel = loopback(address).connect(&token()).expect("open");
    drop(ended);
    assert_eq!(channel.next(), Signal::Dropped);
    closes(frame(0x88, &1000_u16.to_be_bytes()));
}

#[test]
fn invalid_framing_closes() {
    // A masked server frame, a reserved bit, a reserved opcode, invalid UTF-8 in text and a
    // length prefix that does not fit its message.
    closes(vec![0x82, 0x81, 0, 0, 0, 0, 0]);
    closes(vec![0xc2, 0x00]);
    closes(vec![0x83, 0x00]);
    closes(frame(0x81, &[0xff, 0xfe]));
    closes(binary(&[9, 0x90]));
}

#[test]
fn a_frame_and_a_message_of_the_limit_are_read_and_one_byte_more_closes() {
    // An ignored message of exactly `length` bytes with its three-byte prefix, then a change.
    let padded = |length: usize| {
        let body = length - 3;
        let mut bytes = vec![
            u8::try_from(body & 0x7f).unwrap() | 0x80,
            u8::try_from((body >> 7) & 0x7f).unwrap() | 0x80,
            u8::try_from(body >> 14).unwrap(),
        ];
        bytes.resize(length, 0xc0);
        bytes
    };
    for (length, expected) in [(LIMIT, Signal::Changed), (LIMIT + 1, Signal::Dropped)] {
        let whole = padded(length);
        let fragmented = {
            let (first, rest) = whole.split_at(length / 2);
            [frame(0x02, first), frame(0x80, rest)].concat()
        };
        for bytes in [binary(&whole), fragmented] {
            let said = signals(
                move |stream| {
                    stream.write_all(&bytes).ok();
                    stream.write_all(&binary(&notification(1))).ok();
                },
                1,
            );
            assert_eq!(said, [expected], "{length}");
        }
    }
}

const fn short() -> Deadlines {
    Deadlines {
        connect: Duration::from_millis(400),
        handshake: Duration::from_millis(400),
        idle: Duration::from_millis(400),
    }
}

/// Send `bytes` one at a time, slower than the deadline allows for the whole.
fn drip(stream: &mut dyn Stream, bytes: &[u8]) {
    for byte in bytes {
        thread::sleep(Duration::from_millis(100));
        if stream.write_all(&[*byte]).is_err() {
            break;
        }
    }
}

#[test]
fn a_slow_server_cannot_extend_a_deadline() {
    let answer = |address: SocketAddr| {
        let url = format!("http://127.0.0.1:{}", address.port());
        source(&url, None, short())
    };
    let (upgrade, _a) = plain(|stream| {
        let head = read_head(stream);
        drip(stream, switching(&head).as_bytes());
    });
    let (handshake, _b) = plain(|stream| {
        let head = read_head(stream);
        stream.write_all(switching(&head).as_bytes()).unwrap();
        read_frame(stream);
        drip(stream, &binary(HANDSHAKE_RESPONSE).repeat(3));
    });
    for address in [upgrade, handshake] {
        let started = Instant::now();
        assert_eq!(
            answer(address).connect(&token()).err(),
            Some(ConnectError::Unavailable)
        );
        assert!(started.elapsed() < Duration::from_secs(2));
    }

    let (idle, _c) = plain(|stream| {
        open(stream);
        drip(stream, &binary(&notification(1)).repeat(1));
    });
    let mut channel = answer(idle).connect(&token()).expect("open");
    let started = Instant::now();
    assert_eq!(channel.next(), Signal::Dropped);
    assert!(started.elapsed() < Duration::from_secs(2));
}

#[test]
fn pings_keep_a_quiet_channel_open_past_the_idle_deadline() {
    let said = {
        let (address, _received) = plain(|stream| {
            open(stream);
            for _ in 0..5 {
                thread::sleep(Duration::from_millis(150));
                stream.write_all(&frame(0x89, b"")).unwrap();
            }
            stream.write_all(&binary(&notification(1))).unwrap();
            hold(stream);
        });
        let url = format!("http://127.0.0.1:{}", address.port());
        let mut channel = source(&url, None, short()).connect(&token()).expect("open");
        channel.next()
    };
    assert_eq!(said, Signal::Changed);
}

#[test]
fn a_close_from_another_thread_wakes_the_blocked_read() {
    let (address, _received) = plain(|stream| {
        open(stream);
        hold(stream);
    });
    let mut channel = loopback(address).connect(&token()).expect("open");
    let closer = channel.closer();
    let reader = thread::spawn(move || channel.next());
    thread::sleep(Duration::from_millis(100));
    closer();
    closer();
    assert_eq!(reader.join().unwrap(), Signal::Dropped);
}

/// A TLS server with a certificate of `ca`, the count of the connections it accepted, and the
/// receiver that keeps it serving.
fn wss(ca: &Ca) -> (String, Arc<AtomicUsize>, Receiver<()>) {
    let tls = wrap(ca.server_config(&["127.0.0.1"]));
    let accepted = Arc::new(AtomicUsize::new(0));
    let count = Arc::clone(&accepted);
    let counted: Wrap = Box::new(move |socket| {
        count.fetch_add(1, Ordering::SeqCst);
        tls(socket)
    });
    let (address, served) = serve(counted, |stream| {
        // A handshake that fails verification sends nothing.
        let mut byte = [0];
        if stream.read(&mut byte).is_ok_and(|read| read == 1) {
            let mut head = String::from(char::from(byte[0]));
            head.push_str(&read_head(stream));
            stream.write_all(switching(&head).as_bytes()).unwrap();
            read_frame(stream);
            stream.write_all(&binary(HANDSHAKE_RESPONSE)).unwrap();
            hold(stream);
        }
    });
    let url = format!("https://127.0.0.1:{}", address.port());
    (url, accepted, served)
}

fn ca_file(name: &str, pem: &str) -> (PathBuf, CaFile) {
    let dir = std::env::temp_dir().join(format!("tyr-channel-{name}-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join("ca.pem");
    std::fs::write(&path, pem).unwrap();
    (dir, CaFile::new(path).unwrap())
}

#[test]
fn wss_needs_the_accounts_ca_file_for_a_private_ca() {
    let ca = Ca::new();
    let (url, accepted, _served) = wss(&ca);
    let other = Ca::new();
    let (other_dir, other_file) = ca_file("other", &other.pem());
    for file in [None, Some(other_file)] {
        assert_eq!(
            source(&url, file, Deadlines::default())
                .connect(&token())
                .err(),
            Some(ConnectError::Unavailable)
        );
    }
    let refused = accepted.load(Ordering::SeqCst);
    assert_eq!(
        refused, 3,
        "bundled; then the CA file and the bundled roots"
    );
    let (dir, file) = ca_file("right", &ca.pem());
    // Held: a dropped channel would not show a second connection.
    let _channel = source(&url, Some(file), Deadlines::default())
        .connect(&token())
        .expect("open");
    assert_eq!(
        accepted.load(Ordering::SeqCst) - refused,
        1,
        "no refused handshake"
    );
    std::fs::remove_dir_all(dir).ok();
    std::fs::remove_dir_all(other_dir).ok();
}

#[test]
fn an_unusable_ca_file_is_not_skipped_for_the_bundled_roots() {
    let ca = Ca::new();
    let (url, accepted, _served) = wss(&ca);
    let not_a_root = "-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n";
    for (name, pem, connections) in [("text", "not a pem file", 0), ("no-root", not_a_root, 1)] {
        let (dir, file) = ca_file(name, pem);
        let before = accepted.load(Ordering::SeqCst);
        assert_eq!(
            source(&url, Some(file), Deadlines::default())
                .connect(&token())
                .err(),
            Some(ConnectError::Unavailable)
        );
        // The server counts on its own thread.
        thread::sleep(Duration::from_millis(200));
        assert_eq!(
            accepted.load(Ordering::SeqCst) - before,
            connections,
            "{name}"
        );
        std::fs::remove_dir_all(dir).ok();
    }
}

#[test]
fn a_server_that_is_down_is_unavailable() {
    let address = TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap();
    assert_eq!(
        loopback(address).connect(&token()).err(),
        Some(ConnectError::Unavailable)
    );
}
