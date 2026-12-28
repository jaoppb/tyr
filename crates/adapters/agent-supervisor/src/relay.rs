//! One client connection (`ipc-contract.md` section 11.1): peer check, then line by line, each
//! routed by its envelope and answered here or by the worker of its profile.
//!
//! The requests of one connection are answered in order (section 4). Of a line only its type and
//! the name of its profile are ever logged (`TM-LEAK-1`), and it is wiped once forwarded.

use std::collections::BTreeMap;
use std::io;
use std::sync::Arc;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::UnixStream;
use tokio::net::unix::{OwnedReadHalf, OwnedWriteHalf};
use tyr_ipc::{
    LineReader, PROTOCOL_VERSION, Response, Route, Step, encode_response, ends_answer, parse_route,
};
use tyr_state_dir::DEFAULT_PROFILE;

use crate::link::{Greeting, Link, Peer};
use crate::state::State;
use crate::table::{Phase, Slot};
use crate::{Launcher, answers, fanout};

/// The private connections of one client, by profile.
type Links = BTreeMap<String, Box<Link>>;

/// What follows one request.
enum Next {
    /// Answer with this and go on.
    Answer(Response),
    /// The worker's answer was written.
    Forwarded,
    /// Answer with this and close.
    Last(Response),
    /// Close: the worker of a request in flight died, or the client is gone (D10).
    Close,
}

pub async fn handle<L: Launcher>(stream: UnixStream, own_uid: u32, state: Arc<State<L>>) {
    // `TM-SOCK-3`: only the supervisor's own user.
    match stream.peer_cred() {
        Ok(cred) if cred.uid() == own_uid => {}
        Ok(_) => {
            tracing::warn!("rejected a connection from another user");
            return;
        }
        // Closing the connection is the handling.
        // arch-lint: allow(no-error-swallowing)
        Err(error) => {
            tracing::warn!(%error, "cannot read the peer credentials; closing");
            return;
        }
    }
    // A connection that ends badly only affects its peer.
    // arch-lint: allow(no-error-swallowing)
    if let Err(error) = converse(stream, &state).await {
        tracing::debug!(%error, "connection ended");
    }
}

async fn read_line(reader: &mut LineReader, socket: &mut OwnedReadHalf) -> io::Result<Step> {
    loop {
        match reader.advance() {
            Step::NeedBytes => {
                let count = socket.read(reader.spare()).await?;
                if count == 0 {
                    return Ok(Step::NeedBytes);
                }
                reader.filled(count);
            }
            step => return Ok(step),
        }
    }
}

async fn write(writer: &mut OwnedWriteHalf, response: &Response) -> io::Result<()> {
    // The supervisor's own answers are short.
    // arch-lint: allow(no-silent-result-drop)
    let line =
        encode_response(response).map_err(|_| io::Error::from(io::ErrorKind::InvalidData))?;
    writer.write_all(line.as_bytes()).await
}

async fn converse<L: Launcher>(stream: UnixStream, state: &Arc<State<L>>) -> io::Result<()> {
    let client = Peer::of(&stream);
    let (mut read_half, mut writer) = stream.into_split();
    let mut reader = LineReader::new();
    let mut links = Links::new();
    let mut greeted = false;
    loop {
        match read_line(&mut reader, &mut read_half).await? {
            Step::NeedBytes => return Ok(()),
            Step::TooLong => return write(&mut writer, &answers::too_long()).await,
            Step::Line => {}
        }
        let next = match parse_route(reader.line()) {
            Err(invalid) => Next::Answer(answers::invalid(invalid.id, invalid.message)),
            Ok(route) if route.kind == "hello" => {
                greeted = route.protocol == Some(i64::from(PROTOCOL_VERSION));
                if greeted {
                    Next::Answer(answers::hello(route.id))
                } else {
                    Next::Last(answers::hello(route.id))
                }
            }
            Ok(route) if !greeted => {
                Next::Answer(answers::invalid(Some(route.id), "send `hello` first"))
            }
            Ok(route) => {
                let request = Request {
                    route,
                    line: &mut reader,
                    links: &mut links,
                    client: &client,
                    writer: &mut writer,
                };
                request.answer(state).await?
            }
        };
        reader.finish_line();
        match next {
            Next::Answer(response) => write(&mut writer, &response).await?,
            Next::Forwarded => {}
            Next::Last(response) => return write(&mut writer, &response).await,
            Next::Close => return Ok(()),
        }
    }
}

/// One routed request of a greeted client.
struct Request<'a> {
    route: Route,
    /// Holds the line until it is forwarded.
    line: &'a mut LineReader,
    links: &'a mut Links,
    client: &'a Peer,
    writer: &'a mut OwnedWriteHalf,
}

impl Request<'_> {
    async fn answer<L: Launcher>(self, state: &Arc<State<L>>) -> io::Result<Next> {
        let id = self.route.id.clone();
        let kind = self.route.kind.as_str();
        let table = &state.table;
        if kind == "lock" && self.route.all {
            fanout::lock_all(table).await;
            return Ok(Next::Answer(answers::done(id)));
        }
        // No name is the default profile.
        // arch-lint: allow(no-silent-result-drop)
        let name = self
            .route
            .profile
            .clone()
            // arch-lint: allow(no-silent-result-drop)
            .unwrap_or_else(|| DEFAULT_PROFILE.to_owned());
        // A lock reads nothing and waits for no repair.
        if kind == "lock" {
            return Ok(Next::Answer(match table.get(&name) {
                Some(slot) => {
                    fanout::lock(slot).await;
                    answers::done(id)
                }
                None if name == DEFAULT_PROFILE => answers::done(id),
                None => answers::not_logged_in(id),
            }));
        }
        // The requests for every profile (#269).
        if kind == "profiles" || (kind == "sign-out" && self.route.all) {
            return Ok(Next::Answer(match state.defect_for(&name).await {
                Some(error) => answers::state(id, error),
                None => answers::internal(id),
            }));
        }
        if answers::needs_state(kind)
            && let Some(error) = state.defect_for(&name).await
        {
            return Ok(Next::Answer(answers::state(id, error)));
        }
        match table.get(&name) {
            Some(slot) => self.forward(&slot).await,
            None => Ok(Next::Answer(answers::absent(
                id,
                kind,
                &table.config.of(&name),
            ))),
        }
    }

    /// Send the line to the worker of `slot` and its answer back.
    async fn forward(self, slot: &Slot) -> io::Result<Next> {
        let id = self.route.id;
        if slot.refused() {
            return Ok(Next::Answer(answers::other_build(id)));
        }
        let mut status = slot.status.subscribe();
        let deaths = status.borrow_and_update().deaths;
        slot.wake();
        let kept = self
            .links
            .remove(&slot.name)
            .filter(|link| link.deaths == deaths && !link.gone());
        let mut link = if let Some(link) = kept {
            link
        } else {
            // A worker that ends or cannot start before its `hello` is answered for.
            let opened = tokio::select! {
                biased;
                opened = Link::open(&slot.path, deaths) => opened,
                _ = status.wait_for(|status| {
                    status.deaths != deaths || matches!(status.phase, Phase::Refused)
                }) => Err(io::ErrorKind::ConnectionAborted.into()),
                () = self.client.closed() => return Ok(Next::Close),
            };
            match opened {
                Ok(Greeting::Same(link)) => link,
                Ok(Greeting::OtherBuild) => {
                    slot.refuse();
                    return Ok(Next::Answer(answers::other_build(id)));
                }
                Err(_) if slot.refused() => {
                    return Ok(Next::Answer(answers::other_build(id)));
                }
                Err(error) => {
                    tracing::debug!(profile = %slot.name, %error, "no worker answers");
                    return Ok(Next::Answer(answers::internal(id)));
                }
            }
        };
        // From here the request is in flight: the death of its worker closes the client (D10).
        // Dropping the link closes the private connection, which the worker notices (8.2).
        let relayed = tokio::select! {
            biased;
            relayed = relay(&mut link, self.line, self.writer) => relayed,
            _ = status.wait_for(|status| status.deaths != deaths) => return Ok(Next::Close),
            () = self.client.closed() => return Ok(Next::Close),
        };
        match relayed {
            Ok(()) => {
                self.links.insert(slot.name.clone(), link);
                Ok(Next::Forwarded)
            }
            Err(error) => {
                tracing::debug!(profile = %slot.name, %error, "a request did not finish");
                Ok(Next::Close)
            }
        }
    }
}

/// The request line out, as it is, and the answer lines back, as they are.
async fn relay(
    link: &mut Link,
    request: &mut LineReader,
    client: &mut OwnedWriteHalf,
) -> io::Result<()> {
    link.send(request.line()).await?;
    request.finish_line();
    loop {
        link.read().await?;
        // Read before the line is wiped.
        let ends = ends_answer(link.line());
        client.write_all(link.line()).await?;
        client.write_all(b"\n").await?;
        link.wipe();
        if ends.map_err(|_| io::Error::from(io::ErrorKind::InvalidData))? {
            return Ok(());
        }
    }
}
