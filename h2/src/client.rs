//! The client connection.
//!
//! One [`Driver`] task owns the transport and every piece of HTTP/2 state: streams, windows and
//! both HPACK tables, so nothing is shared behind a lock. Any number of [`Client`] clones, on
//! any threads, hand it requests over a channel; each response comes back on its own channel,
//! and each body streams through another. A process keeps every core busy by running many
//! connections, one driver task each.

mod conn;
mod driver;

#[cfg(test)]
mod tests;

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use bytes::{Bytes, BytesMut};
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::sync::{mpsc, oneshot};

pub use driver::Driver;

use crate::frame::StreamId;
use crate::{Error, Field, H2Spec};

/// Field names no HTTP/2 message may carry (RFC 9113 section 8.2.2).
const CONNECTION_SPECIFIC: [&[u8]; 5] = [
    b"connection",
    b"keep-alive",
    b"proxy-connection",
    b"transfer-encoding",
    b"upgrade",
];

/// Starts an HTTP/2 client connection over `io`, a transport that already negotiated `h2`.
///
/// Nothing moves until the returned [`Driver`] is spawned. Its first write is the preface,
/// then SETTINGS, the connection `WINDOW_UPDATE` and the PRIORITY frames exactly as `spec`
/// lists them, then the HEADERS of any request already sent.
pub fn connect<T: AsyncRead + AsyncWrite + Unpin>(io: T, spec: &H2Spec) -> (Client, Driver<T>) {
    let (commands, receiver) = mpsc::unbounded_channel();
    let open = Arc::new(AtomicBool::new(true));
    let conn = conn::Conn::new(spec, commands.downgrade(), Arc::clone(&open));
    (Client { commands, open }, Driver::new(io, conn, receiver))
}

/// A handle to one connection. Clone it freely and share it across threads.
#[derive(Clone, Debug)]
pub struct Client {
    commands: mpsc::UnboundedSender<Command>,
    open: Arc<AtomicBool>,
}

impl Client {
    /// Sends `request` and waits for the response head; the body then streams through
    /// [`Response::body`]. Requests beyond the peer's concurrency limit wait in a queue until a
    /// stream closes. Dropping the future before the head arrives cancels the request: a
    /// queued one leaves the queue, and an open stream is reset with CANCEL.
    ///
    /// # Errors
    ///
    /// [`Error::InvalidRequest`] before anything is sent, [`Error::Refused`] when the
    /// connection takes no new streams, and otherwise whatever ended the stream or connection.
    pub async fn send(&self, request: Request) -> Result<Response, Error> {
        request.validate()?;
        let (respond, response) = oneshot::channel();
        let open = Box::new(Open { request, respond });
        let sent = self.commands.send(Command::Open(open));
        sent.map_err(|_| Error::Refused)?;
        let mut waiting = Waiting(Some(&self.commands));
        let answer = response.await;
        waiting.0 = None;
        answer.map_err(|_| Error::Closed)?
    }

    /// Whether the connection still takes new requests: false once the peer sent GOAWAY, the
    /// connection failed, stream ids ran out or the driver stopped.
    #[must_use]
    pub fn is_open(&self) -> bool {
        self.open.load(Ordering::Relaxed) && !self.commands.is_closed()
    }
}

/// Tells the driver when a caller stops waiting for its response head.
struct Waiting<'a>(Option<&'a mpsc::UnboundedSender<Command>>);

impl Drop for Waiting<'_> {
    fn drop(&mut self) {
        if let Some(commands) = self.0 {
            commands.send(Command::Cancelled).ok();
        }
    }
}

enum Command {
    Open(Box<Open>),
    Release(StreamId, usize),
    Dropped(StreamId, mpsc::UnboundedReceiver<BodyEvent>),
    Cancelled,
}

struct Open {
    request: Request,
    respond: Responder,
}

type Responder = oneshot::Sender<Result<Response, Error>>;

/// A request: the values of the four pseudo-headers, the header fields in the exact order
/// they go out, and a body. The persona's [`PseudoOrder`](crate::PseudoOrder) places the
/// pseudo-headers. CONNECT, which omits `:scheme` and `:path`, is not supported.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Request {
    /// `:method`.
    pub method: Bytes,
    /// `:scheme`.
    pub scheme: Bytes,
    /// `:authority`.
    pub authority: Bytes,
    /// `:path`.
    pub path: Bytes,
    /// Header fields, sent in this order.
    pub headers: Vec<Field>,
    /// The body; empty sends `END_STREAM` on HEADERS.
    pub body: Bytes,
}

impl Request {
    /// A request with no header fields and no body.
    #[must_use]
    pub fn new(
        method: impl Into<Bytes>,
        scheme: impl Into<Bytes>,
        authority: impl Into<Bytes>,
        path: impl Into<Bytes>,
    ) -> Self {
        Self {
            method: method.into(),
            scheme: scheme.into(),
            authority: authority.into(),
            path: path.into(),
            headers: Vec::new(),
            body: Bytes::new(),
        }
    }

    /// Appends a header field.
    #[must_use]
    pub fn header(mut self, name: impl Into<Bytes>, value: impl Into<Bytes>) -> Self {
        self.headers.push(Field::new(name, value));
        self
    }

    /// Sets the body.
    #[must_use]
    pub fn with_body(mut self, body: impl Into<Bytes>) -> Self {
        self.body = body.into();
        self
    }

    fn validate(&self) -> Result<(), Error> {
        let pseudo = [&self.method, &self.scheme, &self.authority, &self.path];
        if pseudo
            .iter()
            .any(|value| value.is_empty() || !valid_value(value))
        {
            let reason = "pseudo-header values must be non-empty without controls";
            return Err(Error::InvalidRequest(reason));
        }
        self.headers.iter().try_for_each(check_field)
    }
}

fn check_field(Field { name, value }: &Field) -> Result<(), Error> {
    let token = |byte: &u8| {
        byte.is_ascii_lowercase() || byte.is_ascii_digit() || b"!#$%&'*+-.^_`|~".contains(byte)
    };
    if name.is_empty() || !name.iter().all(token) {
        return Err(Error::InvalidRequest(
            "field names must be lowercase tokens",
        ));
    }
    if CONNECTION_SPECIFIC.contains(&name.as_ref()) || (name == "te" && value != "trailers") {
        let reason = "connection-specific fields are not allowed";
        return Err(Error::InvalidRequest(reason));
    }
    if !valid_value(value) {
        let reason = "field values must not hold NUL, CR or LF, or start or end with whitespace";
        return Err(Error::InvalidRequest(reason));
    }
    Ok(())
}

fn valid_value(value: &[u8]) -> bool {
    let blank = |byte: &u8| *byte == b' ' || *byte == b'\t';
    let padded = value.first().is_some_and(blank) || value.last().is_some_and(blank);
    !padded && !value.iter().any(|&byte| matches!(byte, 0 | b'\r' | b'\n'))
}

/// A response head, its body still streaming.
#[derive(Debug)]
pub struct Response {
    /// The status code.
    pub status: u16,
    /// Header fields in the order received, without `:status`.
    pub headers: Vec<Field>,
    /// The body.
    pub body: Body,
}

enum BodyEvent {
    Data(Bytes),
    End(Option<Vec<Field>>),
    Failed(Error),
}

/// A response body, arriving chunk by chunk.
///
/// Reading a chunk gives its bytes back to the flow-control windows, so a body nobody reads
/// stops the peer once the windows fill. Dropping an unfinished body resets the stream with
/// CANCEL and gives back whatever arrived unread.
#[derive(Debug)]
pub struct Body {
    stream_id: StreamId,
    events: Option<mpsc::UnboundedReceiver<BodyEvent>>,
    commands: mpsc::UnboundedSender<Command>,
    trailers: Option<Vec<Field>>,
}

impl Body {
    /// The next chunk: `None` once the body has ended.
    pub async fn chunk(&mut self) -> Option<Result<Bytes, Error>> {
        let ended = match self.events.as_mut()?.recv().await {
            Some(BodyEvent::Data(chunk)) => {
                let release = Command::Release(self.stream_id, chunk.len());
                self.commands.send(release).ok();
                return Some(Ok(chunk));
            }
            Some(BodyEvent::End(trailers)) => {
                self.trailers = trailers;
                None
            }
            Some(BodyEvent::Failed(error)) => Some(Err(error)),
            None => Some(Err(Error::Closed)),
        };
        self.events = None;
        ended
    }

    /// Reads the rest of the body into one buffer.
    ///
    /// # Errors
    ///
    /// Whatever ended the stream before its end.
    pub async fn read_all(&mut self) -> Result<Bytes, Error> {
        let mut all = BytesMut::new();
        while let Some(chunk) = self.chunk().await {
            all.extend_from_slice(&chunk?);
        }
        Ok(all.freeze())
    }

    /// The trailers, once the body has ended with some.
    #[must_use]
    pub fn trailers(&self) -> Option<&[Field]> {
        self.trailers.as_deref()
    }
}

impl Drop for Body {
    /// Hands the unread events to the driver, the only sender, which can count every byte in
    /// them; a count taken here could miss a chunk still being sent.
    fn drop(&mut self) {
        if let Some(events) = self.events.take() {
            self.commands
                .send(Command::Dropped(self.stream_id, events))
                .ok();
        }
    }
}
