mod body;
mod conn;
mod driver;
mod shared;
mod slot;
mod tunnel;
mod upload;

#[cfg(test)]
mod tests;

use std::sync::Arc;
use std::time::Instant;

use bytes::Bytes;
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::sync::mpsc;

pub use body::{Body, Response};
pub use driver::Driver;
pub use tunnel::Tunnel;
pub use upload::{Upload, Uploading, upload};

use body::BodyEvent;
use shared::Shared;
use tunnel::Opening;

use crate::frame::{StreamId, Weight};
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
    let shared = Arc::new(Shared::new());
    let conn = conn::Conn::new(spec, commands.downgrade(), Arc::clone(&shared));
    (Client { commands, shared }, Driver::new(io, conn, receiver))
}

/// A handle to one connection. Clone it freely and share it across threads.
#[derive(Clone, Debug)]
pub struct Client {
    commands: mpsc::UnboundedSender<Command>,
    shared: Arc<Shared>,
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
        self.open(request, Wanted::Streamed(None)).await
    }

    /// Sends `request` like [`Client::send`], but the connection collects the body itself and
    /// [`Body::read_all`] hands it over whole once it ends, without a copy for single DATA
    /// frames of at least 1 KiB. The connection gives flow-control credit back as each frame
    /// arrives, as a reader that keeps up would.
    ///
    /// # Errors
    ///
    /// As [`Client::send`]; reading the body fails with [`Error::BodyTooLarge`] once it grows
    /// past `limit` bytes, after the stream is reset with CANCEL.
    pub async fn send_buffered(&self, request: Request, limit: usize) -> Result<Response, Error> {
        self.open(request, Wanted::Buffered(limit, None)).await
    }

    /// Sends `request` like [`Client::send_buffered`], and has the connection call `charge`
    /// with the length of each DATA payload of the body as it arrives. When `charge` refuses
    /// one, the stream is reset with CANCEL and reading the body fails with
    /// [`Error::BodyTooLarge`]. The connection drops `charge` once the stream ends or is reset.
    ///
    /// # Errors
    ///
    /// As [`Client::send_buffered`].
    pub async fn send_charged(
        &self,
        request: Request,
        limit: usize,
        charge: Charge,
    ) -> Result<Response, Error> {
        self.open(request, Wanted::Buffered(limit, Some(charge)))
            .await
    }

    /// Sends `request` like [`Client::send`], and has the connection call `charge` with the length
    /// of each DATA payload of the body as it arrives, read or not. When `charge` refuses one,
    /// the stream is reset with CANCEL and the body fails with [`Error::BodyTooLarge`] after the
    /// chunks before it. The connection drops `charge` once the stream ends or is reset.
    ///
    /// # Errors
    ///
    /// As [`Client::send`].
    pub async fn stream_charged(
        &self,
        request: Request,
        charge: Charge,
    ) -> Result<Response, Error> {
        self.open(request, Wanted::Streamed(Some(charge))).await
    }

    async fn open(&self, request: Request, wanted: Wanted) -> Result<Response, Error> {
        request.validate()?;
        let (respond, response) = slot::channel();
        let open = Box::new(Open {
            request,
            respond,
            wanted,
        });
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
        self.shared.is_open() && !self.commands.is_closed()
    }

    /// When the connection's last stream closed, or the connection was made; `None` while any
    /// stream is open, a [`Tunnel`]'s included.
    #[must_use]
    pub fn idle_since(&self) -> Option<Instant> {
        self.shared.idle_since()
    }
}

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
    Consumed(StreamId, usize),
    Upload(StreamId, Bytes, bool),
    Dropped(StreamId, Option<mpsc::UnboundedReceiver<BodyEvent>>),
    Cancelled,
}

struct Open {
    request: Request,
    respond: Responder,
    wanted: Wanted,
}

/// How the response's bytes reach whoever asked for them.
enum Wanted {
    Streamed(Option<Charge>),
    Buffered(usize, Option<Charge>),
    Tunnel(Opening),
}

/// Called with the length of each DATA payload of a body as it arrives; `false` refuses it. See
/// [`Client::send_charged`] and [`Client::stream_charged`].
pub struct Charge(pub Box<dyn FnMut(usize) -> bool + Send>);

impl std::fmt::Debug for Charge {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Charge").finish_non_exhaustive()
    }
}

type Responder = slot::Sender<Result<Response, Error>>;

/// A request: the values of the four pseudo-headers, the header fields in the exact order
/// they go out, and a body. The persona's [`PseudoOrder`](crate::PseudoOrder) places the
/// pseudo-headers. [`Client::connect_through`] sends the `CONNECT` that omits `:scheme` and
/// `:path`, and [`Client::open_tunnel`] the extended one.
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
    /// The body; empty sends `END_STREAM` on HEADERS, unless there is an `upload`.
    pub body: Bytes,
    /// A body still to come after `body`, from [`upload`].
    pub upload: Option<Uploading>,
    /// The weight its HEADERS carry in place of the spec's
    /// [`headers_priority`](H2Spec::headers_priority), as Chromium weighs a script below a
    /// page; `None` keeps the spec's.
    pub weight: Option<Weight>,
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
            upload: None,
            weight: None,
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

    fn is_bare(&self) -> bool {
        self.body.is_empty() && self.upload.is_none()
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
    if name.is_empty()
        || !name
            .iter()
            .fold(true, |token, &byte| token & is_token(byte))
    {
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
    !padded && memchr::memchr3(0, b'\r', b'\n', value).is_none()
}

/// Whether `byte` may be in a field name: a token character other than an uppercase letter
/// (RFC 9110 section 5.6.2, RFC 9113 section 8.2.1).
const fn is_token(byte: u8) -> bool {
    matches!(
        byte,
        b'a'..=b'z' | b'0'..=b'9' | b'!' | b'#'..=b'\'' | b'*' | b'+' | b'-' | b'.' | b'^'..=b'`' | b'|' | b'~'
    )
}
