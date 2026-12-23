mod body;
mod conn;
mod driver;
mod slot;

#[cfg(test)]
mod tests;

use std::future::Future;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use bytes::Bytes;
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::sync::mpsc;

pub use body::{Body, Response};
pub use driver::Driver;

use body::BodyEvent;

use crate::h2::frame::StreamId;
use crate::h2::{Error, Field, H2Spec};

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
    /// stream closes. The request is queued by this call, before its future is polled, and
    /// dropping the future before the head arrives cancels it: a
    /// queued one leaves the queue, and an open stream is reset with CANCEL.
    ///
    /// # Errors
    ///
    /// [`Error::InvalidRequest`] before anything is sent, [`Error::Refused`] when the
    /// connection takes no new streams, and otherwise whatever ended the stream or connection.
    pub fn send(
        &self,
        request: Request,
    ) -> impl Future<Output = Result<Response, Error>> + Send + use<'_> {
        self.open((request, None), None, None)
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
    pub fn send_buffered(
        &self,
        request: Request,
        limit: usize,
    ) -> impl Future<Output = Result<Response, Error>> + Send + use<'_> {
        self.open((request, None), Some(limit), None)
    }

    /// Sends `request` like [`Client::send_buffered`], and has the connection call `charge`
    /// with the length of each DATA payload of the body as it arrives. When `charge` refuses
    /// one, the stream is reset with CANCEL and reading the body fails with
    /// [`Error::BodyTooLarge`]. The connection drops `charge` once the stream ends or is reset.
    ///
    /// # Errors
    ///
    /// As [`Client::send_buffered`].
    pub fn send_charged(
        &self,
        request: Request,
        limit: usize,
        charge: Charge,
    ) -> impl Future<Output = Result<Response, Error>> + Send + use<'_> {
        self.open((request, None), Some(limit), Some(charge))
    }

    /// Queues the request at once, `prepared`'s fields after its own, so the future returned
    /// holds only the wait for its answer.
    /// The body is buffered up to `buffer` bytes when given, and charged by `charge` when given.
    pub(crate) fn open(
        &self,
        (request, prepared): (Request, Option<Prepared>),
        buffer: Option<usize>,
        charge: Option<Charge>,
    ) -> impl Future<Output = Result<Response, Error>> + Send + use<'_> {
        let queued = self.queue((request, prepared), buffer, charge);
        async move {
            let (response, mut waiting) = queued?;
            let answer = response.await;
            waiting.0 = None;
            answer.map_err(|_| Error::Closed)?
        }
    }

    /// The receiver comes first, so it is gone by the time [`Waiting`] asks the driver to look for
    /// requests nobody waits for.
    fn queue(
        &self,
        (request, prepared): (Request, Option<Prepared>),
        buffer: Option<usize>,
        charge: Option<Charge>,
    ) -> Result<(slot::Receiver<Result<Response, Error>>, Waiting<'_>), Error> {
        request.validate()?;
        if let Some(prepared) = &prepared {
            prepared.checked.clone()?;
        }
        let (respond, response) = slot::channel();
        let open = Box::new(Open {
            request,
            prepared,
            respond,
            buffer,
            charge,
        });
        let sent = self.commands.send(Command::Open(open));
        sent.map_err(|_| Error::Refused)?;
        Ok((response, Waiting(Some(&self.commands))))
    }

    /// Whether the connection still takes new requests: false once the peer sent GOAWAY, the
    /// connection failed, stream ids ran out or the driver stopped.
    #[must_use]
    pub fn is_open(&self) -> bool {
        self.open.load(Ordering::Relaxed) && !self.commands.is_closed()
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
    Dropped(StreamId, Option<mpsc::UnboundedReceiver<BodyEvent>>),
    Cancelled,
}

/// Header fields many requests share, checked once. They go out after the request's own.
#[derive(Clone, Debug)]
pub(crate) struct Prepared {
    fields: Arc<[Field]>,
    checked: Result<(), Error>,
}

impl Prepared {
    pub(crate) fn new(fields: Vec<Field>) -> Self {
        Self {
            checked: fields.iter().try_for_each(check_field),
            fields: fields.into(),
        }
    }
}

struct Open {
    request: Request,
    prepared: Option<Prepared>,
    respond: Responder,
    buffer: Option<usize>,
    charge: Option<Charge>,
}

/// Called with the length of each DATA payload of a buffered body as it arrives; `false`
/// refuses it. See [`Client::send_charged`].
pub struct Charge(pub Box<dyn FnMut(usize) -> bool + Send>);

impl std::fmt::Debug for Charge {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Charge").finish_non_exhaustive()
    }
}

type Responder = slot::Sender<Result<Response, Error>>;

/// A request: the values of the four pseudo-headers, the header fields in the exact order
/// they go out, and a body. The persona's [`PseudoOrder`](crate::h2::PseudoOrder) places the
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
