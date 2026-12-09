//! Requests, responses and streaming response bodies.

use std::future::poll_fn;
use std::task::{Context, Poll, ready};

use bytes::{Bytes, BytesMut};
use tokio::sync::mpsc;

use super::Command;
use crate::frame::StreamId;
use crate::{Error, Field};

/// A request: the values of the four pseudo-headers, the header fields in the exact order
/// they go out, and a body.
///
/// The persona's [`PseudoOrder`](crate::PseudoOrder) places the pseudo-headers. CONNECT, which
/// omits `:scheme` and `:path`, is not supported.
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

const CONNECTION_SPECIFIC: [&[u8]; 5] = [
    b"connection",
    b"keep-alive",
    b"proxy-connection",
    b"transfer-encoding",
    b"upgrade",
];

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

    pub(crate) fn validate(&self) -> Result<(), Error> {
        let pseudo = [&self.method, &self.scheme, &self.authority, &self.path];
        if pseudo
            .iter()
            .any(|value| value.is_empty() || !valid_value(value))
        {
            return Err(Error::InvalidRequest(
                "pseudo-header values must be non-empty without controls",
            ));
        }
        self.headers.iter().try_for_each(check_field)
    }
}

fn check_field(field: &Field) -> Result<(), Error> {
    let name_is_token = !field.name.is_empty()
        && field.name.iter().all(|&byte| {
            byte.is_ascii_lowercase() || byte.is_ascii_digit() || b"!#$%&'*+-.^_`|~".contains(&byte)
        });
    if !name_is_token {
        return Err(Error::InvalidRequest(
            "field names must be lowercase tokens",
        ));
    }
    if CONNECTION_SPECIFIC.contains(&&field.name[..])
        || (field.name == "te" && field.value != "trailers")
    {
        return Err(Error::InvalidRequest(
            "connection-specific fields are not allowed",
        ));
    }
    if !valid_value(&field.value) {
        return Err(Error::InvalidRequest(
            "field values must not hold NUL, CR or LF, or start or end with whitespace",
        ));
    }
    Ok(())
}

fn valid_value(value: &[u8]) -> bool {
    let is_blank = |byte: &&u8| **byte == b' ' || **byte == b'\t';
    let padded = value.first().is_some_and(|byte| is_blank(&byte))
        || value.last().is_some_and(|byte| is_blank(&byte));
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

pub(crate) enum BodyEvent {
    Data(Bytes),
    End(Option<Vec<Field>>),
    Failed(Error),
}

impl BodyEvent {
    fn data_len(&self) -> usize {
        match self {
            Self::Data(chunk) => chunk.len(),
            Self::End(_) | Self::Failed(_) => 0,
        }
    }
}

/// A response body, arriving chunk by chunk.
///
/// Reading a chunk gives its bytes back to the flow-control windows, so a body nobody reads
/// stops the peer once the windows fill. Dropping an unfinished body resets the stream with
/// CANCEL.
#[derive(Debug)]
pub struct Body {
    stream_id: StreamId,
    events: mpsc::UnboundedReceiver<BodyEvent>,
    commands: mpsc::UnboundedSender<Command>,
    trailers: Option<Vec<Field>>,
    finished: bool,
}

impl Body {
    pub(crate) const fn new(
        stream_id: StreamId,
        events: mpsc::UnboundedReceiver<BodyEvent>,
        commands: mpsc::UnboundedSender<Command>,
    ) -> Self {
        Self {
            stream_id,
            events,
            commands,
            trailers: None,
            finished: false,
        }
    }

    /// The stream the body arrives on.
    #[must_use]
    pub const fn stream_id(&self) -> StreamId {
        self.stream_id
    }

    /// Polls for the next chunk: `None` once the body has ended.
    pub fn poll_chunk(&mut self, cx: &mut Context<'_>) -> Poll<Option<Result<Bytes, Error>>> {
        if self.finished {
            return Poll::Ready(None);
        }
        let event = ready!(self.events.poll_recv(cx));
        Poll::Ready(self.on_event(event))
    }

    /// The next chunk: `None` once the body has ended.
    pub async fn chunk(&mut self) -> Option<Result<Bytes, Error>> {
        poll_fn(|cx| self.poll_chunk(cx)).await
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

    fn on_event(&mut self, event: Option<BodyEvent>) -> Option<Result<Bytes, Error>> {
        let Some(event) = event else {
            self.finished = true;
            return Some(Err(Error::Closed));
        };
        match event {
            BodyEvent::Data(chunk) => {
                let release = Command::Release {
                    stream_id: self.stream_id,
                    len: chunk.len(),
                };
                self.commands.send(release).ok();
                Some(Ok(chunk))
            }
            BodyEvent::End(trailers) => {
                self.trailers = trailers;
                self.finished = true;
                None
            }
            BodyEvent::Failed(error) => {
                self.finished = true;
                Some(Err(error))
            }
        }
    }
}

impl Drop for Body {
    fn drop(&mut self) {
        self.events.close();
        let buffered: usize = std::iter::from_fn(|| self.events.try_recv().ok())
            .map(|event| event.data_len())
            .sum();
        if !self.finished || buffered > 0 {
            let dropped = Command::Dropped {
                stream_id: self.stream_id,
                buffered,
            };
            self.commands.send(dropped).ok();
        }
    }
}
