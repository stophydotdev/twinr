//! What a page's `new WebSocket(url)` opens: Chrome's handshake over the session's proxy, cookies and
//! persona, and RFC 6455 frames with `permessage-deflate`.

mod connect;
mod decoder;
mod deflate;
mod error;
mod frame;
mod handshake;
mod io;

use std::fmt;
use std::time::Duration;

use bytes::Bytes;
use tokio::time::timeout;

use crate::error::Error;
use decoder::{Decoder, Event};
use deflate::Deflater;
use frame::{Opcode, control, message};
use io::Io;

pub use connect::WebSocketBuilder;
pub use error::WebSocketError;
#[cfg(feature = "fuzzing")]
pub(crate) use handshake::fuzz_decoder;

/// Chrome's `kClosingHandshakeTimeout`: how long the server may take to answer a close frame.
const CLOSING: Duration = Duration::from_secs(10);
/// Chrome's `kUnderlyingConnectionCloseTimeout`: how long the server, which closes TCP first, may
/// take to do it once both sides sent a close frame.
const DISCONNECTING: Duration = Duration::from_secs(2);
const TOO_LARGE: u16 = 1009;
const BROKE_PROTOCOL: u16 = 1002;
const NO_CODE: u16 = 1005;
const MAX_REASON: usize = 123;
/// Past this many unsent bytes no pong is queued, and a message waits for them to go out.
const MAX_UNSENT: usize = 64 * 1024;

/// A message, whole, whichever frames carried it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Message {
    /// UTF-8 text.
    Text(String),
    /// Bytes.
    Binary(Bytes),
}

impl From<&str> for Message {
    fn from(text: &str) -> Self {
        Self::Text(text.to_owned())
    }
}

impl From<String> for Message {
    fn from(text: String) -> Self {
        Self::Text(text)
    }
}

impl From<Bytes> for Message {
    fn from(bytes: Bytes) -> Self {
        Self::Binary(bytes)
    }
}

impl From<Vec<u8>> for Message {
    fn from(bytes: Vec<u8>) -> Self {
        Self::Binary(bytes.into())
    }
}

/// How the server closed a WebSocket, as a page's `close` event tells it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Closed {
    /// The close code; 1005 when the server gave none.
    pub code: u16,
    /// The reason, often empty.
    pub reason: String,
}

impl Closed {
    const fn without_code() -> Self {
        Self {
            code: NO_CODE,
            reason: String::new(),
        }
    }

    fn payload(&self) -> Vec<u8> {
        if self.code == NO_CODE {
            return Vec::new();
        }
        [&self.code.to_be_bytes(), self.reason.as_bytes()].concat()
    }
}

/// An open WebSocket, from [`Session::websocket`](crate::Session::websocket). Dropping it closes
/// the connection without a close frame, as closing the tab does.
///
/// [`send`](Self::send) and [`receive`](Self::receive) may be cancelled, by `select!` or a
/// timeout, without losing or repeating a byte. No task runs behind it: pings are answered while
/// [`receive`](Self::receive) is awaited.
pub struct WebSocket {
    io: Io,
    decoder: Decoder,
    deflater: Option<Deflater>,
    protocol: Option<String>,
    ended: bool,
    closed: Option<Closed>,
}

impl fmt::Debug for WebSocket {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("WebSocket")
            .field("protocol", &self.protocol)
            .field("ended", &self.ended)
            .field("closed", &self.closed)
            .finish_non_exhaustive()
    }
}

impl WebSocket {
    /// The subprotocol the server chose, if any was asked for.
    #[must_use]
    pub fn protocol(&self) -> Option<&str> {
        self.protocol.as_deref()
    }

    /// How the server closed the socket, once [`receive`](Self::receive) returned `None`.
    #[must_use]
    pub const fn closed(&self) -> Option<&Closed> {
        self.closed.as_ref()
    }

    /// Sends one message and waits until the operating system has all of it. A cancelled `send`
    /// has queued its message whole: what is left of it goes out with the next call to either
    /// method. While more than 64 KiB of earlier messages are still unsent, `send` waits for them
    /// first, and one cancelled then has queued nothing.
    ///
    /// # Errors
    ///
    /// [`WebSocketError::Closed`] once the socket has closed, [`WebSocketError::Lost`] when the
    /// connection fails. What the server sent before that, its close frame included, can still be
    /// received.
    pub async fn send(&mut self, message: impl Into<Message>) -> Result<(), Error> {
        if self.ended {
            return Err(WebSocketError::Closed.into());
        }
        if self.io.out.len() > MAX_UNSENT {
            self.io.flush().await.map_err(WebSocketError::Lost)?;
        }
        let message = message.into();
        self.queue(&message).map_err(WebSocketError::Lost)?;
        self.io.flush().await.map_err(WebSocketError::Lost)?;
        Ok(())
    }

    /// The next message, or `None` once the server has closed the socket, which
    /// [`closed`](Self::closed) then describes.
    ///
    /// # Errors
    ///
    /// [`WebSocketError::Protocol`] or [`WebSocketError::TooLarge`] for a server that breaks the
    /// protocol or the session's `max_body_size`, [`WebSocketError::Lost`] when the connection
    /// ends without a close frame, and [`WebSocketError::Closed`] after any of these.
    pub async fn receive(&mut self) -> Result<Option<Message>, Error> {
        if self.ended {
            self.hang_up().await;
            let clean = self.closed.is_some().then_some(None);
            return clean.ok_or_else(|| WebSocketError::Closed.into());
        }
        let closed = match self.event().await? {
            Ok(message) => return Ok(Some(message)),
            Err(closed) => closed,
        };
        self.ended = true;
        control(&mut self.io.out, Opcode::Close, &closed.payload()).ok();
        self.closed = Some(closed);
        self.hang_up().await;
        Ok(None)
    }

    /// Lets the server close TCP first, then gives up the connection. If it is cancelled, the next
    /// [`receive`](Self::receive) finishes it.
    async fn hang_up(&mut self) {
        timeout(DISCONNECTING, self.io.disconnected()).await.ok();
        self.io.discard();
    }

    /// Closes the socket as a page's `close(code, reason)` does and returns how the server
    /// answered: messages still arriving are dropped. Code 1005 sends none, as `close()` does.
    ///
    /// # Errors
    ///
    /// [`WebSocketError::InvalidClose`] for a code or reason a page may not give,
    /// [`WebSocketError::CloseTimeout`] when the server does not answer within 10 seconds, and
    /// what [`receive`](Self::receive) fails with.
    pub async fn close(mut self, code: u16, reason: &str) -> Result<Closed, Error> {
        let sent = Closed {
            code,
            reason: reason.to_owned(),
        };
        let allowed = matches!(code, 1000 | 3000..=4999) || code == NO_CODE && reason.is_empty();
        if !allowed || reason.len() > MAX_REASON {
            return Err(WebSocketError::InvalidClose(code).into());
        }
        if self.ended {
            return self.closed.ok_or_else(|| WebSocketError::Closed.into());
        }
        control(&mut self.io.out, Opcode::Close, &sent.payload()).map_err(WebSocketError::Lost)?;
        self.decoder.drop_messages();
        let answered = timeout(CLOSING, self.answered()).await;
        let closed = answered.map_err(|_| WebSocketError::CloseTimeout)??;
        timeout(DISCONNECTING, self.io.disconnected()).await.ok();
        Ok(closed)
    }

    /// Sends what is queued and drops messages until the server's close frame.
    async fn answered(&mut self) -> Result<Closed, Error> {
        loop {
            match self.event().await? {
                Ok(_) => (),
                Err(closed) => return Ok(closed),
            }
        }
    }

    fn queue(&mut self, sent: &Message) -> std::io::Result<()> {
        let (opcode, payload) = match sent {
            Message::Text(text) => (Opcode::Text, text.as_bytes()),
            Message::Binary(bytes) => (Opcode::Binary, bytes.as_ref()),
        };
        let deflater = self.deflater.as_mut();
        let compressed = deflater.and_then(|deflater| deflater.message(payload));
        let payload = compressed.as_deref().unwrap_or(payload);
        message(&mut self.io.out, opcode, compressed.is_some(), payload)
    }

    /// The next message, or how the server closed, answering pings on the way.
    async fn event(&mut self) -> Result<Result<Message, Closed>, Error> {
        loop {
            match self.decoder.next(&mut self.io.unread) {
                Ok(Some(Event::Message(message))) => return Ok(Ok(message)),
                Ok(Some(Event::Close(closed))) => return Ok(Err(closed)),
                Ok(Some(Event::Ping(payload))) => self.pong(&payload)?,
                Ok(None) => self.fill().await?,
                Err(broken) => return Err(self.fail(broken).await),
            }
        }
    }

    fn pong(&mut self, payload: &[u8]) -> Result<(), Error> {
        if self.io.out.len() >= MAX_UNSENT {
            return Ok(());
        }
        let queued = control(&mut self.io.out, Opcode::Pong, payload);
        queued.map_err(|error| self.lost(error))
    }

    async fn fill(&mut self) -> Result<(), Error> {
        let filled = self.io.fill().await;
        filled.map_err(|error| self.lost(error))
    }

    /// Tells the server why, as Chrome does, and gives up the connection.
    async fn fail(&mut self, error: WebSocketError) -> Error {
        self.ended = true;
        let (code, reason) = if let WebSocketError::Protocol(reason) = error {
            (BROKE_PROTOCOL, reason)
        } else {
            (TOO_LARGE, "")
        };
        let told = Closed {
            code,
            reason: reason.to_owned(),
        };
        if control(&mut self.io.out, Opcode::Close, &told.payload()).is_ok() {
            timeout(DISCONNECTING, self.io.flush()).await.ok();
        }
        self.io.discard();
        error.into()
    }

    fn lost(&mut self, error: std::io::Error) -> Error {
        self.ended = true;
        self.io.discard();
        WebSocketError::Lost(error).into()
    }
}
