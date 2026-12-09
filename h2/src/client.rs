//! The client connection.
//!
//! One [`Driver`] task owns the transport and every piece of HTTP/2 state: streams, windows
//! and both HPACK tables. Nothing is shared behind a lock. Any number of [`Client`] clones, on
//! any worker threads, hand it requests over a lock-free channel; each response comes back on
//! its own channel, and each body streams through another. A process keeps every core busy by
//! running many connections, one driver task each.

mod block;
mod conn;
mod deliver;
mod driver;
mod head;
mod message;
mod open;
mod recv;
mod stream;

#[cfg(test)]
mod tests;

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use tokio::io::{AsyncRead, AsyncWrite};
use tokio::sync::{mpsc, oneshot};

pub use driver::Driver;
use message::BodyEvent;
pub use message::{Body, Request, Response};

use crate::frame::StreamId;
use crate::{Error, H2Spec};

/// Starts an HTTP/2 client connection over `io`, a transport that already negotiated `h2`.
///
/// Spawn the returned [`Driver`]: nothing moves until it is polled. Its first write is the
/// preface, then SETTINGS, the connection `WINDOW_UPDATE` and the PRIORITY frames, exactly as
/// `spec` lists them, then the HEADERS of any request already sent.
pub fn connect<T>(io: T, spec: &H2Spec) -> (Client, Driver<T>)
where
    T: AsyncRead + AsyncWrite + Unpin,
{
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
    /// [`Response::body`]. Requests beyond the peer's concurrency limit wait in the
    /// connection's queue until a stream closes.
    ///
    /// # Errors
    ///
    /// [`Error::InvalidRequest`] before anything is sent, [`Error::Refused`] when the
    /// connection takes no new streams, and otherwise whatever ended the stream or the
    /// connection.
    ///
    /// Dropping the future before the head arrives cancels the request: a queued one leaves
    /// the queue, and an open stream is reset with CANCEL.
    pub async fn send(&self, request: Request) -> Result<Response, Error> {
        request.validate()?;
        let (respond, response) = oneshot::channel();
        let open = Box::new(Open { request, respond });
        self.commands
            .send(Command::Open(open))
            .map_err(|_| Error::Refused)?;
        let mut waiting = Waiting {
            commands: &self.commands,
            answered: false,
        };
        let answer = response.await;
        waiting.answered = true;
        answer.map_err(|_| Error::Closed)?
    }

    /// Whether the connection still takes new requests: false once the peer sent GOAWAY, the
    /// connection failed, stream ids ran out or the driver stopped.
    #[must_use]
    pub fn is_open(&self) -> bool {
        self.open.load(Ordering::Relaxed) && !self.commands.is_closed()
    }
}

struct Waiting<'a> {
    commands: &'a mpsc::UnboundedSender<Command>,
    answered: bool,
}

impl Drop for Waiting<'_> {
    fn drop(&mut self) {
        if !self.answered {
            self.commands.send(Command::Cancelled).ok();
        }
    }
}

pub(crate) enum Command {
    Open(Box<Open>),
    Release {
        stream_id: StreamId,
        len: usize,
    },
    Dropped {
        stream_id: StreamId,
        events: mpsc::UnboundedReceiver<BodyEvent>,
    },
    Cancelled,
}

pub(crate) struct Open {
    request: Request,
    respond: Responder,
}

type Responder = oneshot::Sender<Result<Response, Error>>;

fn refuse(respond: Responder) {
    respond.send(Err(Error::Refused)).ok();
}
