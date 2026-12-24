use std::future::poll_fn;
use std::io;
use std::pin::Pin;
use std::task::{Context, Poll, ready};

use bytes::{Buf, BytesMut};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use twinr_h2::Tunnel;

use super::frame::{Opcode, control};
use crate::http1::Stream;

/// Past this many unsent bytes no pong is queued, and a message waits for them to go out.
pub(super) const MAX_UNSENT: usize = 64 * 1024;
/// How much each read of the socket takes at most.
const READ: usize = 16 * 1024;

/// What carries a WebSocket's frames: an HTTP/1.1 connection of its own, or a stream of an HTTP/2
/// one that carries other requests too.
pub(super) enum Transport {
    Http1(Box<dyn Stream>),
    H2(Box<Tunnel>),
}

/// A WebSocket's connection, with the bytes read but not decoded and those queued but not sent.
/// Both live here rather than in a future, so cancelling one loses nothing.
pub(super) struct Io {
    transport: Option<Transport>,
    pub(super) unread: BytesMut,
    pub(super) out: BytesMut,
    /// How many bytes [`flush`](Self::flush) may leave in `unread` while it waits.
    room: usize,
    /// Whether a close frame is the last thing queued or sent.
    closing: bool,
}

impl Io {
    pub(super) fn new(transport: Transport, unread: BytesMut, room: usize) -> Self {
        Self {
            transport: Some(transport),
            unread,
            out: BytesMut::new(),
            room,
            closing: false,
        }
    }

    /// Queues the last frame we send, which over HTTP/2 also ends our side of the stream, as
    /// Chrome's `is_final_write` does.
    pub(super) fn close(&mut self, payload: &[u8]) -> io::Result<()> {
        self.closing = true;
        control(&mut self.out, Opcode::Close, payload)
    }

    /// Answers a ping, unless we have sent a close frame, when Chrome ignores it, or so much
    /// waits to go out that a server pinging without reading would grow it.
    pub(super) fn pong(&mut self, payload: &[u8]) -> io::Result<()> {
        if self.closing || self.unsent() >= MAX_UNSENT {
            return Ok(());
        }
        control(&mut self.out, Opcode::Pong, payload)
    }

    /// How many bytes were queued and have not gone out.
    pub(super) fn unsent(&self) -> usize {
        let taken = match &self.transport {
            Some(Transport::H2(tunnel)) => tunnel.unsent(),
            Some(Transport::Http1(_)) | None => 0,
        };
        self.out.len() + taken
    }

    /// Closes the connection and forgets what was queued.
    pub(super) fn discard(&mut self) {
        self.transport = None;
        (self.unread, self.out) = (BytesMut::new(), BytesMut::new());
    }

    /// Writes everything queued. While the server takes none of it, up to `room` bytes of its own
    /// are read, so two sides sending at once do not wait on each other.
    pub(super) async fn flush(&mut self) -> io::Result<()> {
        poll_fn(|cx| self.poll_flush(cx)).await
    }

    /// Reads more into `unread`, writing what is queued meanwhile. A failed write drops the queue
    /// and leaves it to the read to tell when the connection is over.
    pub(super) async fn fill(&mut self) -> io::Result<()> {
        poll_fn(|cx| self.poll_fill(cx)).await
    }

    fn poll_flush(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        while self.poll_write(cx)?.is_pending() {
            let read = ready!(self.poll_read_ahead(cx));
            ready!(self.outlast(read))?;
        }
        Poll::Ready(Ok(()))
    }

    /// Waits on when `read` found that the server ended its side of an HTTP/2 stream, which still
    /// takes our close frame.
    fn outlast(&self, read: io::Result<()>) -> Poll<io::Result<()>> {
        let over = matches!(&read, Err(error) if error.kind() == io::ErrorKind::UnexpectedEof);
        if over && self.closing && matches!(self.transport, Some(Transport::H2(_))) {
            return Poll::Pending;
        }
        Poll::Ready(read)
    }

    fn poll_read_ahead(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if self.unread.len() >= self.room {
            return Poll::Pending;
        }
        self.poll_read(cx)
    }

    fn poll_fill(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if self.poll_write(cx).is_ready() {
            self.out = BytesMut::new();
        }
        self.poll_read(cx)
    }

    /// Writes everything queued, then reads and drops what comes until the server closes.
    pub(super) async fn disconnected(&mut self) -> io::Result<()> {
        self.flush().await?;
        loop {
            self.unread.clear();
            self.fill().await?;
        }
    }

    fn poll_write(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let stream = match self.transport.as_mut().ok_or(io::ErrorKind::NotConnected)? {
            Transport::Http1(stream) => stream,
            Transport::H2(tunnel) => {
                let written = tunnel.poll_write(cx, &mut self.out, self.closing);
                return written.map_err(io::Error::other);
            }
        };
        while !self.out.is_empty() {
            let written = ready!(Pin::new(&mut *stream).poll_write(cx, &self.out))?;
            self.out.advance(written);
        }
        Pin::new(stream).poll_flush(cx)
    }

    fn poll_read(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let read = match self.transport.as_mut().ok_or(io::ErrorKind::NotConnected)? {
            Transport::Http1(stream) => {
                let mut chunk = [0; READ];
                let mut chunk = ReadBuf::new(&mut chunk);
                ready!(Pin::new(stream).poll_read(cx, &mut chunk))?;
                self.unread.extend_from_slice(chunk.filled());
                chunk.filled().len()
            }
            Transport::H2(tunnel) => {
                ready!(tunnel.poll_read(cx, &mut self.unread)).map_err(io::Error::other)?
            }
        };
        let ended = || io::ErrorKind::UnexpectedEof.into();
        Poll::Ready((read > 0).then_some(()).ok_or_else(ended))
    }
}
