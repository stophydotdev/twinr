use std::future::poll_fn;
use std::io;
use std::pin::Pin;
use std::task::{Context, Poll, ready};

use bytes::{Buf, BytesMut};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

use crate::http1::Stream;

/// How much each read of the socket takes at most.
const READ: usize = 16 * 1024;

/// A WebSocket's connection, with the bytes read but not decoded and those queued but not sent.
/// Both live here rather than in a future, so cancelling one loses nothing.
pub(super) struct Io {
    stream: Option<Box<dyn Stream>>,
    pub(super) unread: BytesMut,
    pub(super) out: BytesMut,
    /// How many bytes [`flush`](Self::flush) may leave in `unread` while it waits.
    room: usize,
}

impl Io {
    pub(super) fn new(stream: Box<dyn Stream>, unread: BytesMut, room: usize) -> Self {
        Self {
            stream: Some(stream),
            unread,
            out: BytesMut::new(),
            room,
        }
    }

    /// Closes the connection and forgets what was queued.
    pub(super) fn discard(&mut self) {
        self.stream = None;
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
            ready!(self.poll_read_ahead(cx))?;
        }
        Poll::Ready(Ok(()))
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
        let stream = self.stream.as_mut().ok_or(io::ErrorKind::NotConnected)?;
        while !self.out.is_empty() {
            let written = ready!(Pin::new(&mut *stream).poll_write(cx, &self.out))?;
            self.out.advance(written);
        }
        Pin::new(stream).poll_flush(cx)
    }

    fn poll_read(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let stream = self.stream.as_mut().ok_or(io::ErrorKind::NotConnected)?;
        let mut chunk = [0; READ];
        let mut chunk = ReadBuf::new(&mut chunk);
        ready!(Pin::new(stream).poll_read(cx, &mut chunk))?;
        if chunk.filled().is_empty() {
            return Poll::Ready(Err(io::ErrorKind::UnexpectedEof.into()));
        }
        self.unread.extend_from_slice(chunk.filled());
        Poll::Ready(Ok(()))
    }
}
