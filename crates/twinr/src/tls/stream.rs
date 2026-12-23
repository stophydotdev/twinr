use std::cell::Cell;
use std::fmt;
use std::future::{Future, poll_fn};
use std::io;
use std::mem;
use std::pin::{Pin, pin};
use std::task::{Context, Poll, ready};

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, ReadBuf};

use crate::tls::connector::known_alpn;
use crate::tls::error::Error;
use crate::tls::ffi::{Step, Stream};
use crate::tls::protocol::Alpn;

/// How much one read of the transport takes: several of a busy server's records.
const READ_AHEAD: usize = 64 * 1024;

/// How many encrypted bytes may wait for the transport before a write does.
const WRITE_AHEAD: usize = 64 * 1024;

thread_local! {
    /// A buffer of [`READ_AHEAD`] bytes for whichever connection on this thread reads next, so
    /// an idle one holds none.
    static SPARE: Cell<Vec<u8>> = const { Cell::new(Vec::new()) };
}

/// A TLS connection over `S`, its handshake done.
///
/// Dropping it closes nothing: shut it down to send `close_notify`.
pub struct TlsStream<S> {
    io: S,
    tls: Stream,
    closing: bool,
}

impl<S> fmt::Debug for TlsStream<S> {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.debug_struct("TlsStream").finish_non_exhaustive()
    }
}

impl<S> TlsStream<S> {
    /// The ALPN protocol the server chose, if it chose one this crate knows.
    #[must_use]
    pub fn alpn(&self) -> Option<Alpn> {
        known_alpn(self.tls.alpn())
    }

    /// The ALPS settings the peer sent, possibly empty, when ALPS was negotiated.
    #[must_use]
    pub fn peer_application_settings(&self) -> Option<&[u8]> {
        self.tls.peer_application_settings()
    }
}

impl<S> TlsStream<S> {
    /// Gives a buffer read to its end back to the thread.
    fn release(&mut self) {
        let pipe = self.tls.pipe();
        if pipe.incoming.capacity() > 0 && pipe.taken == pipe.incoming.len() {
            pipe.taken = 0;
            SPARE.set(mem::take(&mut pipe.incoming));
        }
    }
}

impl<S: AsyncRead + AsyncWrite + Unpin> TlsStream<S> {
    /// Runs `tls`'s handshake over `io`.
    pub(crate) async fn handshake(io: S, tls: Stream) -> Result<Self, Error> {
        let closing = false;
        let mut stream = Self { io, tls, closing };
        while !poll_fn(|cx| stream.poll_flight(cx)).await? {}
        stream.release();
        Ok(stream)
    }

    /// Takes the handshake one flight on; true once it is done.
    fn poll_flight(&mut self, cx: &mut Context<'_>) -> Poll<Result<bool, Error>> {
        let failed = |error: io::Error| Error::Handshake(error.to_string());
        let step = self.tls.handshake();
        let sent = self.poll_send(cx).map_err(failed);
        if let Some(reason) = self.tls.refusal() {
            return Poll::Ready(Err(Error::Certificate(reason)));
        }
        let reason = match step {
            Step::NeedsInput => {
                ready!(sent)?;
                let received = self.poll_receive(cx).map_err(failed);
                return received.map_ok(|()| false);
            }
            Step::Done(()) => {
                ready!(sent)?;
                let flushed = Pin::new(&mut self.io).poll_flush(cx).map_err(failed);
                return flushed.map_ok(|()| true);
            }
            Step::Ended => "the server closed the connection".to_owned(),
            Step::Failed(errors) => errors.to_string(),
        };
        Poll::Ready(Err(Error::Handshake(reason)))
    }

    /// Reads the transport once into the pipe, which is empty: BoringSSL takes all there is
    /// before it asks for more.
    fn poll_receive(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let mut buffer = mem::take(&mut self.tls.pipe().incoming);
        if buffer.capacity() == 0 {
            buffer = SPARE.take();
            buffer.reserve(READ_AHEAD);
        }
        buffer.clear();
        let received = pin!(self.io.read_buf(&mut buffer)).poll(cx);
        let pipe = self.tls.pipe();
        (pipe.taken, pipe.ended) = (0, matches!(received, Poll::Ready(Ok(0))));
        if buffer.is_empty() {
            SPARE.set(buffer);
        } else {
            pipe.incoming = buffer;
        }
        received.map_ok(drop)
    }

    /// Writes everything BoringSSL left to send.
    fn poll_send(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let pipe = self.tls.pipe();
        let mut sent = 0;
        let mut last = Poll::Ready(Ok(1));
        while sent < pipe.outgoing.len() && matches!(last, Poll::Ready(Ok(1..))) {
            let left = pipe.outgoing.get(sent..).unwrap_or_default();
            last = Pin::new(&mut self.io).poll_write(cx, left);
            sent += match last {
                Poll::Ready(Ok(written)) => written,
                Poll::Ready(Err(_)) | Poll::Pending => 0,
            };
        }
        pipe.outgoing.drain(..sent);
        if pipe.outgoing.is_empty() {
            pipe.outgoing = Vec::new();
        }
        last.map(|written| match written? {
            0 => Err(io::ErrorKind::WriteZero.into()),
            _ => Ok(()),
        })
    }

    /// Decrypts one record into `out`, receiving more first when `out` holds nothing past
    /// `before` yet; false when there is no more to take.
    fn poll_record(
        &mut self,
        cx: &mut Context<'_>,
        out: &mut ReadBuf<'_>,
        before: usize,
    ) -> Poll<io::Result<bool>> {
        let step = self.tls.read(out);
        if out.filled().len() > before {
            return Poll::Ready(Ok(matches!(step, Step::Done(_))));
        }
        let sent = self.poll_send(cx);
        match step {
            Step::Done(_) => Poll::Ready(Ok(true)),
            Step::Ended => Poll::Ready(Ok(false)),
            Step::Failed(errors) => Poll::Ready(Err(io::Error::other(errors))),
            Step::NeedsInput if let Poll::Ready(Err(error)) = sent => Poll::Ready(Err(error)),
            Step::NeedsInput => self.poll_receive(cx).map_ok(|()| true),
        }
    }
}

impl<S: AsyncRead + AsyncWrite + Unpin> AsyncRead for TlsStream<S> {
    /// Decrypts records until `out` is full or none is left whole, so one call takes all that
    /// one read of the transport brought.
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        out: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let stream = self.get_mut();
        let before = out.filled().len();
        while out.remaining() > 0 && ready!(stream.poll_record(cx, out, before))? {}
        stream.release();
        Poll::Ready(Ok(()))
    }
}

impl<S: AsyncRead + AsyncWrite + Unpin> AsyncWrite for TlsStream<S> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bytes: &[u8],
    ) -> Poll<io::Result<usize>> {
        let stream = self.get_mut();
        ready!(stream.poll_send(cx))?;
        let (mut taken, closed) = (0, io::ErrorKind::BrokenPipe);
        while taken < bytes.len() && stream.tls.pipe().outgoing.len() < WRITE_AHEAD {
            taken += match stream.tls.write(bytes.get(taken..).unwrap_or_default()) {
                Step::Done(written) => written,
                Step::Failed(errors) => return Poll::Ready(Err(io::Error::other(errors))),
                Step::NeedsInput | Step::Ended => return Poll::Ready(Err(closed.into())),
            };
        }
        if let Poll::Ready(Err(error)) = stream.poll_send(cx) {
            return Poll::Ready(Err(error));
        }
        Poll::Ready(Ok(taken))
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let stream = self.get_mut();
        ready!(stream.poll_send(cx))?;
        Pin::new(&mut stream.io).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let stream = self.get_mut();
        if !stream.closing {
            stream.closing = true;
            stream.tls.close();
        }
        ready!(stream.poll_send(cx))?;
        Pin::new(&mut stream.io).poll_shutdown(cx)
    }
}

#[cfg(test)]
mod tests;
