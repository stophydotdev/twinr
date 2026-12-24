use std::fmt;
use std::io;
use std::pin::Pin;
use std::task::{Context, Waker};

use bytes::BytesMut;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};

use super::Http1Error;
use super::body::{Body, Park};
use super::parse::Head;

/// How much room each socket read gets.
const READ: usize = 16 * 1024;

/// A socket HTTP/1.1 runs on: TLS, or plain TCP for an `http` URL.
pub(crate) trait Stream: AsyncRead + AsyncWrite + Send + Unpin {}

impl<T: AsyncRead + AsyncWrite + Send + Unpin> Stream for T {}

/// An HTTP/1.1 connection: its socket and the bytes read past what was taken from it. The task
/// that sends a request drives it; no task of its own runs.
pub(crate) struct Conn {
    io: Box<dyn Stream>,
    pub(super) unread: BytesMut,
}

impl fmt::Debug for Conn {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let unread = self.unread.len();
        f.debug_struct("Conn")
            .field("unread", &unread)
            .finish_non_exhaustive()
    }
}

impl Conn {
    pub(crate) fn new(io: impl Stream + 'static) -> Self {
        Self {
            io: Box::new(io),
            unread: BytesMut::new(),
        }
    }

    /// Whether an idle connection can carry another request: the server has neither closed it
    /// nor sent bytes no request asked for. Checked without waiting, as Chrome checks a pooled
    /// socket with `IsConnectedAndIdle`.
    pub(crate) fn is_reusable(&mut self) -> bool {
        if !self.unread.is_empty() {
            return false;
        }
        let mut byte = [0];
        let mut probe = ReadBuf::new(&mut byte);
        let mut cx = Context::from_waker(Waker::noop());
        Pin::new(&mut self.io)
            .poll_read(&mut cx, &mut probe)
            .is_pending()
    }

    pub(super) async fn read_more(&mut self) -> io::Result<usize> {
        self.unread.reserve(READ);
        self.io.read_buf(&mut self.unread).await
    }

    /// Sends `request`, a whole request in one buffer, and reads the head of its response, past
    /// any 1xx. The body is read from what this returns; once it ends, the connection goes to
    /// `park` if it may carry another request.
    ///
    /// # Errors
    ///
    /// [`Http1Error::Lost`] when the connection fails or closes before any byte of the response,
    /// [`Http1Error::Io`] when it fails after, [`Http1Error::Malformed`] for a head twinr refuses,
    /// a `101` included, since twinr never asks to switch protocols.
    pub(crate) async fn exchange(
        mut self,
        park: Park,
        request: &[u8],
        head_request: bool,
    ) -> Result<(Head, Body), Http1Error> {
        self.send(request).await?;
        self.answer(park, head_request).await
    }

    /// Reads what [`exchange`](Self::exchange) does, once a request is out.
    pub(crate) async fn answer(
        mut self,
        park: Park,
        head_request: bool,
    ) -> Result<(Head, Body), Http1Error> {
        let (mut scanned, mut received) = (0, 0);
        let head = loop {
            match Head::take(&mut self.unread, &mut scanned, head_request)? {
                Some(head) if head.status >= 200 => break head,
                Some(head) => informational(head.status)?,
                None => received += self.receive(received).await?,
            }
        };
        let body = Body::new(self, park, head.framing, head.keep_alive);
        Ok((head, body))
    }

    pub(crate) async fn send(&mut self, request: &[u8]) -> Result<(), Http1Error> {
        self.io.write_all(request).await.map_err(Http1Error::Lost)?;
        self.io.flush().await.map_err(Http1Error::Lost)
    }

    /// Reads more of a response head of which `received` bytes came so far.
    async fn receive(&mut self, received: usize) -> Result<usize, Http1Error> {
        let failed = match self.read_more().await {
            Ok(0) => io::Error::new(io::ErrorKind::UnexpectedEof, "closed before the head"),
            Ok(read) => return Ok(read),
            Err(error) => error,
        };
        Err(if received == 0 {
            Http1Error::Lost(failed)
        } else {
            Http1Error::Io(failed)
        })
    }
}

/// Passes over a 1xx response, which a final one follows, but refuses `101`: twinr never asks
/// to switch protocols.
fn informational(status: u16) -> Result<(), Http1Error> {
    let switching = status == 101;
    let refused = Http1Error::Malformed("101 switching protocols, never asked for");
    (!switching).then_some(()).ok_or(refused)
}

mod upgrade;

#[cfg(test)]
mod tests;
