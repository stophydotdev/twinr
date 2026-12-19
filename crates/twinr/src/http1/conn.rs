use std::fmt;
use std::io;
use std::pin::Pin;
use std::task::{Context, Waker};

use bytes::BytesMut;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};

use super::Http1Error;
use super::body::{Body, Park};
use super::parse::Head;

const READ: usize = 16 * 1024;

pub(crate) trait Stream: AsyncRead + AsyncWrite + Send + Unpin {}

impl<T: AsyncRead + AsyncWrite + Send + Unpin> Stream for T {}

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

    /// Checked without waiting, as Chrome checks a pooled socket with `IsConnectedAndIdle`.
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

    pub(crate) async fn exchange(
        mut self,
        park: Park,
        request: &[u8],
        head_request: bool,
    ) -> Result<(Head, Body), Http1Error> {
        self.io.write_all(request).await.map_err(Http1Error::Lost)?;
        self.io.flush().await.map_err(Http1Error::Lost)?;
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

fn informational(status: u16) -> Result<(), Http1Error> {
    let switching = status == 101;
    let refused = Http1Error::Malformed("101 switching protocols, never asked for");
    (!switching).then_some(()).ok_or(refused)
}

#[cfg(test)]
mod tests;
