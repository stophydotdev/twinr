use std::cell::Cell;
use std::io::{self, IoSlice};
use std::pin::{Pin, pin};
use std::task::{Context, Poll, ready};

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, ReadBuf};
use tokio::net::TcpStream;

/// BoringSSL reads each TLS record in two calls, its 5-byte header and then its body, so the
/// socket is read through a buffer this large to take several records per read.
const READ_AHEAD: usize = 64 * 1024;

thread_local! {
    /// The buffer the last connection read on this thread emptied, for the next one to fill.
    static SPARE: Cell<Vec<u8>> = const { Cell::new(Vec::new()) };
}

fn spare() -> Vec<u8> {
    let mut buffer = SPARE.try_with(Cell::take).unwrap_or_default();
    buffer.reserve_exact(READ_AHEAD);
    buffer
}

fn give_back(mut buffer: Vec<u8>) {
    buffer.clear();
    SPARE.try_with(|kept| kept.set(buffer)).ok();
}

/// A connection's TCP stream, read through a buffer that exists only while bytes wait in it: a
/// busy connection takes many TLS records per socket read, an idle one holds nothing.
#[derive(Debug)]
pub(super) struct Wire {
    tcp: TcpStream,
    ahead: Vec<u8>,
    start: usize,
}

impl Wire {
    pub(super) const fn new(tcp: TcpStream) -> Self {
        Self {
            tcp,
            ahead: Vec::new(),
            start: 0,
        }
    }

    fn poll_fill(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let mut chunk = spare();
        let read = pin!(self.tcp.read_buf(&mut chunk)).poll(cx);
        if matches!(read, Poll::Ready(Ok(1..))) {
            self.ahead = chunk;
        } else {
            give_back(chunk);
        }
        read.map_ok(drop)
    }
}

impl AsyncRead for Wire {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        out: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let wire = self.get_mut();
        if wire.ahead.is_empty() && out.remaining() >= READ_AHEAD {
            return Pin::new(&mut wire.tcp).poll_read(cx, out);
        }
        if wire.ahead.is_empty() {
            ready!(wire.poll_fill(cx))?;
        }
        let waiting = wire.ahead.get(wire.start..).unwrap_or_default();
        let taken = waiting.get(..out.remaining()).unwrap_or(waiting);
        out.put_slice(taken);
        wire.start += taken.len();
        if wire.start == wire.ahead.len() {
            give_back(std::mem::take(&mut wire.ahead));
            wire.start = 0;
        }
        Poll::Ready(Ok(()))
    }
}

impl AsyncWrite for Wire {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bytes: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.get_mut().tcp).poll_write(cx, bytes)
    }

    fn poll_write_vectored(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        slices: &[IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.get_mut().tcp).poll_write_vectored(cx, slices)
    }

    fn is_write_vectored(&self) -> bool {
        self.tcp.is_write_vectored()
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().tcp).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().tcp).poll_shutdown(cx)
    }
}

#[cfg(test)]
mod tests {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::{TcpListener, TcpStream};

    use super::{READ_AHEAD, Wire};

    #[tokio::test]
    async fn small_reads_come_from_one_socket_read_and_an_idle_wire_holds_no_buffer() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let tcp = TcpStream::connect(listener.local_addr().unwrap()).await;
        let mut wire = Wire::new(tcp.unwrap());
        let (mut peer, _) = listener.accept().await.unwrap();
        let sent: Vec<u8> = (0..3 * READ_AHEAD)
            .map(|at| u8::try_from(at % 251).unwrap())
            .collect();
        peer.write_all(&sent[..10]).await.unwrap();
        let mut header = [0; 5];
        wire.read_exact(&mut header).await.unwrap();
        assert_eq!(header, sent[..5]);
        assert_eq!(wire.ahead.len() - wire.start, 5);
        let mut rest = [0; 5];
        wire.read_exact(&mut rest).await.unwrap();
        assert_eq!(rest, sent[5..10]);
        assert_eq!(wire.ahead.capacity(), 0);
        peer.write_all(&sent[10..]).await.unwrap();
        drop(peer);
        let mut received = sent[..10].to_vec();
        wire.read_to_end(&mut received).await.unwrap();
        assert_eq!(received, sent);
        assert_eq!(wire.ahead.capacity(), 0);
    }
}
