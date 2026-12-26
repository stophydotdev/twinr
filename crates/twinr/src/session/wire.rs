use std::future::Future;
use std::io::{self, IoSlice};
use std::mem::MaybeUninit;
use std::pin::{Pin, pin};
use std::task::{Context, Poll, ready};

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, ReadBuf};
use tokio::net::TcpStream;
use twinr_tls::RecordStream;

use crate::http1::Stream;
pub(super) use tunnel::Tunneled;

/// BoringSSL reads each TLS record in two calls, its 5-byte header and then its body, so the
/// socket is read through a buffer this large to take several records per read.
const READ_AHEAD: usize = 64 * 1024;
/// The most one read of a stream that is no socket takes: a TLS record's content.
const RECORD: usize = 16 * 1024;

/// What a connection's bytes travel in.
pub(super) enum Carrier {
    /// A socket to the server, or to a proxy that tunnels the rest of it.
    Tcp(TcpStream),
    /// A TLS connection to a proxy, tunnelling the rest of it.
    Tls(Box<RecordStream<Wire>>),
    /// A stream of the HTTP/2 connection to a proxy.
    Tunnel(Box<Tunneled>),
}

impl Carrier {
    fn stream(&mut self) -> Pin<&mut dyn Stream> {
        match self {
            Self::Tcp(tcp) => Pin::new(tcp),
            Self::Tls(tls) => Pin::new(&mut **tls),
            Self::Tunnel(tunnel) => Pin::new(&mut **tunnel),
        }
    }
}

/// The stream under a connection, read through a buffer that exists only while bytes wait in it: a
/// busy connection takes many TLS records per socket read, an idle one holds nothing.
pub(super) struct Wire {
    carrier: Carrier,
    ahead: Vec<u8>,
    start: usize,
}

impl Wire {
    pub(super) const fn new(carrier: Carrier) -> Self {
        Self {
            carrier,
            ahead: Vec::new(),
            start: 0,
        }
    }

    fn poll_fill(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if let Carrier::Tcp(tcp) = &mut self.carrier {
            ready!(tcp.poll_read_ready(cx))?;
            let mut chunk = Vec::with_capacity(READ_AHEAD);
            ready!(pin!(tcp.read_buf(&mut chunk)).poll(cx))?;
            self.ahead = chunk;
            return Poll::Ready(Ok(()));
        }
        let mut chunk = [MaybeUninit::uninit(); RECORD];
        let mut chunk = ReadBuf::uninit(&mut chunk);
        ready!(self.carrier.stream().poll_read(cx, &mut chunk))?;
        self.ahead = chunk.filled().to_vec();
        Poll::Ready(Ok(()))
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
            return wire.carrier.stream().poll_read(cx, out);
        }
        if wire.ahead.is_empty() {
            ready!(wire.poll_fill(cx))?;
        }
        let waiting = wire.ahead.get(wire.start..).unwrap_or_default();
        let taken = waiting.get(..out.remaining()).unwrap_or(waiting);
        out.put_slice(taken);
        wire.start += taken.len();
        if wire.start == wire.ahead.len() {
            (wire.ahead, wire.start) = (Vec::new(), 0);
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
        self.get_mut().carrier.stream().poll_write(cx, bytes)
    }

    fn poll_write_vectored(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        slices: &[IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        self.get_mut()
            .carrier
            .stream()
            .poll_write_vectored(cx, slices)
    }

    fn is_write_vectored(&self) -> bool {
        matches!(&self.carrier, Carrier::Tcp(tcp) if tcp.is_write_vectored())
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.get_mut().carrier.stream().poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.get_mut().carrier.stream().poll_shutdown(cx)
    }
}

mod tunnel;

#[cfg(test)]
mod tests {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::{TcpListener, TcpStream};

    use super::{Carrier, READ_AHEAD, Wire};

    #[tokio::test]
    async fn small_reads_come_from_one_socket_read_and_an_idle_wire_holds_no_buffer() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let tcp = TcpStream::connect(listener.local_addr().unwrap()).await;
        let mut wire = Wire::new(Carrier::Tcp(tcp.unwrap()));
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
