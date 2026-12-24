use std::cell::RefCell;
use std::io::{self, IoSlice};
use std::pin::Pin;
use std::task::{Context, Poll, ready};

use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::net::TcpStream;

/// BoringSSL reads each TLS record in two calls, its 5-byte header and then its body, so the
/// socket is read through a buffer this large to take several records per read.
const READ_AHEAD: usize = 64 * 1024;

/// Bytes left over from a socket read past which the thread's scratch buffer itself is kept, as
/// a bulk download leaves most of each read, rather than copied out.
const KEEP_SCRATCH: usize = 16 * 1024;

thread_local! {
    /// Where each socket read on this thread lands: one buffer, reused and so warm in cache,
    /// in place of a fresh allocation per read.
    static SCRATCH: RefCell<Vec<u8>> = const { RefCell::new(Vec::new()) };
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

    /// Reads the socket once into the thread's scratch buffer, hands `out` what fits and keeps
    /// the rest.
    fn poll_fill(&mut self, cx: &mut Context<'_>, out: &mut ReadBuf<'_>) -> Poll<io::Result<()>> {
        loop {
            ready!(self.tcp.poll_read_ready(cx))?;
            match SCRATCH.with_borrow_mut(|scratch| self.read_through(scratch, out)) {
                Ok(()) => return Poll::Ready(Ok(())),
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => (),
                Err(error) => return Poll::Ready(Err(error)),
            }
        }
    }

    /// One socket read into `scratch`: `out` gets what fits, and the rest is kept, copied into a
    /// buffer its size or, when most of the read is left, as `scratch` itself.
    fn read_through(&mut self, scratch: &mut Vec<u8>, out: &mut ReadBuf<'_>) -> io::Result<()> {
        scratch.resize(READ_AHEAD, 0);
        let read = self.tcp.try_read(scratch)?;
        let got = scratch.get(..read).unwrap_or_default();
        let (given, rest) = got.split_at(got.len().min(out.remaining()));
        out.put_slice(given);
        if rest.len() >= KEEP_SCRATCH {
            let start = given.len();
            let mut kept = std::mem::take(scratch);
            kept.truncate(read);
            (self.ahead, self.start) = (kept, start);
        } else if !rest.is_empty() {
            (self.ahead, self.start) = (rest.to_vec(), 0);
        }
        Ok(())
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
            return wire.poll_fill(cx, out);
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

    use super::{KEEP_SCRATCH, READ_AHEAD, Wire};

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

    #[tokio::test]
    async fn record_sized_reads_keep_only_what_waits_and_lose_no_byte() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let tcp = TcpStream::connect(listener.local_addr().unwrap()).await;
        let mut wire = Wire::new(tcp.unwrap());
        let (mut peer, _) = listener.accept().await.unwrap();
        let small: Vec<u8> = (0..1_000_u32).map(|at| at.to_le_bytes()[0]).collect();
        peer.write_all(&small).await.unwrap();
        let mut header = [0; 5];
        wire.read_exact(&mut header).await.unwrap();
        assert_eq!(header, small[..5]);
        assert!(
            wire.ahead.capacity() < KEEP_SCRATCH,
            "{}",
            wire.ahead.capacity()
        );
        let mut body = vec![0; small.len() - 5];
        wire.read_exact(&mut body).await.unwrap();
        assert_eq!(body, small[5..]);
        assert_eq!(wire.ahead.capacity(), 0);
        let bulk: Vec<u8> = (0..5 * READ_AHEAD)
            .map(|at| u8::try_from(at % 253).unwrap())
            .collect();
        let writer = tokio::spawn(write_all(peer, bulk.clone()));
        let received = read_in_records(&mut wire, bulk.len()).await;
        writer.await.unwrap();
        assert_eq!(received, bulk);
        assert_eq!(wire.ahead.capacity(), 0);
    }

    async fn write_all(mut peer: TcpStream, bytes: Vec<u8>) {
        peer.write_all(&bytes).await.unwrap();
    }

    /// Reads `length` bytes as BoringSSL does, a TLS record's worth at a time.
    async fn read_in_records(wire: &mut Wire, length: usize) -> Vec<u8> {
        let mut received = Vec::new();
        let mut record = vec![0; 16 * 1024 + 5];
        while received.len() < length {
            let want = record.len().min(length - received.len());
            let read = wire.read(&mut record[..want]).await.unwrap();
            received.extend_from_slice(&record[..read]);
        }
        received
    }
}
