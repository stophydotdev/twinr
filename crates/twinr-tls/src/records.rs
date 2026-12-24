use std::cell::RefCell;
use std::fmt;
use std::future::Future;
use std::io;
use std::ops::Range;
use std::pin::{Pin, pin};
use std::task::{Context, Poll, ready};

use boring::ssl::SslRef;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, ReadBuf};

use crate::connector::TlsStream;
use crate::ffi::{HEADER, wipe};
use keys::Keys;
use rules::{
    APPLICATION_DATA, BAD_RECORD, DECODE_ERROR, DECRYPT_ERROR, Failure, Heard, PROTOCOL_VERSION,
    RECORD_OVERFLOW, Rules,
};

#[cfg(feature = "fuzzing")]
pub mod fuzzing;
mod keys;
mod rules;

pub(crate) use keys::{install, log};

const ALERT: u8 = 21;
const MAX_PLAINTEXT: usize = 16 * 1024;
/// BoringSSL's `SSL3_RT_MAX_ENCRYPTED_LENGTH`.
const MAX_BODY: usize = MAX_PLAINTEXT + 320;
/// What one read of the socket takes at most.
const INBOUND: usize = 128 * 1024;
/// The largest write buffer kept for the next write.
const KEEP_OUTBOUND: usize = 4 * 1024;

thread_local! {
    /// The buffer the connections of this thread take turns to read into.
    static SPARE: RefCell<Vec<u8>> = const { RefCell::new(Vec::new()) };
}

/// A TLS connection that reads many TLS 1.3 records at once and decrypts them where they are
/// wanted, which costs less than BoringSSL's record at a time. It sends the records and alerts
/// BoringSSL sends. A connection it cannot take over, such as a TLS 1.2 one, stays BoringSSL's.
///
/// It holds a read buffer only while bytes wait in it. The stream itself must not be read or
/// written, neither before it is wrapped, as its keys may have changed since, nor after.
pub struct RecordStream<S> {
    tls: TlsStream<S>,
    own: Option<Own>,
}

struct Own {
    keys: Keys,
    rules: Rules,
    inbound: Vec<u8>,
    start: usize,
    /// Where in `inbound` decrypted data waits.
    plain: Range<usize>,
    closed: bool,
    failed: Option<Failure>,
    outbound: Vec<u8>,
    sent: usize,
    shut: bool,
}

impl<S> RecordStream<S> {
    /// Takes over `tls`, whose handshake is over, if it can.
    #[must_use]
    pub fn new(mut tls: TlsStream<S>) -> Self {
        let own = Keys::take(tls.ssl_mut()).map(Own::new);
        Self { tls, own }
    }

    /// Whether this stream, not BoringSSL, handles the connection's records.
    #[must_use]
    pub const fn took_over(&self) -> bool {
        self.own.is_some()
    }
}

impl<S> fmt::Debug for RecordStream<S> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RecordStream")
            .field("took_over", &self.took_over())
            .finish_non_exhaustive()
    }
}

impl Drop for Own {
    fn drop(&mut self) {
        self.wipe_plain(self.plain.end);
    }
}

impl Own {
    fn new(keys: Keys) -> Self {
        Self {
            keys,
            rules: Rules::default(),
            inbound: Vec::new(),
            start: 0,
            plain: 0..0,
            closed: false,
            failed: None,
            outbound: Vec::new(),
            sent: 0,
            shut: false,
        }
    }

    /// BoringSSL too leaves no plaintext behind in the buffers it frees.
    fn wipe_plain(&mut self, end: usize) {
        let plain = self.inbound.get_mut(self.plain.start..end);
        wipe(plain.unwrap_or_default());
    }

    fn hand_over(&mut self, out: &mut ReadBuf<'_>) {
        let waiting = self.inbound.get(self.plain.clone()).unwrap_or_default();
        let taken = waiting.get(..out.remaining()).unwrap_or(waiting);
        out.put_slice(taken);
        let end = self.plain.start + taken.len();
        self.wipe_plain(end);
        self.plain.start = end;
    }

    /// Opens the next record if all of it is here: application data goes to `out` when it has
    /// room, and else waits in `plain`.
    fn next_record(&mut self, ssl: &mut SslRef, out: &mut ReadBuf<'_>) -> Result<bool, Failure> {
        let waiting = self.inbound.get_mut(self.start..).unwrap_or_default();
        let Some(&[outer, major, minor, high, low]) = waiting.first_chunk::<HEADER>() else {
            return Ok(false);
        };
        if [major, minor] != [3, 3] {
            return Err(PROTOCOL_VERSION);
        }
        let length = usize::from(u16::from_be_bytes([high, low]));
        if length > MAX_BODY {
            return Err(RECORD_OVERFLOW);
        }
        let Some(record) = waiting.get_mut(..HEADER + length) else {
            return Ok(false);
        };
        let body = self.start + HEADER;
        self.start += record.len();
        let filled = out.filled().len();
        let direct = out.remaining() >= length;
        let opened = if direct {
            let written = self.keys.reading().open_into(record, out);
            written.and_then(|written| out.initialized().get(filled..filled + written))
        } else {
            self.keys.reading().open(record)
        };
        let opened = opened.ok_or(BAD_RECORD)?;
        if opened.len() > MAX_PLAINTEXT + 1 {
            return Err(RECORD_OVERFLOW);
        }
        if outer != APPLICATION_DATA {
            return Err(DECODE_ERROR);
        }
        let end = opened.iter().rposition(|byte| *byte != 0);
        let end = end.ok_or(DECRYPT_ERROR)?;
        let (content, rest) = opened.split_at(end);
        let kind = rest.first().copied().unwrap_or_default();
        self.rules.count(kind, end)?;
        if kind != APPLICATION_DATA {
            let content = content.to_vec();
            let heard = self
                .rules
                .control((kind, &content), (ssl, &mut self.keys))?;
            self.closed = heard == Heard::Closed;
        } else if direct {
            out.advance(end);
        } else {
            self.plain = body..body + end;
        }
        Ok(true)
    }

    fn poll_fill<S>(&mut self, io: &mut S, cx: &mut Context<'_>) -> Poll<io::Result<usize>>
    where
        S: AsyncRead + Unpin,
    {
        if self.inbound.capacity() < INBOUND {
            let mut buffer = SPARE.take();
            buffer.reserve_exact(INBOUND);
            buffer.extend_from_slice(self.inbound.get(self.start..).unwrap_or_default());
            self.inbound = buffer;
        } else {
            self.inbound.drain(..self.start);
        }
        self.start = 0;
        self.plain = 0..0;
        let read = pin!(io.read_buf(&mut self.inbound)).poll(cx);
        if read.is_pending() {
            let rest = self.inbound.as_slice().to_vec();
            let mut buffer = std::mem::replace(&mut self.inbound, rest);
            buffer.clear();
            SPARE.set(buffer);
            self.release_outbound();
        }
        read
    }

    fn poll_read<S>(
        &mut self,
        tls: &mut TlsStream<S>,
        cx: &mut Context<'_>,
        out: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>>
    where
        S: AsyncRead + AsyncWrite + Unpin,
    {
        let before = out.filled().len();
        let mut opened = self.open_waiting(tls.ssl_mut(), out);
        while opened.is_ok() && out.filled().len() == before && out.remaining() > 0 && !self.closed
        {
            self.closed = ready!(self.poll_fill(tls.get_mut(), cx))? == 0;
            opened = self.open_waiting(tls.ssl_mut(), out);
        }
        if let Err(failure) = opened {
            self.fail(failure, tls.get_mut(), cx);
        }
        if out.filled().len() > before {
            return Poll::Ready(Ok(()));
        }
        Poll::Ready(opened.map_err(io::Error::from))
    }

    /// Hands `out` all it has room for of the records already here.
    fn open_waiting(&mut self, ssl: &mut SslRef, out: &mut ReadBuf<'_>) -> Result<(), Failure> {
        self.failed.map_or(Ok(()), Err)?;
        self.hand_over(out);
        while out.remaining() > 0 && !self.closed && self.next_record(ssl, out)? {
            self.hand_over(out);
        }
        Ok(())
    }

    /// Tells the peer why, once, as far as the socket takes it now.
    fn fail<S>(&mut self, failure: Failure, io: &mut S, cx: &mut Context<'_>)
    where
        S: AsyncWrite + Unpin,
    {
        if self.failed.replace(failure).is_some() {
            return;
        }
        if let (Failure(Some(alert), _), false) = (failure, self.shut) {
            self.shut = self.seal(ALERT, &[2, alert]).is_some();
        }
        drop(self.poll_send(io, cx));
    }

    fn release_outbound(&mut self) {
        if self.outbound.is_empty() {
            self.outbound = Vec::new();
        }
    }

    fn seal(&mut self, kind: u8, content: &[u8]) -> Option<()> {
        if std::mem::take(&mut self.rules.update_owed) {
            self.keys.update_write(&mut self.outbound)?;
        }
        self.keys.seal(kind, content, &mut self.outbound)
    }

    fn poll_send<S>(&mut self, io: &mut S, cx: &mut Context<'_>) -> Poll<io::Result<()>>
    where
        S: AsyncWrite + Unpin,
    {
        while let Some(rest) = self.outbound.get(self.sent..)
            && !rest.is_empty()
        {
            match ready!(Pin::new(&mut *io).poll_write(cx, rest))? {
                0 => return Poll::Ready(Err(io::ErrorKind::WriteZero.into())),
                written => self.sent += written,
            }
        }
        self.outbound.clear();
        self.outbound.shrink_to(KEEP_OUTBOUND);
        self.sent = 0;
        Poll::Ready(Ok(()))
    }

    fn poll_write<S>(
        &mut self,
        io: &mut S,
        cx: &mut Context<'_>,
        bytes: &[u8],
    ) -> Poll<io::Result<usize>>
    where
        S: AsyncWrite + Unpin,
    {
        ready!(self.poll_send(io, cx))?;
        if self.shut {
            return Poll::Ready(Err(io::ErrorKind::BrokenPipe.into()));
        }
        let taken = bytes.get(..MAX_PLAINTEXT).unwrap_or(bytes);
        if taken.is_empty() {
            return Poll::Ready(Ok(0));
        }
        let sealed = self.seal(APPLICATION_DATA, taken);
        sealed.ok_or_else(|| io::Error::other("TLS record does not encrypt"))?;
        if let Poll::Ready(sent) = self.poll_send(io, cx) {
            sent?;
        }
        Poll::Ready(Ok(taken.len()))
    }
}

impl<S: AsyncRead + AsyncWrite + Unpin> AsyncRead for RecordStream<S> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        out: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let Self { tls, own } = self.get_mut();
        match own {
            Some(own) => own.poll_read(tls, cx, out),
            None => Pin::new(tls).poll_read(cx, out),
        }
    }
}

impl<S: AsyncRead + AsyncWrite + Unpin> AsyncWrite for RecordStream<S> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bytes: &[u8],
    ) -> Poll<io::Result<usize>> {
        let Self { tls, own } = self.get_mut();
        match own {
            Some(own) => own.poll_write(tls.get_mut(), cx, bytes),
            None => Pin::new(tls).poll_write(cx, bytes),
        }
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let Self { tls, own } = self.get_mut();
        let Some(own) = own else {
            return Pin::new(tls).poll_flush(cx);
        };
        ready!(own.poll_send(tls.get_mut(), cx))?;
        Pin::new(tls.get_mut()).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let Self { tls, own } = self.get_mut();
        let Some(own) = own else {
            return Pin::new(tls).poll_shutdown(cx);
        };
        if !own.shut {
            own.seal(ALERT, &[1, 0]);
            own.shut = true;
        }
        ready!(own.poll_send(tls.get_mut(), cx))?;
        Pin::new(tls.get_mut()).poll_shutdown(cx)
    }
}

#[cfg(test)]
mod tests;
