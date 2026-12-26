use std::io;
use std::pin::Pin;
use std::task::{Context, Poll, ready};

use bytes::{Buf, BytesMut};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use twinr_h2::Tunnel;

/// An HTTP/2 tunnel read and written as a socket is. Dropping it resets the tunnel's stream, as
/// Chrome ends one. Like the socket under a connection, it belongs to one task.
pub(in crate::session) struct Tunneled {
    tunnel: Tunnel,
    unread: BytesMut,
    unsent: BytesMut,
}

impl Tunneled {
    pub(in crate::session) fn new(tunnel: Tunnel) -> Self {
        Self {
            tunnel,
            unread: BytesMut::new(),
            unsent: BytesMut::new(),
        }
    }

    /// Hands the tunnel what is unsent, and is ready once all of it has gone out.
    fn poll_send(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let sent = self.tunnel.poll_write(cx, &mut self.unsent, false);
        sent.map_err(io::Error::other)
    }
}

impl AsyncRead for Tunneled {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        out: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let Self { tunnel, unread, .. } = self.get_mut();
        if unread.is_empty() {
            ready!(tunnel.poll_read(cx, unread)).map_err(io::Error::other)?;
        }
        let taken = unread.len().min(out.remaining());
        out.put_slice(unread.get(..taken).unwrap_or_default());
        unread.advance(taken);
        if unread.is_empty() {
            *unread = BytesMut::new();
        }
        Poll::Ready(Ok(()))
    }
}

impl AsyncWrite for Tunneled {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bytes: &[u8],
    ) -> Poll<io::Result<usize>> {
        let tunneled = self.get_mut();
        ready!(tunneled.poll_send(cx))?;
        tunneled.unsent.extend_from_slice(bytes);
        if let Poll::Ready(sent) = tunneled.poll_send(cx) {
            sent?;
        }
        Poll::Ready(Ok(bytes.len()))
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.get_mut().poll_send(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.get_mut().poll_send(cx)
    }
}
