//! The future that runs a connection: it owns the transport and moves bytes both ways.

use std::future::Future;
use std::io;
use std::pin::{Pin, pin};
use std::task::{Context, Poll, ready};

use bytes::{Buf, BytesMut};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite};
use tokio::sync::mpsc;

use super::Command;
use super::conn::{Conn, refuse};
use crate::Error;

const READ_CHUNK: usize = 16 * 1024;
const COMMAND_BUDGET: usize = 64;
/// Reading pauses while this much is waiting for the socket, so a peer that floods PINGs
/// without reading cannot grow our buffer forever.
const READ_PAUSE: usize = 1 << 20;

/// Runs one connection; spawn it. It owns the transport and all connection state, so no lock
/// guards anything.
///
/// It resolves to `Ok(())` once every handle and body is dropped and every stream finished,
/// or once the peer's GOAWAY drained the last stream, and to the connection's error otherwise.
#[must_use = "a connection does nothing unless its driver is polled"]
pub struct Driver<T> {
    io: T,
    conn: Conn,
    commands: mpsc::UnboundedReceiver<Command>,
    read_buf: BytesMut,
    closing: Option<Result<(), Error>>,
    commands_closed: bool,
    unflushed: bool,
}

impl<T> Driver<T> {
    pub(super) fn new(io: T, conn: Conn, commands: mpsc::UnboundedReceiver<Command>) -> Self {
        Self {
            io,
            conn,
            commands,
            read_buf: BytesMut::new(),
            closing: None,
            commands_closed: false,
            unflushed: false,
        }
    }
}

impl<T: AsyncRead + AsyncWrite + Unpin> Future for Driver<T> {
    type Output = Result<(), Error>;

    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        let driver = self.get_mut();
        while driver.closing.is_none() && driver.step(cx) {}
        driver.poll_close(cx)
    }
}

impl<T: AsyncRead + AsyncWrite + Unpin> Driver<T> {
    /// One pass over every source of work; true when anything happened.
    ///
    /// New requests open before the read, so a request sent before the first pass goes out
    /// right after the preface, ahead of any SETTINGS ACK, as Chromium sends it. Slots that
    /// frames free open after the read, once every frame in it applied.
    fn step(&mut self, cx: &mut Context<'_>) -> bool {
        let mut handled = 0;
        while handled < COMMAND_BUDGET
            && !self.commands_closed
            && let Poll::Ready(command) = self.commands.poll_recv(cx)
        {
            handled += 1;
            match command {
                Some(command) => self.conn.command(command),
                None => self.commands_closed = true,
            }
        }
        self.conn.open_queued();
        let read = self.poll_read(cx);
        if self.closing.is_some() {
            return true;
        }
        self.conn.open_queued();
        self.conn.flush_bodies();
        let written = match self.write_out(cx) {
            Ok(progress) => progress,
            Err(error) => {
                self.peer_gone(Some(Error::Io(error.into())));
                return true;
            }
        };
        let unwanted = self.commands_closed || self.conn.is_draining();
        if unwanted && self.conn.is_idle() {
            self.close(Ok(()));
        }
        handled > 0 || read || written
    }

    fn poll_read(&mut self, cx: &mut Context<'_>) -> bool {
        if self.conn.out.len() >= READ_PAUSE {
            return false;
        }
        self.read_buf.reserve(READ_CHUNK);
        let Poll::Ready(read) = pin!(self.io.read_buf(&mut self.read_buf)).poll(cx) else {
            return false;
        };
        match read {
            Ok(0) if self.conn.is_idle() => self.peer_gone(None),
            Ok(0) => self.peer_gone(Some(
                self.conn.peer_go_away.map_or(Error::Closed, Error::GoAway),
            )),
            Ok(_) => {
                let applied = self.conn.on_bytes(&mut self.read_buf);
                applied.unwrap_or_else(|error| self.fail(error));
            }
            Err(error) => self.peer_gone(Some(Error::Io(error.into()))),
        }
        true
    }

    /// The transport closed or failed, so nothing still queued for it can arrive.
    fn peer_gone(&mut self, error: Option<Error>) {
        self.conn.out.clear();
        self.close(error.map_or(Ok(()), Err));
    }

    fn fail(&mut self, error: Error) {
        if let Error::Protocol { code, .. } = error {
            self.conn.go_away(code);
        }
        self.close(Err(error));
    }

    /// Ends the connection. Every stream and waiting request fails now, so none waits on the
    /// GOAWAY or shutdown that follows, which a peer that stopped reading can block forever.
    fn close(&mut self, result: Result<(), Error>) {
        self.conn
            .fail_all(result.as_ref().err().unwrap_or(&Error::Closed));
        self.commands.close();
        while let Ok(command) = self.commands.try_recv() {
            reject(command);
        }
        self.closing = Some(result);
    }

    fn write_out(&mut self, cx: &mut Context<'_>) -> io::Result<bool> {
        let mut progress = false;
        while !self.conn.out.is_empty()
            && let Poll::Ready(written) = Pin::new(&mut self.io).poll_write(cx, &self.conn.out)
        {
            match written? {
                0 => return Err(io::ErrorKind::WriteZero.into()),
                written => self.conn.out.advance(written),
            }
            self.unflushed = true;
            progress = true;
        }
        if self.unflushed
            && self.conn.out.is_empty()
            && let Poll::Ready(flushed) = Pin::new(&mut self.io).poll_flush(cx)
        {
            flushed?;
            self.unflushed = false;
        }
        Ok(progress)
    }

    fn poll_close(&mut self, cx: &mut Context<'_>) -> Poll<Result<(), Error>> {
        let Some(result) = self.closing.clone() else {
            return Poll::Pending;
        };
        if self.write_out(cx).is_err() {
            self.conn.out.clear();
        }
        if !self.conn.out.is_empty() {
            return Poll::Pending;
        }
        ready!(Pin::new(&mut self.io).poll_shutdown(cx)).ok();
        Poll::Ready(result)
    }
}

fn reject(command: Command) {
    if let Command::Open(open) = command {
        refuse(open.respond);
    }
}
