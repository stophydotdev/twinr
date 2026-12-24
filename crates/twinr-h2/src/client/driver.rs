use std::future::Future;
use std::io;
use std::pin::{Pin, pin};
use std::task::{Context, Poll};
use std::time::Duration;

use bytes::{Buf, BytesMut};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite};
use tokio::sync::mpsc;
use tokio::time::{Sleep, sleep};

use super::Command;
use super::conn::{Conn, refuse};
use crate::Error;

/// Room for one whole TLS record, 16 KiB and its overhead.
const READ_CHUNK: usize = 16 * 1024 + 320;
const COMMAND_BUDGET: usize = 64;
const READ_PAUSE: usize = 1 << 20;

/// How long a closing connection may take to write what it still holds, its GOAWAY included,
/// and shut down. Past it the transport is dropped, so a peer that stops reading cannot keep the
/// driver alive.
pub(super) const CLOSE_DEADLINE: Duration = Duration::from_secs(5);

/// The most frames one poll handles before the driver yields to the runtime, so a peer
/// sending frames faster than they are handled cannot starve other tasks on its thread.
pub(super) const FRAMES_PER_POLL: usize = 1_024;

/// Runs one connection; spawn it.
///
/// It resolves to `Ok(())` once every handle and body is dropped and every stream finished,
/// or once the peer's GOAWAY drained the last stream, and to the connection's error otherwise.
#[must_use = "a connection does nothing unless its driver is polled"]
pub struct Driver<T> {
    io: T,
    conn: Conn,
    commands: mpsc::UnboundedReceiver<Command>,
    read_buf: BytesMut,
    frames_left: usize,
    unflushed: bool,
    deferred: bool,
    phase: Phase,
}

enum Phase {
    Open,
    Unwanted,
    Closing {
        result: Result<(), Error>,
        close_by: Option<Pin<Box<Sleep>>>,
    },
}

impl<T> Driver<T> {
    pub(super) fn new(io: T, conn: Conn, commands: mpsc::UnboundedReceiver<Command>) -> Self {
        Self {
            io,
            conn,
            commands,
            read_buf: BytesMut::new(),
            frames_left: FRAMES_PER_POLL,
            unflushed: false,
            deferred: false,
            phase: Phase::Open,
        }
    }
}

#[cfg(test)]
impl<T> Driver<T> {
    /// Bytes the connection holds, the streams it tracks and the frames its latest poll
    /// handled, for tests that bound them.
    pub(super) fn held(&self) -> (usize, usize, usize) {
        let (bytes, streams) = self.conn.held();
        let frames = FRAMES_PER_POLL - self.frames_left;
        (bytes + self.read_buf.len(), streams, frames)
    }

    /// Bytes the connection's buffers have allocated, used or not.
    pub(super) fn allocated(&self) -> usize {
        self.read_buf.capacity() + self.conn.allocated()
    }
}

impl<T: AsyncRead + AsyncWrite + Unpin> Future for Driver<T> {
    type Output = Result<(), Error>;

    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        let driver = self.get_mut();
        if !driver.deferred
            && matches!(driver.phase, Phase::Open)
            && !driver.conn.is_idle()
            && driver.conn.out.is_empty()
            && !driver.commands.is_empty()
            && pin!(tokio::task::yield_now()).poll(cx).is_pending()
        {
            driver.deferred = true;
            return Poll::Pending;
        }
        driver.deferred = false;
        driver.frames_left = FRAMES_PER_POLL;
        while !driver.is_closing() && driver.frames_left > 0 && driver.step(cx) {}
        driver.conn.note_idle();
        if !driver.is_closing() && driver.frames_left == 0 {
            cx.waker().wake_by_ref();
        }
        driver.poll_close(cx)
    }
}

impl<T> Driver<T> {
    const fn is_closing(&self) -> bool {
        matches!(self.phase, Phase::Closing { .. })
    }
}

impl<T: AsyncRead + AsyncWrite + Unpin> Driver<T> {
    /// A request sent before the first pass goes out right after the preface, ahead of any
    /// SETTINGS ACK, as Chromium sends it.
    fn step(&mut self, cx: &mut Context<'_>) -> bool {
        let mut handled = 0;
        while handled < COMMAND_BUDGET
            && matches!(self.phase, Phase::Open)
            && let Poll::Ready(command) = self.commands.poll_recv(cx)
        {
            handled += 1;
            match command {
                Some(command) => self.conn.command(command),
                None => self.phase = Phase::Unwanted,
            }
        }
        self.conn.open_queued();
        let read = self.poll_read(cx);
        if self.is_closing() {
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
        let unwanted = matches!(self.phase, Phase::Unwanted) || self.conn.is_draining();
        if unwanted && self.conn.is_idle() {
            self.close(Ok(()));
        }
        handled > 0 || read || written
    }

    fn poll_read(&mut self, cx: &mut Context<'_>) -> bool {
        if self.conn.out.len() >= READ_PAUSE {
            return false;
        }
        let before = self.frames_left;
        self.on_bytes();
        self.is_closing() || self.frames_left < before || self.poll_io(cx)
    }

    fn poll_io(&mut self, cx: &mut Context<'_>) -> bool {
        self.read_buf.reserve(READ_CHUNK);
        let Poll::Ready(read) = pin!(self.io.read_buf(&mut self.read_buf)).poll(cx) else {
            self.release_idle_buffers();
            return false;
        };
        match read {
            Ok(0) if self.conn.is_idle() => self.peer_gone(None),
            Ok(0) => self.peer_gone(Some(
                self.conn.peer_go_away.map_or(Error::Closed, Error::GoAway),
            )),
            Ok(_) => self.on_bytes(),
            Err(error) => self.peer_gone(Some(Error::Io(error.into()))),
        }
        true
    }

    /// Frees the buffers of a connection with no request open but tunnels; one with requests
    /// keeps them for its next read.
    fn release_idle_buffers(&mut self) {
        if self.conn.only_tunnels() && self.read_buf.is_empty() {
            self.read_buf = BytesMut::new();
            self.conn.release_buffers();
        }
    }

    fn on_bytes(&mut self) {
        let applied = self
            .conn
            .on_bytes(&mut self.read_buf, &mut self.frames_left);
        applied.unwrap_or_else(|error| self.fail(error));
    }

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

    fn close(&mut self, result: Result<(), Error>) {
        self.conn
            .fail_all(result.as_ref().err().unwrap_or(&Error::Closed));
        self.commands.close();
        while let Ok(command) = self.commands.try_recv() {
            reject(command);
        }
        self.phase = Phase::Closing {
            result,
            close_by: None,
        };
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
        if !self.is_closing() {
            return Poll::Pending;
        }
        if self.write_out(cx).is_err() {
            self.conn.out.clear();
        }
        let shut = self.conn.out.is_empty() && Pin::new(&mut self.io).poll_shutdown(cx).is_ready();
        let Phase::Closing { result, close_by } = &mut self.phase else {
            return Poll::Pending;
        };
        if shut {
            return Poll::Ready(result.clone());
        }
        let close_by = close_by.get_or_insert_with(|| Box::pin(sleep(CLOSE_DEADLINE)));
        close_by.as_mut().poll(cx).map(|()| result.clone())
    }
}

fn reject(command: Command) {
    if let Command::Open(open) = command {
        refuse(open.respond);
    }
}
