use std::num::NonZeroU32;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::task::{Context, Poll, Waker};

use bytes::{Bytes, BytesMut};
use tokio::sync::mpsc;

use super::upload::{Closing, Uploading};
use super::{Body, Client, Command, Request, Wanted};
use crate::frame::StreamId;
use crate::{Error, Field};

/// How a tunnel's stream opens and what it may send at once.
pub(super) struct Opening {
    /// What an extended `CONNECT` speaks; `None` for a tunnel to a host.
    pub(super) protocol: Option<Bytes>,
    pub(super) max_data: NonZeroU32,
    pub(super) pipe: Uploading,
}

/// Where the connection leaves what a tunnel's peer sends and tells how far its own bytes got.
/// It holds at most the stream's receive window, however small the frames it came in.
#[derive(Debug, Default)]
pub(super) struct Pipe(Mutex<State>);

#[derive(Debug, Default)]
struct State {
    unread: BytesMut,
    ended: bool,
    failed: Option<Error>,
    unsent: usize,
    open: Option<(StreamId, mpsc::WeakUnboundedSender<Command>)>,
    waker: Option<Waker>,
}

impl Pipe {
    fn lock(&self) -> MutexGuard<'_, State> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn tell(&self, change: impl FnOnce(&mut State)) {
        let mut state = self.lock();
        change(&mut state);
        let waker = state.waker.take();
        drop(state);
        waker.into_iter().for_each(Waker::wake);
    }

    pub(super) fn push(&self, bytes: &[u8]) {
        self.tell(|state| state.unread.extend_from_slice(bytes));
    }

    pub(super) fn end(&self) {
        self.tell(|state| state.ended = true);
    }

    pub(super) fn sent(&self, len: usize) {
        self.tell(|state| state.unsent = state.unsent.saturating_sub(len));
    }

    pub(super) fn open(&self, id: StreamId, commands: mpsc::WeakUnboundedSender<Command>) {
        self.tell(|state| state.open = Some((id, commands)));
    }

    pub(super) fn unsent(&self, len: usize) {
        self.lock().unsent += len;
    }

    pub(super) fn poll_open(
        &self,
        cx: &mut Context<'_>,
    ) -> Poll<Result<(StreamId, mpsc::WeakUnboundedSender<Command>), Error>> {
        self.poll(cx, |state| state.open.take())
    }

    pub(super) fn poll_sent(&self, cx: &mut Context<'_>) -> Poll<Result<(), Error>> {
        self.poll(cx, |state| (state.unsent == 0).then_some(()))
    }

    fn poll<T>(
        &self,
        cx: &mut Context<'_>,
        ready: impl FnOnce(&mut State) -> Option<T>,
    ) -> Poll<Result<T, Error>> {
        let mut state = self.lock();
        if let Some(done) = ready(&mut state) {
            return Poll::Ready(Ok(done));
        }
        if let Some(error) = &state.failed {
            return Poll::Ready(Err(error.clone()));
        }
        state.waker = Some(cx.waker().clone());
        Poll::Pending
    }

    pub(super) fn fail(&self, error: Error) {
        self.tell(|state| state.failed = Some(error));
    }

    /// Notes that the stream is gone, whatever ended it.
    pub(super) fn close(&self) {
        self.tell(|state| {
            state.failed.get_or_insert(Error::Closed);
        });
    }
}

/// A stream opened by `CONNECT`: bytes both ways beside the connection's requests. It leads to what
/// speaks a protocol (RFC 8441) from [`Client::open_tunnel`], and through a proxy to a host from
/// [`Client::connect_through`].
///
/// The peer may send one stream window of bytes nobody has read; those never count against the
/// connection's window, so an unread tunnel stops only itself. Dropping it resets the stream with
/// CANCEL, unless both sides have ended it.
#[derive(Debug)]
pub struct Tunnel {
    /// The status the peer answered `CONNECT` with; only a 2xx opened the tunnel.
    pub status: u16,
    /// The answer's header fields in the order received.
    pub headers: Vec<Field>,
    stream_id: StreamId,
    commands: mpsc::UnboundedSender<Command>,
    pipe: Arc<Pipe>,
    _reset_on_drop: Body,
}

impl Client {
    /// Whether the peer's SETTINGS allow extended `CONNECT` (RFC 8441), and it has not answered
    /// one with `HTTP_1_1_REQUIRED` since.
    #[must_use]
    pub fn allows_tunnels(&self) -> bool {
        self.shared.tunnels()
    }

    /// Opens a tunnel for `protocol`, such as `websocket`, with `request`'s fields and no
    /// `END_STREAM`; `:protocol` goes out after the persona's other pseudo-headers. No DATA frame
    /// the tunnel sends holds more than `max_data` bytes. Dropping the future resets the stream.
    ///
    /// # Errors
    ///
    /// [`Error::InvalidRequest`] when the peer does not [allow](Self::allows_tunnels) it or
    /// `request` is no `CONNECT` without a body, and what
    /// [`Client::send`] fails with. Any status is an answer, not an error.
    pub async fn open_tunnel(
        &self,
        request: Request,
        protocol: impl Into<Bytes>,
        max_data: NonZeroU32,
    ) -> Result<Tunnel, Error> {
        if !self.allows_tunnels() || request.method != "CONNECT" || !request.is_bare() {
            return Err(Error::InvalidRequest("the peer allows no such tunnel"));
        }
        self.tunnel(request, Some(protocol.into()), max_data).await
    }

    /// Opens a tunnel to `request`'s authority through this connection's peer, a proxy (RFC 9113,
    /// 8.5), with `request`'s fields. Its `:scheme` and `:path` are left out. No DATA frame the
    /// tunnel sends holds more than `max_data` bytes, or than the peer takes when that is less.
    /// Dropping the future resets the stream.
    ///
    /// # Errors
    ///
    /// [`Error::InvalidRequest`] when `request` is no `CONNECT` without a body, and what
    /// [`Client::send`] fails with. Any status is an answer, not an error.
    pub async fn connect_through(
        &self,
        request: Request,
        max_data: NonZeroU32,
    ) -> Result<Tunnel, Error> {
        if request.method != "CONNECT" || !request.is_bare() {
            return Err(Error::InvalidRequest("only a bare CONNECT opens a tunnel"));
        }
        self.tunnel(request, None, max_data).await
    }

    async fn tunnel(
        &self,
        request: Request,
        protocol: Option<Bytes>,
        max_data: NonZeroU32,
    ) -> Result<Tunnel, Error> {
        let pipe = Arc::<Pipe>::default();
        let opening = Opening {
            protocol,
            max_data,
            pipe: Uploading(Arc::new(Closing(Arc::clone(&pipe)))),
        };
        let answer = self.open(request, Wanted::Tunnel(opening)).await?;
        Ok(Tunnel {
            status: answer.status,
            headers: answer.headers,
            stream_id: answer.body.stream_id,
            commands: self.commands.clone(),
            pipe,
            _reset_on_drop: answer.body,
        })
    }
}

impl Tunnel {
    /// How many bytes [`poll_write`](Self::poll_write) took that flow control has not let out.
    #[must_use]
    pub fn unsent(&self) -> usize {
        self.pipe.lock().unsent
    }

    /// Takes all of `bytes` once the bytes taken before are out, and is ready when these are too:
    /// in frames the connection writes next. `last` ends our side of the stream with the final
    /// byte of `bytes`; nothing may be written after,
    /// and empty `bytes` end nothing.
    ///
    /// # Errors
    ///
    /// What ended the stream or the connection.
    pub fn poll_write(
        &mut self,
        cx: &mut Context<'_>,
        bytes: &mut BytesMut,
        last: bool,
    ) -> Poll<Result<(), Error>> {
        let mut state = self.pipe.lock();
        if state.unsent == 0 && bytes.is_empty() {
            return Poll::Ready(Ok(()));
        }
        if let Some(error) = &state.failed {
            return Poll::Ready(Err(error.clone()));
        }
        state.waker = Some(cx.waker().clone());
        if state.unsent == 0 {
            state.unsent = bytes.len();
            let upload = Command::Upload(self.stream_id, bytes.split().freeze(), last);
            self.commands.send(upload).map_err(|_| Error::Closed)?;
        }
        Poll::Pending
    }

    /// Appends everything that has arrived to `into` and says how much that was: zero once the
    /// peer has ended its side. What arrived before a failure is read before the failure.
    ///
    /// # Errors
    ///
    /// What ended the stream or the connection.
    pub fn poll_read(
        &mut self,
        cx: &mut Context<'_>,
        into: &mut BytesMut,
    ) -> Poll<Result<usize, Error>> {
        let mut state = self.pipe.lock();
        let read = state.unread.len();
        if read == 0 {
            state.waker = Some(cx.waker().clone());
            return match &state.failed {
                _ if state.ended => Poll::Ready(Ok(0)),
                Some(error) => Poll::Ready(Err(error.clone())),
                None => Poll::Pending,
            };
        }
        let unread = std::mem::take(&mut state.unread);
        drop(state);
        into.unsplit(unread);
        let consumed = Command::Consumed(self.stream_id, read);
        self.commands.send(consumed).ok();
        Poll::Ready(Ok(read))
    }
}
