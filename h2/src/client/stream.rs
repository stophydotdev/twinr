//! One stream's state inside the driver, and the flow-control windows it keeps.

use bytes::{Bytes, BytesMut};
use tokio::sync::mpsc;

use super::message::BodyEvent;
use super::{Request, Responder};
use crate::Error;
use crate::frame::{Data, Frame, MAX_31_BIT, StreamId, WindowIncrement};

/// What the peer's side of a stream is waiting to deliver.
pub(super) enum Remote {
    AwaitingHead(Responder),
    Streaming(Inbound),
    Closed,
}

/// A response body on its way to the [`Body`](super::Body) reading it.
pub(super) struct Inbound {
    pub(super) events: mpsc::UnboundedSender<BodyEvent>,
    /// Bytes still due under `content-length`; `None` when it gives none or the response has no
    /// content (RFC 9113 section 8.1.1).
    pub(super) remaining: Option<u64>,
}

impl Inbound {
    /// Counts `len` body bytes against `content-length` and, at the end, checks none are missing.
    pub(super) fn count(&mut self, len: usize, end: bool) -> Result<(), &'static str> {
        let Some(remaining) = &mut self.remaining else {
            return Ok(());
        };
        *remaining = u64::try_from(len)
            .ok()
            .and_then(|len| remaining.checked_sub(len))
            .ok_or("DATA beyond content-length")?;
        if end && *remaining > 0 {
            return Err("body shorter than content-length");
        }
        Ok(())
    }
}

pub(super) struct Stream {
    pub(super) remote: Remote,
    pub(super) local_closed: bool,
    pub(super) head_request: bool,
    pub(super) send_window: i64,
    pub(super) recv: RecvWindow,
    pending: Bytes,
}

/// What the connection lets one round of DATA frames use.
pub(super) struct SendBudget<'a> {
    pub(super) window: &'a mut i64,
    pub(super) out: &'a mut BytesMut,
    pub(super) max_frame_size: u32,
}

impl Stream {
    pub(super) fn new(
        respond: Responder,
        request: Request,
        send_window: u32,
        recv_window: u32,
    ) -> Self {
        Self {
            remote: Remote::AwaitingHead(respond),
            local_closed: request.body.is_empty(),
            head_request: request.method == "HEAD",
            send_window: i64::from(send_window),
            recv: RecvWindow::new(recv_window),
            pending: request.body,
        }
    }

    /// Whether the caller stopped waiting for a head that has not arrived.
    pub(super) fn is_cancelled(&self) -> bool {
        matches!(&self.remote, Remote::AwaitingHead(respond) if respond.is_closed())
    }

    pub(super) const fn is_closed(&self) -> bool {
        self.local_closed && matches!(self.remote, Remote::Closed)
    }

    pub(super) fn wants_to_send(&self) -> bool {
        !self.pending.is_empty()
    }

    /// Sends one DATA frame of the request body, as far as both windows and the frame size
    /// allow. True when a frame went out.
    pub(super) fn send_data(&mut self, stream_id: StreamId, budget: &mut SendBudget<'_>) -> bool {
        let allowed = self
            .send_window
            .min(*budget.window)
            .min(i64::from(budget.max_frame_size));
        let len = usize::try_from(allowed)
            .unwrap_or(0)
            .min(self.pending.len());
        if len == 0 {
            return false;
        }
        let payload = self.pending.split_to(len);
        let end_stream = self.pending.is_empty();
        Frame::Data(Data {
            stream_id,
            payload,
            end_stream,
            pad_len: None,
        })
        .encode(budget.out);
        let sent = i64::try_from(len).unwrap_or(i64::MAX);
        self.send_window -= sent;
        *budget.window -= sent;
        self.local_closed = end_stream;
        true
    }

    /// Tells whoever waits on the stream that it failed.
    pub(super) fn fail(self, error: Error) {
        match self.remote {
            Remote::AwaitingHead(respond) => {
                respond.send(Err(error)).ok();
            }
            Remote::Streaming(inbound) => {
                inbound.events.send(BodyEvent::Failed(error)).ok();
            }
            Remote::Closed => {}
        }
    }
}

/// A receive window: what the peer may still send, and what was consumed but not yet given
/// back. Consumed bytes go back in one `WINDOW_UPDATE` once more than half the window is owed,
/// the threshold Chromium uses for both stream and connection windows.
pub(super) struct RecvWindow {
    available: i64,
    owed: i64,
    size: i64,
}

impl RecvWindow {
    pub(super) fn new(size: u32) -> Self {
        Self {
            available: i64::from(size),
            owed: 0,
            size: i64::from(size),
        }
    }

    /// Counts `len` received bytes against the window; false when the peer overran it.
    pub(super) fn take(&mut self, len: usize) -> bool {
        self.available -= i64::try_from(len).unwrap_or(i64::MAX);
        self.available >= 0
    }

    /// Gives `len` consumed bytes back, returning the increment to send once it is due.
    pub(super) fn release(&mut self, len: usize) -> Option<WindowIncrement> {
        self.owed += i64::try_from(len).unwrap_or(0);
        if self.owed <= self.size / 2 {
            return None;
        }
        let increment = u32::try_from(self.owed.min(i64::from(MAX_31_BIT))).ok()?;
        self.owed -= i64::from(increment);
        self.available += i64::from(increment);
        WindowIncrement::new(increment)
    }
}
