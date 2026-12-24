use std::sync::Arc;

use bytes::{Bytes, BytesMut};
use tokio::sync::mpsc;

use super::super::Charge;
use super::super::body::{BodyEvent, Events, Whole};
use super::super::slot;
use super::super::tunnel::Pipe;
use super::super::{Opening, Wanted};
use super::stream::{StreamError, malformed};
use crate::frame::ErrorCode;
use crate::{Error, Field};

/// The most a buffered body reserves up front for the bytes its `content-length` says are still
/// coming. The peer chooses that number, so past this the buffer grows only as bytes arrive.
const MAX_PRESIZE: usize = 1 << 20;

pub(super) const CANCELLED: StreamError = (ErrorCode::CANCEL, Error::Closed);

/// Copy small bodies and chunks so they cannot keep the driver's read buffer alive.
const COPY_BELOW: usize = 1024;

/// Where a response body goes once its head arrived.
pub(super) struct Inbound {
    sink: Sink,
    remaining: Option<u64>,
}

enum Sink {
    Streaming(Held),
    Buffered(Box<Buffer>),
    Tunnel(Arc<Pipe>),
}

/// A streamed body's channel, and what arrived for it since the connection last handed it over:
/// the first chunk as it came, and every later one copied onto it.
struct Held {
    events: mpsc::UnboundedSender<BodyEvent>,
    first: Option<Bytes>,
    joined: BytesMut,
    charge: Option<Charge>,
}

impl Held {
    fn hold(&mut self, chunk: Bytes) -> Result<(), StreamError> {
        let charge = self.charge.as_mut();
        if !charge.is_none_or(|charge| (charge.0)(chunk.len())) {
            return Err((ErrorCode::CANCEL, Error::BodyTooLarge(0)));
        }
        match self.first.take() {
            None if self.joined.is_empty() => self.first = Some(chunk),
            first => {
                self.joined.extend_from_slice(&first.unwrap_or_default());
                self.joined.extend_from_slice(&chunk);
            }
        }
        Ok(())
    }

    fn flush(&mut self) -> Result<(), StreamError> {
        let chunk = match self.first.take() {
            Some(first) => unpinned(first),
            None if self.joined.is_empty() => return Ok(()),
            None => self.joined.split().freeze(),
        };
        self.events
            .send(BodyEvent::Data(chunk))
            .map_err(|_| CANCELLED)
    }
}

struct Buffer {
    whole: Bytes,
    pieces: BytesMut,
    limit: usize,
    charge: Option<Charge>,
    done: slot::Sender<Result<Whole, Error>>,
}

impl Buffer {
    fn body(&mut self) -> Bytes {
        if !self.pieces.is_empty() {
            return self.pieces.split().freeze();
        }
        unpinned(std::mem::take(&mut self.whole))
    }
}

fn unpinned(chunk: Bytes) -> Bytes {
    if chunk.len() < COPY_BELOW {
        return Bytes::copy_from_slice(&chunk);
    }
    chunk
}

impl Inbound {
    /// A sink for the body as it is `wanted`, and the receiving end the response's
    /// [`Body`](super::super::Body) reads.
    pub(super) fn new(wanted: Wanted, remaining: Option<u64>) -> (Self, Events) {
        let (sink, events) = match wanted {
            Wanted::Tunnel(Opening { pipe, .. }) => {
                (Sink::Tunnel(Arc::clone(&pipe.0.0)), Events::Tunnel)
            }
            Wanted::Streamed(charge) => {
                let (events, listener) = mpsc::unbounded_channel();
                let held = Held {
                    events,
                    first: None,
                    joined: BytesMut::new(),
                    charge,
                };
                (Sink::Streaming(held), Events::Streaming(listener))
            }
            Wanted::Buffered(limit, charge) => {
                let (done, listener) = slot::channel();
                let collected = Box::new(Buffer {
                    whole: Bytes::new(),
                    pieces: BytesMut::new(),
                    limit,
                    charge,
                    done,
                });
                (Sink::Buffered(collected), Events::Buffered(listener))
            }
        };
        (Self { sink, remaining }, events)
    }

    pub(super) fn is_buffered(&self) -> bool {
        matches!(self.sink, Sink::Buffered(_))
    }

    pub(super) fn count(&mut self, len: usize, end: bool) -> Result<(), StreamError> {
        let Some(remaining) = &mut self.remaining else {
            return Ok(());
        };
        let left = u64::try_from(len)
            .ok()
            .and_then(|len| remaining.checked_sub(len));
        *remaining = left.ok_or(malformed("DATA beyond content-length"))?;
        if end && *remaining > 0 {
            return Err(malformed("body shorter than content-length"));
        }
        Ok(())
    }

    pub(super) fn push(&mut self, chunk: Bytes) -> Result<(), StreamError> {
        if chunk.is_empty() {
            return Ok(());
        }
        let buffer = match &mut self.sink {
            Sink::Streaming(held) => return held.hold(chunk),
            Sink::Tunnel(pipe) => {
                pipe.push(&chunk);
                return Ok(());
            }
            Sink::Buffered(buffer) => buffer,
        };
        buffer.done.arrived();
        let held = buffer.whole.len() + buffer.pieces.len();
        let charged = |charge: &mut Charge| (charge.0)(chunk.len());
        if chunk.len() > buffer.limit.saturating_sub(held)
            || !buffer.charge.as_mut().is_none_or(charged)
        {
            return Err((ErrorCode::CANCEL, Error::BodyTooLarge(buffer.limit)));
        }
        let expected = self.remaining.and_then(|left| usize::try_from(left).ok());
        if held == 0 && expected.is_none_or(|left| left == 0) {
            buffer.whole = chunk;
            return Ok(());
        }
        if buffer.pieces.is_empty() {
            let room = buffer.limit - held - chunk.len();
            let expected = expected.unwrap_or(0).min(room).min(MAX_PRESIZE);
            buffer.pieces.reserve(held + chunk.len() + expected);
            buffer
                .pieces
                .extend_from_slice(&std::mem::take(&mut buffer.whole));
        }
        buffer.pieces.extend_from_slice(&chunk);
        Ok(())
    }

    /// Notes that part of a DATA frame for this body arrived, before the frame is whole.
    pub(super) fn touch(&self) {
        if let Sink::Buffered(buffer) = &self.sink {
            buffer.done.arrived();
        }
    }

    /// Hands a streamed body what arrived for it since the last call.
    pub(super) fn flush(&mut self) -> Result<(), StreamError> {
        match &mut self.sink {
            Sink::Streaming(held) => held.flush(),
            Sink::Buffered(_) | Sink::Tunnel(_) => Ok(()),
        }
    }

    pub(super) fn end(self, trailers: Option<Vec<Field>>) {
        match self.sink {
            Sink::Streaming(mut held) => {
                drop(held.flush());
                drop(held.events.send(BodyEvent::End(trailers)));
            }
            Sink::Buffered(mut buffer) => {
                let body = buffer.body();
                drop(buffer.done.send(Ok(Whole { body, trailers })));
            }
            Sink::Tunnel(pipe) => pipe.end(),
        }
    }

    pub(super) fn fail(self, error: Error) {
        match self.sink {
            Sink::Streaming(mut held) => {
                drop(held.flush());
                drop(held.events.send(BodyEvent::Failed(error)));
            }
            Sink::Buffered(buffer) => drop(buffer.done.send(Err(error))),
            Sink::Tunnel(pipe) => pipe.fail(error),
        }
    }
}

#[cfg(test)]
mod tests;
