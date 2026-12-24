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
            Wanted::Tunnel(Opening { pipe, .. }) => (Sink::Tunnel(pipe), Events::Tunnel),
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
mod tests {
    use bytes::{Bytes, BytesMut};

    use super::super::super::Wanted;
    use super::super::super::body::{Events, Whole};
    use super::{COPY_BELOW, Inbound};
    use crate::Error;
    use crate::frame::ErrorCode;

    fn finish(inbound: Inbound, events: Events) -> Bytes {
        inbound.end(None);
        let Events::Buffered(mut whole) = events else {
            panic!("not buffered");
        };
        let Ok(Ok(Whole { body, .. })) = whole.try_recv() else {
            panic!("no body");
        };
        body
    }

    #[test]
    fn each_payload_is_charged_as_it_arrives_and_a_refusal_resets_the_stream() {
        let charged = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
        let seen = std::sync::Arc::clone(&charged);
        let charge = super::Charge(Box::new(move |bytes| {
            seen.lock().unwrap().push(bytes);
            bytes < 10
        }));
        let (mut inbound, _events) = Inbound::new(Wanted::Buffered(1 << 20, Some(charge)), None);
        inbound.push(Bytes::from_static(b"abc")).unwrap();
        inbound.push(Bytes::from_static(b"de")).unwrap();
        let refused = inbound.push(Bytes::from(vec![0; 10]));
        assert!(matches!(
            refused,
            Err((ErrorCode::CANCEL, Error::BodyTooLarge(_)))
        ));
        assert_eq!(*charged.lock().unwrap(), [3, 2, 10]);
    }

    #[test]
    fn a_buffered_body_notes_when_bytes_last_arrived_before_it_is_whole() {
        let (mut inbound, events) = Inbound::new(Wanted::Buffered(1 << 20, None), None);
        let Events::Buffered(whole) = &events else {
            panic!("not buffered");
        };
        assert_eq!(whole.arrived(), None);
        inbound.touch();
        let touched = whole.arrived();
        assert!(touched.is_some());
        inbound.push(Bytes::from_static(b"abc")).unwrap();
        assert!(whole.arrived() >= touched);
        assert_eq!(finish(inbound, events), "abc");
    }

    #[test]
    fn a_large_body_in_one_frame_is_handed_over_without_a_copy() {
        let (mut inbound, events) = Inbound::new(Wanted::Buffered(1 << 20, None), None);
        let frame = Bytes::from(vec![1; COPY_BELOW]);
        inbound.count(frame.len(), true).unwrap();
        inbound.push(frame.clone()).unwrap();
        inbound.push(Bytes::new()).unwrap();
        let body = finish(inbound, events);
        assert_eq!(body.as_ptr(), frame.as_ptr());
    }

    #[test]
    fn held_small_bodies_do_not_pin_read_buffers() {
        const PAYLOAD: [u8; COPY_BELOW - 1] = [1; COPY_BELOW - 1];
        let mut held = Vec::new();
        let mut pinned = 0;
        for _ in 0..64 {
            let mut read = BytesMut::with_capacity(16 * 1024);
            let capacity = read.capacity();
            read.extend_from_slice(&PAYLOAD);
            let (mut inbound, events) = Inbound::new(Wanted::Buffered(1 << 20, None), None);
            inbound.push(read.split().freeze()).unwrap();
            held.push(finish(inbound, events));
            pinned += capacity * usize::from(!read.try_reclaim(capacity));
        }
        assert!(held.iter().all(|body| body.as_ref() == PAYLOAD));
        assert_eq!(pinned, 0);
    }

    #[test]
    fn small_chunks_of_an_unread_stream_do_not_pin_read_buffers() {
        let (mut inbound, _unread) = Inbound::new(None, None, None);
        for _ in 0..64 {
            let mut read = BytesMut::with_capacity(16 * 1024);
            let capacity = read.capacity();
            read.extend_from_slice(b"a");
            inbound.push(read.split().freeze()).unwrap();
            inbound.flush().unwrap();
            assert!(read.try_reclaim(capacity));
        }
    }

    #[test]
    fn frames_are_joined_in_order_into_one_buffer() {
        let (mut inbound, events) = Inbound::new(Wanted::Buffered(1 << 20, None), Some(9));
        for frame in ["abc", "", "de", "fghi"] {
            inbound.count(frame.len(), frame == "fghi").unwrap();
            inbound.push(Bytes::from(frame)).unwrap();
        }
        assert_eq!(finish(inbound, events), "abcdefghi");
    }

    #[test]
    fn the_limit_admits_its_last_byte_and_refuses_the_next() {
        let (mut inbound, events) = Inbound::new(Wanted::Buffered(4, None), None);
        inbound.push(Bytes::from("ab")).unwrap();
        inbound.push(Bytes::from("cd")).unwrap();
        let (code, error) = inbound.push(Bytes::from("e")).unwrap_err();
        assert_eq!(code, ErrorCode::CANCEL);
        assert!(matches!(error, Error::BodyTooLarge(4)), "{error:?}");
        assert_eq!(finish(inbound, events), "abcd");
    }

    #[test]
    fn a_declared_length_reserves_at_most_a_mebibyte() {
        let (mut inbound, _events) =
            Inbound::new(Wanted::Buffered(usize::MAX, None), Some(u64::MAX));
        for frame in ["ab", "cd"] {
            inbound.count(frame.len(), false).unwrap();
            inbound.push(Bytes::from(frame)).unwrap();
        }
        let super::Sink::Buffered(buffer) = &inbound.sink else {
            panic!("not buffered");
        };
        assert!(buffer.pieces.capacity() <= super::MAX_PRESIZE + 4);
    }
}
