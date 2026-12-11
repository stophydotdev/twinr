use bytes::{Bytes, BytesMut};
use tokio::sync::{mpsc, oneshot};

use super::super::body::{BodyEvent, Events, Whole};
use super::stream::{StreamError, malformed};
use crate::frame::ErrorCode;
use crate::{Error, Field};

/// The most a buffered body reserves up front for the bytes its `content-length` says are still
/// coming. The peer chooses that number, so past this the buffer grows only as bytes arrive.
const MAX_PRESIZE: usize = 1 << 20;

pub(super) const CANCELLED: StreamError = (ErrorCode::CANCEL, Error::Closed);

/// Where a response body goes once its head arrived.
pub(super) struct Inbound {
    sink: Sink,
    remaining: Option<u64>,
}

enum Sink {
    Streaming(mpsc::UnboundedSender<BodyEvent>),
    Buffered(Box<Buffer>),
}

struct Buffer {
    whole: Bytes,
    pieces: BytesMut,
    limit: usize,
    done: oneshot::Sender<Result<Whole, Error>>,
}

impl Buffer {
    fn body(&mut self) -> Bytes {
        if self.pieces.is_empty() {
            return std::mem::take(&mut self.whole);
        }
        self.pieces.split().freeze()
    }
}

impl Inbound {
    /// A sink for the body, buffered up to `buffer` bytes when set, and the receiving end the
    /// response's [`Body`](super::super::Body) reads.
    pub(super) fn new(buffer: Option<usize>, remaining: Option<u64>) -> (Self, Events) {
        let (sink, events) = match buffer {
            None => {
                let (events, listener) = mpsc::unbounded_channel();
                (Sink::Streaming(events), Events::Streaming(listener))
            }
            Some(limit) => {
                let (done, listener) = oneshot::channel();
                let collected = Box::new(Buffer {
                    whole: Bytes::new(),
                    pieces: BytesMut::new(),
                    limit,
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
            Sink::Streaming(events) => {
                return events.send(BodyEvent::Data(chunk)).map_err(|_| CANCELLED);
            }
            Sink::Buffered(buffer) => buffer,
        };
        let held = buffer.whole.len() + buffer.pieces.len();
        if chunk.len() > buffer.limit.saturating_sub(held) {
            return Err((ErrorCode::CANCEL, Error::BodyTooLarge(buffer.limit)));
        }
        if held == 0 {
            buffer.whole = chunk;
            return Ok(());
        }
        if buffer.pieces.is_empty() {
            let expected = self.remaining.and_then(|left| usize::try_from(left).ok());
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

    pub(super) fn end(self, trailers: Option<Vec<Field>>) {
        match self.sink {
            Sink::Streaming(events) => drop(events.send(BodyEvent::End(trailers))),
            Sink::Buffered(mut buffer) => {
                let body = buffer.body();
                drop(buffer.done.send(Ok(Whole { body, trailers })));
            }
        }
    }

    pub(super) fn fail(self, error: Error) {
        match self.sink {
            Sink::Streaming(events) => drop(events.send(BodyEvent::Failed(error))),
            Sink::Buffered(buffer) => drop(buffer.done.send(Err(error))),
        }
    }
}

#[cfg(test)]
mod tests {
    use bytes::Bytes;

    use super::super::super::body::{Events, Whole};
    use super::Inbound;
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
    fn a_body_in_one_frame_is_handed_over_without_a_copy() {
        let (mut inbound, events) = Inbound::new(Some(1 << 20), Some(5));
        let frame = Bytes::from_static(b"hello");
        inbound.count(frame.len(), true).unwrap();
        inbound.push(frame.clone()).unwrap();
        inbound.push(Bytes::new()).unwrap();
        let body = finish(inbound, events);
        assert_eq!(body.as_ptr(), frame.as_ptr());
    }

    #[test]
    fn frames_are_joined_in_order_into_one_buffer() {
        let (mut inbound, events) = Inbound::new(Some(1 << 20), Some(9));
        for frame in ["abc", "", "de", "fghi"] {
            inbound.count(frame.len(), frame == "fghi").unwrap();
            inbound.push(Bytes::from(frame)).unwrap();
        }
        assert_eq!(finish(inbound, events), "abcdefghi");
    }

    #[test]
    fn the_limit_admits_its_last_byte_and_refuses_the_next() {
        let (mut inbound, events) = Inbound::new(Some(4), None);
        inbound.push(Bytes::from("ab")).unwrap();
        inbound.push(Bytes::from("cd")).unwrap();
        let (code, error) = inbound.push(Bytes::from("e")).unwrap_err();
        assert_eq!(code, ErrorCode::CANCEL);
        assert!(matches!(error, Error::BodyTooLarge(4)), "{error:?}");
        assert_eq!(finish(inbound, events), "abcd");
    }

    #[test]
    fn a_declared_length_reserves_at_most_a_mebibyte() {
        let (mut inbound, _events) = Inbound::new(Some(usize::MAX), Some(u64::MAX));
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
