//! Field blocks: HEADERS and `PUSH_PROMISE` fragments, joined across CONTINUATION frames
//! and decoded in arrival order, as the shared HPACK table requires.

use bytes::{Bytes, BytesMut};

use super::conn::Conn;
use super::deliver::{Outcome, Received, deliver_head, deliver_trailers};
use super::recv::protocol;
use super::stream::Remote;
use crate::Error;
use crate::frame::{Continuation, ErrorCode, Frame, Headers, PushPromise, Reset, StreamId};

/// The most field block bytes buffered across CONTINUATION frames.
const MAX_FIELD_BLOCK: usize = 1 << 20;

#[derive(Clone, Copy)]
pub(super) struct BlockStart {
    stream_id: StreamId,
    end_stream: bool,
    promised: Option<StreamId>,
}

pub(super) struct PartialBlock {
    start: BlockStart,
    fragments: BytesMut,
}

impl Conn {
    pub(super) fn on_headers(&mut self, headers: Headers) -> Result<(), Error> {
        let start = BlockStart {
            stream_id: headers.stream_id,
            end_stream: headers.end_stream,
            promised: None,
        };
        self.on_fragment(start, headers.block, headers.end_headers)
    }

    pub(super) fn on_push_promise(&mut self, promise: PushPromise) -> Result<(), Error> {
        if !self.local.push_enabled {
            return Err(protocol("PUSH_PROMISE with push disabled"));
        }
        let start = BlockStart {
            stream_id: promise.stream_id,
            end_stream: false,
            promised: Some(promise.promised),
        };
        self.on_fragment(start, promise.block, promise.end_headers)
    }

    fn on_fragment(
        &mut self,
        start: BlockStart,
        block: Bytes,
        end_headers: bool,
    ) -> Result<(), Error> {
        if end_headers {
            return self.on_block(start, block);
        }
        let fragments = BytesMut::from(&block[..]);
        self.partial = Some(PartialBlock { start, fragments });
        Ok(())
    }

    pub(super) fn on_continuation(&mut self, continuation: &Continuation) -> Result<(), Error> {
        let mut partial = self
            .partial
            .take()
            .ok_or(protocol("CONTINUATION without HEADERS"))?;
        if partial.start.stream_id != continuation.stream_id {
            return Err(protocol("CONTINUATION on another stream"));
        }
        partial.fragments.extend_from_slice(&continuation.block);
        if partial.fragments.len() > MAX_FIELD_BLOCK {
            return Err(Error::protocol(
                ErrorCode::ENHANCE_YOUR_CALM,
                "field block too large",
            ));
        }
        if continuation.end_headers {
            return self.on_block(partial.start, partial.fragments.freeze());
        }
        self.partial = Some(partial);
        Ok(())
    }

    fn on_block(&mut self, start: BlockStart, block: Bytes) -> Result<(), Error> {
        let mut fields = Vec::new();
        self.decoder.decode(block, &mut fields)?;
        if let Some(promised) = start.promised {
            let refusal = Reset {
                stream_id: promised,
                code: ErrorCode::CANCEL,
            };
            Frame::Reset(refusal).encode(&mut self.out);
            return Ok(());
        }
        let Some(stream) = self.streams.get_mut(&start.stream_id) else {
            return self.check_not_idle(start.stream_id);
        };
        let remote = std::mem::replace(&mut stream.remote, Remote::Closed);
        let received = Received {
            stream_id: start.stream_id,
            fields,
            end_stream: start.end_stream,
        };
        let outcome = match remote {
            Remote::AwaitingHead(respond) => {
                deliver_head(respond, received, self.commands.upgrade())
            }
            Remote::Streaming(body) => deliver_trailers(body, received),
            Remote::Closed => {
                let reason = "HEADERS after END_STREAM";
                Outcome::Violation(Remote::Closed, ErrorCode::STREAM_CLOSED, reason)
            }
        };
        self.apply(start.stream_id, outcome);
        Ok(())
    }
}
