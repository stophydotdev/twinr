use bytes::{Bytes, BytesMut};

use super::stream::{BlockStart, Remote, StreamError, malformed};
use super::{Conn, Stream};
use crate::Error;
use crate::frame::{
    Continuation, Data, ErrorCode, Frame, FrameError, MAX_31_BIT, Ping, PushPromise, Reset,
    StreamId,
};
use crate::hpack::HpackError;

const MAX_FIELD_BLOCK: usize = 1 << 20;

/// The most CONTINUATION frames one field block may span, so empty ones cannot hold a block
/// open forever.
const MAX_CONTINUATIONS: usize = 1_024;

pub(super) const fn protocol(reason: &'static str) -> Error {
    Error::Protocol {
        code: ErrorCode::PROTOCOL_ERROR,
        reason,
    }
}

impl Conn {
    /// Handles whole frames from `buf` until it holds none or `frames_left` runs out, then hands
    /// each streamed body what arrived for it as one chunk, so a flood of tiny DATA frames queues
    /// one chunk per read rather than one per frame.
    pub(crate) fn on_bytes(
        &mut self,
        buf: &mut BytesMut,
        frames_left: &mut usize,
    ) -> Result<(), Error> {
        let handled = self.on_frames(buf, frames_left);
        for stream_id in std::mem::take(&mut self.held) {
            let flushed = self.streams.get_mut(&stream_id).map(Stream::flush);
            self.settle(stream_id, flushed.unwrap_or(Ok(())));
        }
        handled
    }

    fn on_frames(&mut self, buf: &mut BytesMut, frames_left: &mut usize) -> Result<(), Error> {
        while *frames_left > 0 {
            match Frame::parse(buf, self.local_max_frame_size) {
                Ok(Some(frame)) => self.on_frame(frame)?,
                Ok(None) => break,
                Err(FrameError {
                    code,
                    reason,
                    stream_id: Some(stream_id),
                }) => self.on_stream_error(stream_id, code, reason)?,
                Err(error) => return Err(error.into()),
            }
            *frames_left -= 1;
        }
        self.on_partial(buf);
        Ok(())
    }

    /// Notes, for the stream a DATA frame still incomplete in `buf` belongs to, that more of
    /// its payload arrived since the last read, so a large frame trickling in counts as
    /// progress before it is whole.
    fn on_partial(&mut self, buf: &[u8]) {
        let header: Option<[u8; 9]> = buf.get(..9).and_then(|header| header.try_into().ok());
        let Some([.., kind, _, a, b, c, d]) = header else {
            return;
        };
        let id = u32::from_be_bytes([a, b, c, d]) & MAX_31_BIT;
        let seen = (id, buf.len());
        let grew = self
            .partial_data
            .is_none_or(|(at, len)| at != id || len < buf.len());
        self.partial_data = Some(seen);
        if kind != 0 || buf.len() == 9 || !grew {
            return;
        }
        if let Some(stream) = StreamId::new(id).and_then(|id| self.streams.get(&id)) {
            stream.touch();
        }
    }

    fn on_stream_error(
        &mut self,
        stream_id: StreamId,
        code: ErrorCode,
        reason: &'static str,
    ) -> Result<(), Error> {
        self.admit(None)?;
        self.check_not_idle(stream_id)?;
        self.reset(stream_id, code, Error::Malformed(reason));
        self.idle.charge()
    }

    fn admit(&mut self, frame: Option<&Frame>) -> Result<(), Error> {
        if !self.settings_received && !matches!(frame, Some(Frame::Settings(_))) {
            return Err(protocol("server preface must start with SETTINGS"));
        }
        self.settings_received = true;
        if self.partial.is_some() != matches!(frame, Some(Frame::Continuation(_))) {
            return Err(protocol("CONTINUATION out of sequence"));
        }
        Ok(())
    }

    pub(super) fn check_not_idle(&self, stream_id: StreamId) -> Result<(), Error> {
        let id = stream_id.get();
        let idle = if id % 2 == 1 {
            id >= self.next_stream_id
        } else {
            id > self.last_promised
        };
        if idle {
            return Err(protocol("frame on an idle stream"));
        }
        Ok(())
    }

    fn on_frame(&mut self, frame: Frame) -> Result<(), Error> {
        self.admit(Some(&frame))?;
        self.on_admitted(frame)?;
        self.idle.charge()
    }

    fn on_admitted(&mut self, frame: Frame) -> Result<(), Error> {
        match frame {
            Frame::Data(data) => self.on_data(data),
            Frame::Headers(headers) => {
                let start = BlockStart {
                    stream_id: headers.stream_id,
                    end_stream: headers.end_stream,
                    promised: None,
                    continuations: 0,
                };
                self.on_fragment(start, headers.block, headers.end_headers)
            }
            Frame::PushPromise(promise) => self.on_push_promise(promise),
            Frame::Continuation(continuation) => self.on_continuation(&continuation),
            Frame::Reset(reset) => self.on_reset(reset),
            Frame::Settings(settings) => self.on_settings(&settings),
            Frame::WindowUpdate(update) => self.on_window_update(update),
            Frame::Ping(ping) if !ping.ack => {
                Frame::Ping(Ping { ack: true, ..ping }).encode(&mut self.out);
                Ok(())
            }
            Frame::GoAway(go_away) => {
                self.on_go_away(&go_away);
                Ok(())
            }
            Frame::Ping(_) | Frame::SettingsAck | Frame::Priority(_) | Frame::Unknown(_) => Ok(()),
        }
    }

    fn on_continuation(&mut self, continuation: &Continuation) -> Result<(), Error> {
        let partial = self.partial.take();
        let (start, mut block) = partial.ok_or(protocol("CONTINUATION without HEADERS"))?;
        if start.stream_id != continuation.stream_id {
            return Err(protocol("CONTINUATION on another stream"));
        }
        block.extend_from_slice(&continuation.block);
        let start = BlockStart {
            continuations: start.continuations + 1,
            ..start
        };
        self.on_fragment(start, block.freeze(), continuation.end_headers)
    }

    fn on_data(&mut self, data: Data) -> Result<(), Error> {
        let len = data.flow_len();
        if !self.recv_window.take(len) {
            let reason = "DATA beyond the connection window";
            let code = ErrorCode::FLOW_CONTROL_ERROR;
            return Err(Error::Protocol { code, reason });
        }
        let stream_id = data.stream_id;
        let Some(stream) = self.streams.get_mut(&stream_id) else {
            self.release_connection(len);
            return self.check_not_idle(stream_id);
        };
        let payload_len = data.payload.len();
        if payload_len > 0 || data.end_stream {
            self.idle.progressed();
        }
        let buffered = stream.is_buffered();
        let result = if stream.recv_window.take(len) {
            stream.on_data(data)
        } else {
            let reason = "DATA beyond the stream window";
            Err((ErrorCode::FLOW_CONTROL_ERROR, Error::Malformed(reason)))
        };
        if result.is_ok() && !buffered && payload_len > 0 && !self.held.contains(&stream_id) {
            self.held.push(stream_id);
        }
        let (undelivered, consumed) = match (&result, buffered) {
            (Err(_), _) => (payload_len, 0),
            (Ok(()), true) => (0, payload_len),
            (Ok(()), false) => (0, 0),
        };
        self.settle(stream_id, result);
        self.release_connection(undelivered);
        self.release(stream_id, len - payload_len + consumed);
        Ok(())
    }

    fn settle(&mut self, stream_id: StreamId, result: Result<(), StreamError>) {
        match result {
            Err((code, error)) => self.reset(stream_id, code, error),
            Ok(()) if self.streams.get(&stream_id).is_some_and(Stream::is_closed) => {
                self.streams.remove(&stream_id);
            }
            Ok(()) => {}
        }
    }

    /// A promise must reserve a new even stream on one of ours the peer has not finished; one
    /// on a stream we reset is fine, as our reset may have crossed it.
    fn on_push_promise(&mut self, promise: PushPromise) -> Result<(), Error> {
        if !self.push_enabled {
            return Err(protocol("PUSH_PROMISE with push disabled"));
        }
        let promised = promise.promised.get();
        if !promised.is_multiple_of(2) || promised <= self.last_promised {
            return Err(protocol("PUSH_PROMISE must reserve a new even stream"));
        }
        let associated = promise.stream_id;
        if associated.get().is_multiple_of(2) {
            return Err(protocol("PUSH_PROMISE on a server stream"));
        }
        self.check_not_idle(associated)?;
        let stream = self.streams.get(&associated);
        if stream.is_some_and(|stream| matches!(stream.remote, Remote::Closed)) {
            return Err(protocol("PUSH_PROMISE on a finished stream"));
        }
        self.last_promised = promised;
        let start = BlockStart {
            stream_id: associated,
            end_stream: false,
            promised: Some(promise.promised),
            continuations: 0,
        };
        self.on_fragment(start, promise.block, promise.end_headers)
    }

    /// Buffers a field block fragment, or decodes the block once it is whole: in arrival
    /// order, as the shared HPACK table requires, even for a stream we no longer track.
    fn on_fragment(
        &mut self,
        start: BlockStart,
        block: Bytes,
        end_headers: bool,
    ) -> Result<(), Error> {
        if block.len() > MAX_FIELD_BLOCK || start.continuations > MAX_CONTINUATIONS {
            let reason = "field block too large or in too many pieces";
            let code = ErrorCode::ENHANCE_YOUR_CALM;
            return Err(Error::Protocol { code, reason });
        }
        if !end_headers {
            self.partial = Some((start, BytesMut::from(block)));
            return Ok(());
        }
        let mut fields = Vec::new();
        let too_large = match self.decoder.decode(block, &mut fields) {
            Ok(()) => false,
            Err(HpackError::ListTooLarge) => true,
            Err(error) => return Err(error.into()),
        };
        if let Some(stream_id) = start.promised {
            let code = ErrorCode::CANCEL;
            Frame::Reset(Reset { stream_id, code }).encode(&mut self.out);
            return Ok(());
        }
        let Some(stream) = self.streams.get_mut(&start.stream_id) else {
            return self.check_not_idle(start.stream_id);
        };
        let result = if too_large {
            Err(malformed(
                "field list larger than our SETTINGS_MAX_HEADER_LIST_SIZE",
            ))
        } else {
            stream.on_block(start, fields, &self.commands)
        };
        let informational = matches!(stream.remote, Remote::AwaitingHead(..));
        if result.is_err() || !informational {
            self.idle.progressed();
        }
        self.settle(start.stream_id, result);
        Ok(())
    }

    fn on_reset(&mut self, reset: Reset) -> Result<(), Error> {
        let Some(stream) = self.streams.remove(&reset.stream_id) else {
            return self.check_not_idle(reset.stream_id);
        };
        self.idle.progressed();
        stream.fail(match reset.code {
            ErrorCode::REFUSED_STREAM => Error::Refused,
            code => Error::Reset(code),
        });
        Ok(())
    }
}
