//! Frames from the peer, applied to the connection state.

use bytes::{Bytes, BytesMut};

use super::stream::{BlockStart, Remote, StreamError, malformed};
use super::{Conn, MAX_WINDOW, Stream};
use crate::Error;
use crate::frame::{
    Continuation, Data, ErrorCode, Frame, FrameError, GoAway, Ping, PushPromise, Reset, Setting,
    SettingId, StreamId, WindowUpdate,
};
use crate::hpack::HpackError;

const MAX_FIELD_BLOCK: usize = 1 << 20;

const fn protocol(reason: &'static str) -> Error {
    Error::Protocol {
        code: ErrorCode::PROTOCOL_ERROR,
        reason,
    }
}

fn window_fits(window: i64, reason: &'static str) -> Result<(), Error> {
    if window > MAX_WINDOW {
        let code = ErrorCode::FLOW_CONTROL_ERROR;
        return Err(Error::Protocol { code, reason });
    }
    Ok(())
}

impl Conn {
    /// Applies every whole frame in `buf`. Queued requests wait until the caller has applied
    /// them all, so a GOAWAY read alongside a stream's end refuses them before any goes out.
    pub(crate) fn on_bytes(&mut self, buf: &mut BytesMut) -> Result<(), Error> {
        loop {
            match Frame::parse(buf, self.local_max_frame_size) {
                Ok(Some(frame)) => self.on_frame(frame)?,
                Ok(None) => return Ok(()),
                Err(FrameError {
                    code,
                    reason,
                    stream_id: Some(stream_id),
                }) => self.on_stream_error(stream_id, code, reason)?,
                Err(error) => return Err(error.into()),
            }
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
        Ok(())
    }

    /// Enforces the frame order: SETTINGS first, and CONTINUATION right after an unfinished
    /// field block and nowhere else. A stream error passes no frame.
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

    /// Rejects frames on streams that were never opened: odd ones we have not used yet and
    /// even ones no `PUSH_PROMISE` reserved.
    fn check_not_idle(&self, stream_id: StreamId) -> Result<(), Error> {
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
        match frame {
            Frame::Data(data) => self.on_data(data),
            Frame::Headers(headers) => {
                let start = BlockStart {
                    stream_id: headers.stream_id,
                    end_stream: headers.end_stream,
                    promised: None,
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
        if block.len() > MAX_FIELD_BLOCK {
            let reason = "field block too large";
            let code = ErrorCode::ENHANCE_YOUR_CALM;
            return Err(Error::Protocol { code, reason });
        }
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
        let result = if stream.recv_window.take(len) {
            stream.on_data(data)
        } else {
            let reason = "DATA beyond the stream window";
            Err((ErrorCode::FLOW_CONTROL_ERROR, Error::Malformed(reason)))
        };
        let undelivered = if result.is_ok() { 0 } else { payload_len };
        self.settle(stream_id, result);
        self.release_connection(undelivered);
        self.release(stream_id, len - payload_len);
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
        self.settle(start.stream_id, result);
        Ok(())
    }

    fn on_reset(&mut self, reset: Reset) -> Result<(), Error> {
        let Some(stream) = self.streams.remove(&reset.stream_id) else {
            return self.check_not_idle(reset.stream_id);
        };
        stream.fail(match reset.code {
            ErrorCode::REFUSED_STREAM => Error::Refused,
            code => Error::Reset(code),
        });
        Ok(())
    }

    fn on_settings(&mut self, settings: &[Setting]) -> Result<(), Error> {
        for &setting in settings {
            self.apply_setting(setting)?;
        }
        Frame::SettingsAck.encode(&mut self.out);
        Ok(())
    }

    fn apply_setting(&mut self, setting: Setting) -> Result<(), Error> {
        let value = setting.value();
        match setting.id() {
            SettingId::HEADER_TABLE_SIZE => self.encoder.set_peer_table_size(value),
            SettingId::ENABLE_PUSH if value == 1 => return Err(protocol("server enabled push")),
            SettingId::MAX_CONCURRENT_STREAMS => self.peer_max_concurrent = value,
            SettingId::INITIAL_WINDOW_SIZE => return self.set_peer_initial_window(value),
            SettingId::MAX_FRAME_SIZE => self.peer_max_frame_size = value,
            _ => {}
        }
        Ok(())
    }

    fn set_peer_initial_window(&mut self, value: u32) -> Result<(), Error> {
        let delta = i64::from(value) - i64::from(self.peer_initial_window);
        self.peer_initial_window = value;
        for stream in self.streams.values_mut() {
            stream.send_window += delta;
        }
        let largest = self.streams.values().map(|stream| stream.send_window).max();
        window_fits(largest.unwrap_or(0), "a stream window grew past 2^31-1")
    }

    fn on_window_update(&mut self, update: WindowUpdate) -> Result<(), Error> {
        let increment = i64::from(update.increment.get());
        let Some(stream_id) = update.stream_id else {
            self.send_window += increment;
            return window_fits(self.send_window, "connection window grew past 2^31-1");
        };
        let Some(stream) = self.streams.get_mut(&stream_id) else {
            return self.check_not_idle(stream_id);
        };
        stream.send_window += increment;
        if stream.send_window > MAX_WINDOW {
            let error = Error::Malformed("stream window grew past 2^31-1");
            self.reset(stream_id, ErrorCode::FLOW_CONTROL_ERROR, error);
        }
        Ok(())
    }

    fn on_go_away(&mut self, go_away: &GoAway) {
        self.stop_accepting();
        let first_unprocessed = go_away.last_stream_id.map_or(1, |id| id.get() + 1);
        let unprocessed =
            StreamId::new(first_unprocessed).map(|from| self.streams.split_off(&from));
        for stream in unprocessed.unwrap_or_default().into_values() {
            stream.fail(Error::Refused);
        }
        if go_away.code != ErrorCode::NO_ERROR {
            self.peer_go_away = Some(go_away.code);
        }
    }
}
