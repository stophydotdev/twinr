//! Frames from the peer, applied to the connection state.

use std::collections::BTreeMap;

use bytes::BytesMut;

use super::conn::Conn;
use super::deliver::{Outcome, deliver_data};
use super::stream::Remote;
use crate::Error;
use crate::frame::{
    Data, ErrorCode, Frame, GoAway, MAX_31_BIT, Ping, Reset, Setting, SettingId, StreamId,
    WindowUpdate,
};

pub(super) const fn protocol(reason: &'static str) -> Error {
    Error::protocol(ErrorCode::PROTOCOL_ERROR, reason)
}

impl Conn {
    pub(super) fn on_bytes(&mut self, buf: &mut BytesMut) -> Result<(), Error> {
        while let Some(frame) = Frame::parse(buf, self.local.max_frame_size)? {
            self.on_frame(frame)?;
        }
        Ok(())
    }

    fn on_frame(&mut self, frame: Frame) -> Result<(), Error> {
        self.check_sequence(&frame)?;
        match frame {
            Frame::Data(data) => self.on_data(data),
            Frame::Headers(headers) => self.on_headers(headers),
            Frame::Continuation(continuation) => self.on_continuation(&continuation),
            Frame::PushPromise(promise) => self.on_push_promise(promise),
            Frame::Reset(reset) => self.on_reset(reset),
            Frame::Settings(settings) => self.on_settings(&settings),
            Frame::WindowUpdate(update) => self.on_window_update(update),
            Frame::Ping(ping) => {
                self.on_ping(ping);
                Ok(())
            }
            Frame::GoAway(go_away) => {
                self.on_go_away(&go_away);
                Ok(())
            }
            Frame::SettingsAck | Frame::Priority(_) | Frame::Unknown(_) => Ok(()),
        }
    }

    fn check_sequence(&mut self, frame: &Frame) -> Result<(), Error> {
        if !self.settings_received && !matches!(frame, Frame::Settings(_)) {
            return Err(protocol("server preface must start with SETTINGS"));
        }
        self.settings_received = true;
        if self.partial.is_some() != matches!(frame, Frame::Continuation(_)) {
            return Err(protocol("CONTINUATION out of sequence"));
        }
        Ok(())
    }

    pub(super) fn check_not_idle(&self, stream_id: StreamId) -> Result<(), Error> {
        let id = stream_id.get();
        if id % 2 == 1 && id >= self.next_stream_id {
            return Err(protocol("frame on an idle stream"));
        }
        Ok(())
    }

    fn on_data(&mut self, data: Data) -> Result<(), Error> {
        let len = data.flow_len();
        if !self.recv.take(len) {
            let reason = "DATA beyond the connection window";
            return Err(Error::protocol(ErrorCode::FLOW_CONTROL_ERROR, reason));
        }
        let stream_id = data.stream_id;
        let Some(stream) = self.streams.get_mut(&stream_id) else {
            self.release_connection(len);
            return self.check_not_idle(stream_id);
        };
        let within_window = stream.recv.take(len);
        let remote = std::mem::replace(&mut stream.remote, Remote::Closed);
        let payload_len = data.payload.len();
        let outcome = if within_window {
            deliver_data(remote, data)
        } else {
            let reason = "DATA beyond the stream window";
            Outcome::Violation(remote, ErrorCode::FLOW_CONTROL_ERROR, reason)
        };
        let delivered = matches!(outcome, Outcome::Continue(_));
        self.apply(stream_id, outcome);
        self.release_connection(if delivered { 0 } else { payload_len });
        self.release(stream_id, len - payload_len);
        Ok(())
    }

    pub(super) fn apply(&mut self, stream_id: StreamId, outcome: Outcome) {
        let (remote, failure) = match outcome {
            Outcome::Continue(remote) => (remote, None),
            Outcome::Abandoned => (Remote::Closed, Some((ErrorCode::CANCEL, Error::Closed))),
            Outcome::Violation(remote, code, reason) => {
                (remote, Some((code, Error::Malformed(reason))))
            }
        };
        if let Some(stream) = self.streams.get_mut(&stream_id) {
            stream.remote = remote;
        }
        match failure {
            Some((code, error)) => self.reset(stream_id, code, error),
            None => self.close_if_done(stream_id),
        }
    }

    fn on_reset(&mut self, reset: Reset) -> Result<(), Error> {
        let Some(stream) = self.streams.remove(&reset.stream_id) else {
            return self.check_not_idle(reset.stream_id);
        };
        let error = match reset.code {
            ErrorCode::REFUSED_STREAM => Error::Refused,
            code => Error::Reset(code),
        };
        stream.fail(error);
        self.open_queued();
        Ok(())
    }

    fn on_settings(&mut self, settings: &[Setting]) -> Result<(), Error> {
        settings
            .iter()
            .try_for_each(|&setting| self.apply_setting(setting))?;
        Frame::SettingsAck.encode(&mut self.out);
        self.open_queued();
        Ok(())
    }

    fn apply_setting(&mut self, setting: Setting) -> Result<(), Error> {
        let value = setting.value();
        match setting.id() {
            SettingId::HEADER_TABLE_SIZE => self.encoder.set_peer_table_size(value),
            SettingId::ENABLE_PUSH if value == 1 => return Err(protocol("server enabled push")),
            SettingId::MAX_CONCURRENT_STREAMS => self.peer.max_concurrent = value,
            SettingId::INITIAL_WINDOW_SIZE => return self.set_peer_initial_window(value),
            SettingId::MAX_FRAME_SIZE => self.peer.max_frame_size = value,
            _ => {}
        }
        Ok(())
    }

    fn set_peer_initial_window(&mut self, value: u32) -> Result<(), Error> {
        let delta = i64::from(value) - i64::from(self.peer.initial_window);
        self.peer.initial_window = value;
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
        if stream.send_window > i64::from(MAX_31_BIT) {
            let error = Error::Malformed("stream window grew past 2^31-1");
            self.reset(stream_id, ErrorCode::FLOW_CONTROL_ERROR, error);
        }
        Ok(())
    }

    fn on_ping(&mut self, ping: Ping) {
        if !ping.ack {
            let ack = Ping {
                ack: true,
                payload: ping.payload,
            };
            Frame::Ping(ack).encode(&mut self.out);
        }
    }

    fn on_go_away(&mut self, go_away: &GoAway) {
        self.stop_accepting();
        let last = go_away.last_stream_id;
        let first_unprocessed = last.map_or(1, |id| id.get() + 1);
        let unprocessed = match StreamId::new(first_unprocessed) {
            Some(from) => self.streams.split_off(&from),
            None => BTreeMap::new(),
        };
        for stream in unprocessed.into_values() {
            stream.fail(Error::Refused);
        }
        if go_away.code != ErrorCode::NO_ERROR {
            self.peer_go_away = Some(go_away.code);
        }
    }
}

fn window_fits(window: i64, reason: &'static str) -> Result<(), Error> {
    if window > i64::from(MAX_31_BIT) {
        return Err(Error::protocol(ErrorCode::FLOW_CONTROL_ERROR, reason));
    }
    Ok(())
}
