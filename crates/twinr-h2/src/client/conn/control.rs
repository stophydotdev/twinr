use super::recv::protocol;
use super::{Conn, MAX_WINDOW};
use crate::Error;
use crate::frame::{ErrorCode, Frame, GoAway, Setting, SettingId, StreamId, WindowUpdate};

fn window_fits(window: i64, reason: &'static str) -> Result<(), Error> {
    if window > MAX_WINDOW {
        let code = ErrorCode::FLOW_CONTROL_ERROR;
        return Err(Error::Protocol { code, reason });
    }
    Ok(())
}

impl Conn {
    pub(super) fn on_settings(&mut self, settings: &[Setting]) -> Result<(), Error> {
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
            SettingId::MAX_CONCURRENT_STREAMS => self.set_peer_max_concurrent(value),
            SettingId::INITIAL_WINDOW_SIZE => return self.set_peer_initial_window(value),
            SettingId::MAX_FRAME_SIZE => self.peer_max_frame_size = value,
            _ => {}
        }
        Ok(())
    }

    /// A peer that allows no streams at all will never run a queued request, so the connection
    /// refuses them and stops taking new ones.
    fn set_peer_max_concurrent(&mut self, value: u32) {
        self.peer_max_concurrent = value;
        if value == 0 {
            self.stop_accepting();
        }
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

    pub(super) fn on_window_update(&mut self, update: WindowUpdate) -> Result<(), Error> {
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

    pub(super) fn on_go_away(&mut self, go_away: &GoAway) {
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
