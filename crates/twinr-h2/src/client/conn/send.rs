use bytes::Bytes;

use super::{Conn, WRITE_HIGH_WATER};
use crate::frame::{Frame, StreamId};

impl Conn {
    /// Queues what a tunnel's holder wrote; one whose stream is gone has been told so already.
    pub(super) fn upload(&mut self, stream_id: StreamId, bytes: Bytes, last: bool) {
        if let Some(stream) = self.streams.get_mut(&stream_id) {
            (stream.pending, stream.ends) = (bytes, last);
            let first = self.first_upload.map_or(stream_id, |at| at.min(stream_id));
            self.first_upload = Some(first);
        }
    }

    pub(crate) fn flush_bodies(&mut self) {
        while self.send_window > 0 && self.out.len() < WRITE_HIGH_WATER && self.send_round() {}
    }

    fn send_round(&mut self) -> bool {
        let (window, max_frame_size) = (&mut self.send_window, self.peer_max_frame_size);
        let Some(first) = self.first_upload.take() else {
            return false;
        };
        let frames = self
            .streams
            .range_mut(first..)
            .filter_map(|(&stream_id, stream)| {
                let data = stream.send_data(stream_id, window, max_frame_size);
                let pending = (!stream.pending.is_empty()).then_some(stream_id);
                self.first_upload = self.first_upload.or(pending);
                data
            });
        let mut sent = 0;
        for data in frames {
            Frame::Data(data).encode(&mut self.out);
            sent += 1;
        }
        self.idle.earn(sent);
        if sent > 0 {
            self.streams.retain(|_, stream| !stream.is_closed());
        }
        sent > 0
    }
}
