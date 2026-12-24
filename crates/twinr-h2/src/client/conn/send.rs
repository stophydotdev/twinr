use bytes::Bytes;

use super::{Conn, WRITE_HIGH_WATER};
use crate::frame::{Data, Frame, StreamId};

impl Conn {
    /// Queues what a tunnel's or an upload's holder wrote; one whose stream is gone has been told so already.
    pub(super) fn upload(&mut self, stream_id: StreamId, bytes: Bytes, last: bool) {
        let Some(stream) = self.streams.get_mut(&stream_id) else {
            return;
        };
        stream.ends = last;
        if stream.pending.is_empty() {
            stream.pending = bytes;
        } else {
            stream.pending = [&stream.pending[..], &bytes].concat().into();
        }
        if stream.pending.is_empty() {
            self.end(stream_id);
        } else {
            let first = self.first_upload.map_or(stream_id, |at| at.min(stream_id));
            self.first_upload = Some(first);
        }
    }

    /// Ends our side of a stream that has nothing left to send with an empty DATA frame, which
    /// takes no window.
    fn end(&mut self, stream_id: StreamId) {
        let data = Data {
            stream_id,
            payload: Bytes::new(),
            end_stream: true,
            pad_len: None,
        };
        Frame::Data(data).encode(&mut self.out);
        self.idle.earn(1);
        self.streams.retain(|_, stream| !stream.is_closed());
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
