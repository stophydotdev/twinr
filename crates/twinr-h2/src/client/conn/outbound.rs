use super::super::{Uploading, Wanted};
use super::stream::Stream;
use crate::frame::{Data, StreamId};

/// The sending half of a stream whose bytes come while it is open, a tunnel's or an upload's. It
/// outlives the receiving one.
pub(super) struct Outbound {
    /// The most a DATA frame of a tunnel holds; `None` for an upload.
    pub(super) max_data: Option<u32>,
    pipe: Uploading,
}

impl Outbound {
    pub(super) fn new(upload: Option<Uploading>, body: usize, wanted: &Wanted) -> Option<Self> {
        let (max_data, pipe) = match wanted {
            Wanted::Tunnel(opening) => (Some(opening.max_data.get()), opening.pipe.clone()),
            Wanted::Streamed(_) | Wanted::Buffered(..) => (None, upload?),
        };
        pipe.0.0.unsent(body);
        Some(Self { max_data, pipe })
    }
}

impl Stream {
    pub(super) fn send_data(
        &mut self,
        stream_id: StreamId,
        window: &mut i64,
        max_frame_size: u32,
    ) -> Option<Data> {
        let max_data = self
            .outbound
            .as_ref()
            .and_then(|out| out.max_data)
            .map_or(max_frame_size, |most| most.min(max_frame_size));
        let allowed = self.send_window.min(*window).min(i64::from(max_data));
        let len = usize::try_from(allowed)
            .unwrap_or(0)
            .min(self.pending.len());
        if len == 0 {
            return None;
        }
        let payload = self.pending.split_to(len);
        let sent = i64::try_from(len).unwrap_or(i64::MAX);
        self.send_window -= sent;
        *window -= sent;
        if let Some(out) = &self.outbound {
            out.pipe.0.0.sent(len);
        }
        let end_stream = self.ends && self.pending.is_empty();
        Some(Data {
            stream_id,
            payload,
            end_stream,
            pad_len: None,
        })
    }
}
