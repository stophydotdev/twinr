use std::collections::BTreeMap;
use std::time::Instant;

use super::{Space, SpaceId, Stream};
use crate::quic::recovery::Sent;
use crate::quic::stream::SendBuf;
use crate::quic::write;

/// ACK ranges one ACK frame lists at most.
const ACK_FRAME_RANGES: usize = 32;
/// Room for a CRYPTO or STREAM frame's type, ID, offset and length, at most.
pub(super) const FRAME_HEADER: usize = 1 + 8 + 8 + 4;
/// Room a stream's control frames take at most.
const STREAM_CONTROL: usize = 32;

/// A packet being filled.
pub(super) struct Draft {
    pub(super) space: SpaceId,
    pub(super) payload: Vec<u8>,
    pub(super) frames: Vec<Sent>,
    pub(super) eliciting: bool,
}

impl Draft {
    pub(super) const fn new(space: SpaceId, payload: Vec<u8>) -> Self {
        Self {
            space,
            payload,
            frames: Vec::new(),
            eliciting: false,
        }
    }
}

/// What STREAM frames may take: the packet's room, the peer's connection limit, and how much
/// of it was sent.
pub(super) struct Budget {
    pub(super) room: usize,
    pub(super) credit: u64,
    pub(super) sent: u64,
}

impl Space {
    /// Writes the ACK frame this space owes, if any.
    pub(super) fn write_ack(&mut self, now: Instant, out: &mut Vec<u8>) {
        if !self.ack_pending || self.received.is_empty() {
            return;
        }
        let delay = self.largest_received_at.map_or(0, |at| ack_delay(now, at));
        write::ack(&self.received, delay, ACK_FRAME_RANGES, out);
        self.ack_pending = false;
        self.unacked_eliciting = 0;
        self.ack_deadline = None;
    }

    /// Ends a probe: a PING makes the draft ack-eliciting if nothing else did.
    pub(super) fn end_probe(&mut self, draft: &mut Draft, room: usize) {
        if self.probe && !draft.eliciting && room > draft.payload.len() {
            draft.payload.push(0x01);
            draft.eliciting = true;
        }
        self.probe = false;
    }

    /// Writes CRYPTO frames while bytes wait and `room` allows.
    pub(super) fn write_crypto(&mut self, draft: &mut Draft, room: usize) {
        while let Some(chunk) = crypto_room(room, draft.payload.len())
            && let Some((offset, bytes, _, _)) = self.crypto_send.next(chunk, u64::MAX)
        {
            write::crypto(offset, &bytes, &mut draft.payload);
            let len = u64::try_from(bytes.len()).unwrap_or(0);
            draft.frames.push(Sent::Crypto { offset, len });
            draft.eliciting = true;
        }
    }
}

/// The ACK delay field for a packet received at `at`, with the default exponent of 3.
fn ack_delay(now: Instant, at: Instant) -> u64 {
    let micros = now.saturating_duration_since(at).as_micros();
    u64::try_from(micros >> 3).unwrap_or(u64::MAX)
}

/// The CRYPTO data that fits after `used` bytes of `room`, if any.
fn crypto_room(room: usize, used: usize) -> Option<usize> {
    let left = room.saturating_sub(used);
    left.checked_sub(FRAME_HEADER).filter(|chunk| *chunk > 0)
}

/// Writes every stream's pending `RESET_STREAM`, `STOP_SENDING` and `MAX_STREAM_DATA`, while
/// `room` allows.
pub(super) fn write_stream_controls(
    streams: &mut BTreeMap<u64, Stream>,
    draft: &mut Draft,
    room: usize,
) {
    for (&id, stream) in streams {
        if draft.payload.len() + STREAM_CONTROL > room {
            break;
        }
        stream.write_controls(id, draft);
    }
}

/// Writes STREAM frames from every stream while `budget` allows.
pub(super) fn write_stream_data(
    streams: &mut BTreeMap<u64, Stream>,
    draft: &mut Draft,
    budget: &mut Budget,
) {
    for (&id, stream) in streams {
        stream.write_data(id, draft, budget);
    }
}

impl Stream {
    fn write_controls(&mut self, id: u64, draft: &mut Draft) {
        let out = &mut draft.payload;
        if let Some((code, true)) = self.reset {
            let size = self.send.as_ref().map_or(0, SendBuf::sent_len);
            write::reset_stream(id, code, size, out);
            self.reset = Some((code, false));
            draft.frames.push(Sent::Reset(id));
        }
        if let Some((code, true)) = self.stop {
            write::stop_sending(id, code, out);
            self.stop = Some((code, false));
            draft.frames.push(Sent::StopSending(id));
        }
        if self.max_pending
            && let Some(recv) = &self.recv
        {
            write::max_stream_data(id, recv.max, out);
            self.max_pending = false;
            draft.frames.push(Sent::MaxStreamData(id));
        }
    }

    fn write_data(&mut self, id: u64, draft: &mut Draft, budget: &mut Budget) {
        let Some(send) = self.send.as_mut().filter(|_| self.reset.is_none()) else {
            return;
        };
        while send.wants_to_send()
            && let Some(left) = budget.room.checked_sub(draft.payload.len() + FRAME_HEADER)
            && let Some((offset, bytes, fin, fresh)) =
                send.next(left, budget.credit.saturating_sub(budget.sent))
        {
            let chunk = write::Chunk {
                id,
                offset,
                data: &bytes,
                fin,
            };
            write::stream(&chunk, &mut draft.payload);
            budget.sent += fresh;
            let len = u64::try_from(bytes.len()).unwrap_or(0);
            draft.frames.push(Sent::Stream {
                id,
                offset,
                len,
                fin,
            });
        }
    }
}
