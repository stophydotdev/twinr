use std::time::Instant;

use super::draft::{Budget, Draft, write_stream_controls, write_stream_data};
use super::{Connection, SpaceId};
use crate::quic::error::code;
use crate::quic::keys::TAG_LEN;
use crate::quic::packet::{Plain, number_len, seal};
use crate::quic::recovery::{Sent, SentPacket};
use crate::quic::write;

/// Room for a packet's header and AEAD tag beyond its payload, at most.
const MAX_OVERHEAD: usize = 1 + 4 + 1 + 20 + 1 + 20 + 8 + 2 + 4 + TAG_LEN;

impl Connection {
    /// The next datagram to send, or `None` when nothing is due.
    pub(crate) fn transmit(&mut self, now: Instant) -> Option<Vec<u8>> {
        if let Some(close) = self.close.take() {
            return self.close_datagram(&close);
        }
        if self.is_closed() {
            return None;
        }
        let size = usize::from(self.spec.initial_datagram_size);
        let mut room = size;
        let mut drafts = Vec::new();
        for space in [SpaceId::Initial, SpaceId::Handshake, SpaceId::Data] {
            drafts.extend(self.draft(now, space, &mut room));
        }
        if drafts.is_empty() {
            return None;
        }
        let padded = drafts.iter().any(|draft| draft.space == SpaceId::Initial);
        let sent_handshake = drafts.iter().any(|draft| draft.space == SpaceId::Handshake);
        let exact: usize = (drafts.iter())
            .map(|draft| {
                let number = self.spaces.get(draft.space).next_number;
                self.header(draft.space, number).0.len() + draft.payload.len() + TAG_LEN
            })
            .sum();
        if padded && let Some(last) = drafts.last_mut() {
            let padding = size.saturating_sub(exact);
            last.payload.resize(last.payload.len() + padding, 0);
        }
        let mut datagram = Vec::with_capacity(size);
        for draft in drafts {
            self.seal_draft(now, draft, &mut datagram);
        }
        if sent_handshake && self.spaces.get(SpaceId::Initial).write.is_some() {
            self.drop_space(SpaceId::Initial);
        }
        Some(datagram)
    }

    /// The packet `space` sends within `room`, which it then shrinks; `None` if the space has
    /// no keys or nothing to send.
    fn draft(&mut self, now: Instant, space: SpaceId, room: &mut usize) -> Option<Draft> {
        if self.spaces.get(space).write.is_none() || *room <= MAX_OVERHEAD {
            return None;
        }
        let draft = self.fill(now, space, *room - MAX_OVERHEAD);
        if draft.payload.is_empty() {
            return None;
        }
        *room -= draft.payload.len() + MAX_OVERHEAD;
        Some(draft)
    }

    fn fill(&mut self, now: Instant, space: SpaceId, room: usize) -> Draft {
        let mut draft = Draft::new(space, Vec::new());
        let state = self.spaces.get_mut(space);
        state.write_ack(now, &mut draft.payload);
        let congested = !self
            .recovery
            .can_send(u64::try_from(room).unwrap_or(u64::MAX));
        let sendable = !congested || state.probe;
        if sendable {
            state.write_crypto(&mut draft, room);
        }
        if space == SpaceId::Data && sendable {
            self.fill_data(&mut draft, room);
        }
        self.spaces.get_mut(space).end_probe(&mut draft, room);
        draft
    }

    fn fill_data(&mut self, draft: &mut Draft, room: usize) {
        let out = &mut draft.payload;
        if self.owed.max_data {
            write::max_data(self.limits.max_data, out);
            draft.frames.push(Sent::MaxData);
            self.owed.max_data = false;
        }
        if self.owed.max_uni {
            write::max_streams_uni(self.limits.max_uni, out);
            draft.frames.push(Sent::MaxStreamsUni);
            self.owed.max_uni = false;
        }
        for sequence in self.retire.drain(..) {
            out.extend([0x19]);
            crate::varint::put(sequence, out).ok();
            draft.frames.push(Sent::RetireConnectionId(sequence));
        }
        if let Some(data) = self.path_response.take() {
            write::path_response(data, out);
            draft.frames.push(Sent::PathResponse(data));
        }
        write_stream_controls(&mut self.streams, draft, room);
        let mut budget = Budget {
            room,
            credit: self.peer.as_ref().map_or(0, |peer| peer.max_data),
            sent: self.sent_data,
        };
        write_stream_data(&mut self.streams, draft, &mut budget);
        self.sent_data = budget.sent;
        draft.eliciting |= !draft.frames.is_empty();
    }

    fn header(&self, space: SpaceId, number: u64) -> (Vec<u8>, usize) {
        let largest_acked = self.spaces.get(space).flight.largest_acked;
        let len = number_len(number, largest_acked, self.least_number_len(space));
        let bits = u8::try_from(len - 1).unwrap_or(3);
        let mut header = Vec::with_capacity(64);
        match space {
            SpaceId::Data => self.short_header(bits, &mut header),
            SpaceId::Initial | SpaceId::Handshake => self.long_header(space, bits, &mut header),
        }
        header.extend(number.to_be_bytes().get(8 - len..).unwrap_or_default());
        (header, len)
    }

    /// The shortest packet number length `space` writes: the spec's for Initial packets.
    fn least_number_len(&self, space: SpaceId) -> usize {
        if space == SpaceId::Initial {
            usize::from(self.spec.packet_number_lengths.last().copied().unwrap_or(1))
        } else {
            1
        }
    }

    fn short_header(&self, bits: u8, header: &mut Vec<u8>) {
        header.push(0x40 | u8::from(self.key_phase) << 2 | bits);
        header.extend(&self.dcid);
    }

    fn long_header(&self, space: SpaceId, bits: u8, header: &mut Vec<u8>) {
        let kind = if space == SpaceId::Initial {
            0xc0
        } else {
            0xe0
        };
        header.push(kind | bits);
        header.extend(self.spec.version.to_be_bytes());
        header.push(u8::try_from(self.dcid.len()).unwrap_or(0));
        header.extend(&self.dcid);
        header.push(0);
        if space == SpaceId::Initial {
            crate::varint::put(u64::try_from(self.token.len()).unwrap_or(0), header).ok();
            header.extend(&self.token);
        }
        header.extend([0, 0]);
    }

    fn seal_draft(&mut self, now: Instant, draft: Draft, datagram: &mut Vec<u8>) {
        let number = self.spaces.get_mut(draft.space).next_number;
        let (header, number_len) = self.header(draft.space, number);
        let start = datagram.len();
        let plain = Plain {
            header,
            number,
            number_len,
            payload: draft.payload,
        };
        let Some(keys) = self.spaces.get_mut(draft.space).write.as_mut() else {
            return;
        };
        if seal(plain, keys, datagram).is_err() {
            datagram.truncate(start);
            return self.fail(code::INTERNAL_ERROR, "packet protection failed");
        }
        let state = self.spaces.get_mut(draft.space);
        state.next_number += 1;
        let packet = SentPacket {
            time: now,
            size: u64::try_from(datagram.len() - start).unwrap_or(0),
            eliciting: draft.eliciting,
            frames: draft.frames,
        };
        let dropped = self.recovery.on_sent(&mut state.flight, number, packet);
        self.requeue(draft.space, &dropped);
        if draft.eliciting {
            self.last_sent = now;
        }
    }

    fn close_datagram(&mut self, close: &(u64, bool, Vec<u8>)) -> Option<Vec<u8>> {
        let space = [SpaceId::Data, SpaceId::Handshake, SpaceId::Initial]
            .into_iter()
            .find(|space| self.spaces.get_mut(*space).write.is_some())?;
        let (code, application, reason) = close;
        let mut payload = Vec::new();
        if *application && space != SpaceId::Data {
            write::connection_close(code::APPLICATION_ERROR, false, b"", &mut payload);
        } else {
            write::connection_close(*code, *application, reason, &mut payload);
        }
        if space == SpaceId::Initial {
            let size = usize::from(self.spec.initial_datagram_size);
            payload.resize(size.saturating_sub(MAX_OVERHEAD), 0);
        }
        let draft = Draft::new(space, payload);
        let mut datagram = Vec::new();
        self.seal_draft(Instant::now(), draft, &mut datagram);
        Some(datagram)
    }
}
