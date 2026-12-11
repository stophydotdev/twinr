use std::ops::Range;
use std::time::Instant;

use super::{Connection, SpaceId};
use crate::initial::secrets;
use crate::quic::error::{ConnectionError, code};
use crate::quic::frame::{Frame, read_all};
use crate::quic::keys::Keys;
use crate::quic::packet::{Kind, parse, retry_is_authentic, unprotect};
use crate::quic::recovery::{Recovery, Sent};

/// Received packet numbers each space remembers for its ACK frames.
const ACK_RANGES: usize = 32;

/// A packet whose header protection is still on.
struct Incoming<'a> {
    space: SpaceId,
    packet: &'a mut [u8],
    number_at: usize,
    scid: Vec<u8>,
}

/// A packet's number, first byte, and where its frames are, once decrypted.
struct Opened {
    number: u64,
    first: u8,
    frames: Range<usize>,
}

impl Connection {
    /// Takes in one datagram from the server: every packet coalesced in it.
    pub(crate) fn receive(&mut self, now: Instant, datagram: &mut [u8]) {
        let mut next = Some(0);
        while let Some(at) = next
            && at < datagram.len()
            && !self.is_closed()
        {
            next = self.receive_packet(now, datagram, at);
        }
    }

    /// Takes in the packet at `at`, and returns where the next one starts, or `None` to stop.
    fn receive_packet(&mut self, now: Instant, datagram: &mut [u8], at: usize) -> Option<usize> {
        let header = parse(datagram, at, 0)?;
        let space = match header.kind {
            Kind::VersionNegotiation => {
                self.on_version_negotiation();
                return None;
            }
            Kind::Retry => {
                self.on_retry(datagram, header.scid, header.token);
                return None;
            }
            Kind::ZeroRtt => None,
            Kind::Initial => Some(SpaceId::Initial),
            Kind::Handshake => Some(SpaceId::Handshake),
            Kind::Short => Some(SpaceId::Data),
        };
        let end = header.end;
        if let Some(space) = space
            && let Some(packet) = datagram.get_mut(at..end)
        {
            let scid = datagram_slice(packet, at, header.scid);
            let number_at = header.number_at - at;
            self.on_packet(
                now,
                Incoming {
                    space,
                    packet,
                    number_at,
                    scid,
                },
            );
        }
        Some(end)
    }

    fn on_version_negotiation(&mut self) {
        if self.server_scid.is_none() && self.error.is_none() {
            self.error = Some(ConnectionError::VersionNegotiation);
        }
    }

    fn on_retry(&mut self, datagram: &[u8], scid: Range<usize>, token: Range<usize>) {
        if self.retry_scid.is_some() || self.server_scid.is_some() {
            return;
        }
        let (Some(scid), Some(token)) = (datagram.get(scid), datagram.get(token)) else {
            return;
        };
        if !retry_is_authentic(datagram, &self.original_dcid) || scid == self.original_dcid {
            return;
        }
        let Ok((client, server)) = secrets(scid) else {
            return;
        };
        let (Ok(write), Ok(read)) = (Keys::new(0x1301, &client), Keys::new(0x1301, &server)) else {
            return;
        };
        self.dcid = scid.to_vec();
        self.retry_scid = Some(scid.to_vec());
        self.token = token.to_vec();
        let initial = self.spaces.get_mut(SpaceId::Initial);
        initial.write = Some(write);
        initial.read = Some(read);
        let unacked = Recovery::unacked(&initial.flight);
        self.recovery
            .discard(&mut self.spaces.get_mut(SpaceId::Initial).flight);
        self.requeue(SpaceId::Initial, &unacked);
    }

    fn on_packet(&mut self, now: Instant, incoming: Incoming<'_>) {
        let Incoming {
            space,
            packet,
            number_at,
            scid,
        } = incoming;
        let largest = self.spaces.get(space).received.largest();
        let Some(Opened {
            number,
            first,
            frames,
        }) = self.open(space, packet, number_at)
        else {
            return;
        };
        let reserved = if first & 0x80 != 0 { 0x0c } else { 0x18 };
        if first & reserved != 0 {
            return self.fail(code::PROTOCOL_VIOLATION, "reserved header bits set");
        }
        if self.spaces.get(space).received.contains(number) {
            return;
        }
        let Some(frames) = packet.get(frames).and_then(read_all) else {
            return self.fail(code::FRAME_ENCODING_ERROR, "malformed frame");
        };
        if space == SpaceId::Initial && self.server_scid.is_none() {
            self.dcid.clone_from(&scid);
            self.server_scid = Some(scid);
        }
        let state = self.spaces.get_mut(space);
        state.received.insert(number, number, ACK_RANGES);
        if largest.is_none_or(|largest| number > largest) {
            state.largest_received_at = Some(now);
        }
        self.last_activity = now;
        let eliciting = frames.iter().any(Frame::elicits_ack);
        let mut frames = frames.into_iter();
        while !self.is_closed()
            && let Some(frame) = frames.next()
        {
            self.on_frame(now, space, frame);
        }
        if eliciting {
            self.note_eliciting(now, space);
        }
    }

    /// Removes the packet's protection, with the next keys when the key phase flipped, which
    /// then become current.
    fn open(&mut self, space: SpaceId, packet: &mut [u8], number_at: usize) -> Option<Opened> {
        let largest = self.spaces.get(space).received.largest();
        let keys = self.spaces.get(space).read.as_ref()?;
        let (number, payload_at, first) = unprotect(packet, number_at, keys, largest).ok()?;
        let phase_flipped = space == SpaceId::Data && (first & 0x04 != 0) != self.key_phase;
        let (header, sealed) = packet.split_at_mut(payload_at);
        let len = if phase_flipped {
            let mut next = keys.next().ok()?;
            let opened = next.open(number, header, sealed).ok()?;
            self.rotate_keys(next);
            opened
        } else {
            let current = self.spaces.get_mut(space).read.as_mut()?;
            current.open(number, header, sealed).ok()?
        };
        let frames = payload_at..payload_at + len;
        Some(Opened {
            number,
            first,
            frames,
        })
    }

    fn rotate_keys(&mut self, next_read: Keys) {
        let space = self.spaces.get_mut(SpaceId::Data);
        let next_write = space.write.as_ref().and_then(|keys| keys.next().ok());
        if let Some(write) = next_write {
            space.read = Some(next_read);
            space.write = Some(write);
            self.key_phase = !self.key_phase;
        }
    }

    fn note_eliciting(&mut self, now: Instant, space: SpaceId) {
        let state = self.spaces.get_mut(space);
        state.unacked_eliciting += 1;
        if space != SpaceId::Data || state.unacked_eliciting >= 2 {
            state.ack_pending = true;
        } else if state.ack_deadline.is_none() {
            state.ack_deadline = Some(now + self.recovery.max_ack_delay);
        }
    }

    /// Puts what lost packets carried back in line to be sent.
    pub(super) fn requeue(&mut self, space: SpaceId, lost: &[Sent]) {
        for sent in lost {
            self.requeue_one(space, sent);
        }
    }

    fn requeue_one(&mut self, space: SpaceId, sent: &Sent) {
        match *sent {
            Sent::Crypto { offset, len } => {
                self.spaces
                    .get_mut(space)
                    .crypto_send
                    .on_lost(offset, len, false);
            }
            Sent::Stream {
                id,
                offset,
                len,
                fin,
            } => self.on_stream_lost(id, offset..offset + len, fin),
            Sent::MaxData => self.owed.max_data = true,
            Sent::MaxStreamsUni => self.owed.max_uni = true,
            Sent::MaxStreamData(id) => self.owe_max_stream_data(id),
            Sent::Reset(id) => self.mark_pending(id, true),
            Sent::StopSending(id) => self.mark_pending(id, false),
            Sent::RetireConnectionId(sequence) => self.retire.push(sequence),
            Sent::PathResponse(data) => self.path_response = Some(data),
        }
    }

    fn on_stream_lost(&mut self, id: u64, range: Range<u64>, fin: bool) {
        let send = self
            .streams
            .get_mut(&id)
            .and_then(|stream| stream.send.as_mut());
        if let Some(send) = send {
            send.on_lost(range.start, range.end - range.start, fin);
        }
    }

    fn owe_max_stream_data(&mut self, id: u64) {
        if let Some(stream) = self.streams.get_mut(&id) {
            stream.max_pending = stream.recv.is_some();
        }
    }

    fn mark_pending(&mut self, id: u64, reset: bool) {
        let Some(stream) = self.streams.get_mut(&id) else {
            return;
        };
        let slot = if reset {
            &mut stream.reset
        } else {
            &mut stream.stop
        };
        if let Some((_, pending)) = slot {
            *pending = true;
        }
    }
}

fn datagram_slice(packet: &[u8], at: usize, range: Range<usize>) -> Vec<u8> {
    let range = range.start.saturating_sub(at)..range.end.saturating_sub(at);
    packet.get(range).unwrap_or_default().to_vec()
}
