use std::ops::Range;
use std::time::{Duration, Instant};

use super::{Connection, Event, SpaceId};
use crate::quic::error::{ConnectionError, code};
use crate::quic::frame::Frame;
use crate::quic::recovery::{Ack, Sent};
use crate::quic::write::Chunk;

/// New connection IDs from the server kept for later use; past it they are retired.
const SPARE_CIDS: usize = 4;

impl Connection {
    pub(super) fn on_frame(&mut self, now: Instant, space: SpaceId, frame: Frame<'_>) {
        let handshake_frame = matches!(
            frame,
            Frame::Padding
                | Frame::Ping
                | Frame::Ack { .. }
                | Frame::Crypto { .. }
                | Frame::ConnectionClose {
                    application: false,
                    ..
                }
        );
        if space != SpaceId::Data && !handshake_frame {
            return self.fail(code::PROTOCOL_VIOLATION, "frame not allowed before 1-RTT");
        }
        match frame {
            Frame::Padding
            | Frame::Ping
            | Frame::NewToken
            | Frame::Blocked
            | Frame::RetireConnectionId
            | Frame::PathResponse
            | Frame::Datagram => {}
            Frame::Ack { ranges, delay } => {
                let delay = self.ack_delay(space, delay);
                self.on_ack(
                    now,
                    space,
                    &Ack {
                        ranges: &ranges,
                        delay,
                    },
                );
            }
            Frame::Crypto { offset, data } => self.on_crypto(space, offset, data),
            Frame::Stream {
                id,
                offset,
                data,
                fin,
            } => self.on_stream(&Chunk {
                id,
                offset,
                data,
                fin,
            }),
            Frame::ResetStream {
                id,
                code,
                final_size,
            } => self.on_reset(id, code, final_size),
            Frame::StopSending { id, code } => self.on_stop_sending(id, code),
            Frame::MaxData(max) => self.on_max_data(max),
            Frame::MaxStreamData { id, max } => self.on_max_stream_data(id, max),
            Frame::MaxStreams { bidi, max } => self.on_max_streams(bidi, max),
            Frame::NewConnectionId {
                sequence,
                retire_prior_to,
                id,
            } => self.on_new_connection_id(sequence, retire_prior_to, id),
            Frame::PathChallenge(data) => self.path_response = Some(data),
            Frame::ConnectionClose {
                code,
                application,
                reason,
            } => {
                self.error = Some(ConnectionError::PeerClosed {
                    code,
                    application,
                    reason: String::from_utf8_lossy(reason).into_owned(),
                });
            }
            Frame::HandshakeDone => self.on_handshake_confirmed(),
        }
    }

    /// An ACK frame's delay field as time: scaled by the peer's exponent, and zero outside
    /// the application space.
    fn ack_delay(&self, space: SpaceId, delay: u64) -> Duration {
        let exponent = self.peer.as_ref().map_or(3, |peer| peer.ack_delay_exponent);
        if space == SpaceId::Data {
            Duration::from_micros(delay.saturating_mul(1 << exponent))
        } else {
            Duration::ZERO
        }
    }

    fn on_ack(&mut self, now: Instant, space: SpaceId, ack: &Ack<'_>) {
        let next = self.spaces.get_mut(space).next_number;
        if ack
            .ranges
            .first()
            .is_some_and(|&(_, largest)| largest >= next)
        {
            return self.fail(code::PROTOCOL_VIOLATION, "ACK of a packet never sent");
        }
        let flight = &mut self.spaces.get_mut(space).flight;
        let settled = self.recovery.on_ack(flight, ack, now);
        for sent in &settled.acked {
            self.on_acked(space, sent);
        }
        self.requeue(space, &settled.lost);
    }

    fn on_max_data(&mut self, max: u64) {
        if let Some(peer) = &mut self.peer {
            peer.max_data = peer.max_data.max(max);
        }
    }

    fn on_max_stream_data(&mut self, id: u64, max: u64) {
        let send = self
            .streams
            .get_mut(&id)
            .and_then(|stream| stream.send.as_mut());
        if let Some(send) = send {
            send.max = send.max.max(max);
        }
    }

    fn on_max_streams(&mut self, bidi: bool, max: u64) {
        let Some(peer) = &mut self.peer else {
            return;
        };
        let limit = if bidi {
            &mut peer.max_streams_bidi
        } else {
            &mut peer.max_streams_uni
        };
        *limit = (*limit).max(max);
    }

    fn on_acked(&mut self, space: SpaceId, sent: &Sent) {
        match *sent {
            Sent::Crypto { offset, len } => {
                self.spaces
                    .get_mut(space)
                    .crypto_send
                    .on_ack(offset, len, false);
            }
            Sent::Stream {
                id,
                offset,
                len,
                fin,
            } => self.on_stream_acked(id, offset..offset + len, fin),
            Sent::Reset(id) => self.on_reset_acked(id),
            Sent::MaxData
            | Sent::MaxStreamData(_)
            | Sent::MaxStreamsUni
            | Sent::StopSending(_)
            | Sent::RetireConnectionId(_)
            | Sent::PathResponse(_) => {}
        }
    }

    fn on_stream_acked(&mut self, id: u64, range: Range<u64>, fin: bool) {
        let Some(stream) = self.streams.get_mut(&id) else {
            return;
        };
        let Some(send) = &mut stream.send else {
            return;
        };
        send.on_ack(range.start, range.end - range.start, fin);
        if send.is_done() && stream.recv.is_none() {
            self.streams.remove(&id);
        }
    }

    fn on_reset_acked(&mut self, id: u64) {
        let Some(stream) = self.streams.get_mut(&id) else {
            return;
        };
        stream.send = None;
        if stream.recv.is_none() {
            self.streams.remove(&id);
        }
    }

    fn on_stop_sending(&mut self, id: u64, error: u64) {
        let Some(stream) = self.streams.get_mut(&id) else {
            return;
        };
        if stream.send.is_none() {
            return self.fail(
                code::STREAM_STATE_ERROR,
                "STOP_SENDING for a receive-only stream",
            );
        }
        if stream.reset.is_none() {
            stream.reset = Some((error, true));
        }
        self.events
            .push_back(Event::StopSending { id, code: error });
    }

    fn on_new_connection_id(&mut self, sequence: u64, retire_prior_to: u64, id: &[u8]) {
        if self.dcid.is_empty() {
            return self.fail(
                code::PROTOCOL_VIOLATION,
                "new connection ID on a zero-length one",
            );
        }
        if sequence >= retire_prior_to && sequence > self.cid_sequence {
            self.cids.insert(sequence, id.to_vec());
        }
        if retire_prior_to > self.cid_sequence && !self.retire_prior_to(retire_prior_to) {
            return;
        }
        while self.cids.len() > SPARE_CIDS
            && let Some((oldest, _)) = self.cids.pop_first()
        {
            self.retire.push(oldest);
        }
    }

    /// Retires every connection ID below `retire_prior_to` and moves to the next one; false
    /// if none is left.
    fn retire_prior_to(&mut self, retire_prior_to: u64) -> bool {
        let Some((&next, _)) = self.cids.range(retire_prior_to..).next() else {
            self.fail(code::PROTOCOL_VIOLATION, "every connection ID retired");
            return false;
        };
        let retired = self.cid_sequence..retire_prior_to.min(next);
        self.retire.extend(retired);
        if let Some(cid) = self.cids.remove(&next) {
            self.dcid = cid;
        }
        self.cid_sequence = next;
        true
    }

    /// The handshake is confirmed: the Initial and Handshake keys go.
    fn on_handshake_confirmed(&mut self) {
        for space in [SpaceId::Initial, SpaceId::Handshake] {
            self.drop_space(space);
        }
    }

    pub(super) fn drop_space(&mut self, space: SpaceId) {
        let state = self.spaces.get_mut(space);
        state.read = None;
        state.write = None;
        state.ack_pending = false;
        state.ack_deadline = None;
        self.recovery.discard(&mut state.flight);
    }
}
