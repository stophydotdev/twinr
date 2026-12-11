//! The server's unidirectional streams: its control stream, and the QPACK encoder stream that
//! unblocks requests.

use std::sync::atomic::Ordering;

use super::Session;
use crate::client::error::{Error, code};
use crate::client::peer::{Control, PeerStream, Violation, control_frames};

impl Session {
    pub(super) fn on_peer_stream(&mut self, id: u64, bytes: &[u8], fin: bool) {
        let stream = self
            .peer
            .entry(id)
            .or_insert(PeerStream::Untyped(Vec::new()));
        let PeerStream::Untyped(buffer) = stream else {
            return self.on_typed_stream(id, bytes, fin);
        };
        buffer.extend_from_slice(bytes);
        match PeerStream::typed(buffer, self.seen_control) {
            Ok(None) => {}
            Ok(Some((typed, rest))) => {
                self.set_stream_type(id, typed);
                self.on_peer_stream(id, &rest, fin);
            }
            Err((code, reason)) => self.fail(code, reason),
        }
    }

    fn set_stream_type(&mut self, id: u64, typed: PeerStream) {
        self.seen_control |= matches!(typed, PeerStream::Control(_));
        if matches!(typed, PeerStream::Ignored) {
            self.conn.reset(id, code::STREAM_CREATION_ERROR);
        }
        self.peer.insert(id, typed);
    }

    fn on_typed_stream(&mut self, id: u64, bytes: &[u8], fin: bool) {
        let Some(stream) = self.peer.get_mut(&id) else {
            return;
        };
        let critical = !matches!(stream, PeerStream::Ignored);
        let result = match stream {
            PeerStream::Control(buffer) => {
                buffer.extend_from_slice(bytes);
                control_frames(buffer, self.settled).map(|frames| self.on_control_frames(&frames))
            }
            PeerStream::Encoder => self.on_encoder_stream(bytes),
            PeerStream::Untyped(_) | PeerStream::Decoder | PeerStream::Ignored => Ok(()),
        };
        if let Err((code, reason)) = result {
            return self.fail(code, reason);
        }
        if fin && critical {
            self.fail(
                code::CLOSED_CRITICAL_STREAM,
                "server closed a critical stream",
            );
        }
    }

    fn on_encoder_stream(&mut self, bytes: &[u8]) -> Result<(), Violation> {
        if self.decoder.on_encoder_stream(bytes).is_err() {
            return Err((code::QPACK_ENCODER_STREAM_ERROR, "bad encoder stream"));
        }
        self.unblock();
        Ok(())
    }

    fn on_control_frames(&mut self, frames: &[Control]) {
        for frame in frames {
            self.on_control(frame);
        }
    }

    fn on_control(&mut self, frame: &Control) {
        match *frame {
            Control::Settings(_) => self.settled = true,
            Control::GoAway(id) => self.on_goaway(id),
        }
    }

    fn on_goaway(&mut self, id: u64) {
        if !id.is_multiple_of(4) || self.goaway.is_some_and(|earlier| id > earlier) {
            return self.fail(code::ID_ERROR, "invalid GOAWAY stream ID");
        }
        self.goaway = Some(id);
        self.open.store(false, Ordering::Relaxed);
        for (_, pending) in self.requests.extract_if(|request, _| *request >= id) {
            pending.respond.send(Err(Error::Refused)).ok();
        }
        for queued in self.queued.drain(..) {
            queued.respond.send(Err(Error::Refused)).ok();
        }
    }

    fn unblock(&mut self) {
        let blocked: Vec<u64> = (self.requests.iter())
            .filter(|(_, pending)| pending.exchange.is_blocked())
            .map(|(id, _)| *id)
            .collect();
        for id in blocked {
            self.unblock_one(id);
        }
        self.flush_decoder();
    }

    fn unblock_one(&mut self, id: u64) {
        let Some(pending) = self.requests.get_mut(&id) else {
            return;
        };
        let step = pending.exchange.unblock(pending.fin, &mut self.decoder);
        self.on_step(id, step);
    }

    /// Sends what the QPACK decoder owes the server, opening our decoder stream first.
    pub(super) fn flush_decoder(&mut self) {
        let instructions = self.decoder.take_decoder_stream();
        if instructions.is_empty() {
            return;
        }
        if let Some(id) = self.decoder_stream() {
            self.conn.write(id, &instructions, false);
        }
    }

    /// Our QPACK decoder stream, opened on first use.
    fn decoder_stream(&mut self) -> Option<u64> {
        if self.decoder_stream.is_none() {
            self.decoder_stream = self.conn.open_uni();
            self.conn.write(self.decoder_stream?, &[0x03], false);
        }
        self.decoder_stream
    }
}
