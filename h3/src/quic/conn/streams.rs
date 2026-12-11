use super::limits::Limits;
use super::{Connection, Event, Stream};
use crate::quic::error::code;
use crate::quic::stream::{DataError, RecvBuf, SendBuf};
use crate::quic::write::Chunk;

/// Stream IDs by initiator and direction (RFC 9000 section 2.1).
pub(crate) const fn is_server_uni(id: u64) -> bool {
    id & 3 == 3
}

impl Connection {
    /// Opens a bidirectional stream, or `None` while the peer allows no more.
    pub(crate) fn open_bidi(&mut self) -> Option<u64> {
        let peer = self.peer.as_ref()?;
        if self.opened_bidi >= peer.max_streams_bidi {
            return None;
        }
        let id = self.opened_bidi * 4;
        self.opened_bidi += 1;
        let stream = Stream {
            send: Some(SendBuf::new(peer.max_stream_data_bidi)),
            recv: Some(RecvBuf::new(self.limits.bidi_window)),
            ..Stream::default()
        };
        self.streams.insert(id, stream);
        Some(id)
    }

    /// Opens a unidirectional stream, or `None` while the peer allows no more.
    pub(crate) fn open_uni(&mut self) -> Option<u64> {
        let peer = self.peer.as_ref()?;
        if self.opened_uni >= peer.max_streams_uni {
            return None;
        }
        let id = self.opened_uni * 4 + 2;
        self.opened_uni += 1;
        let stream = Stream {
            send: Some(SendBuf::new(peer.max_stream_data_uni)),
            ..Stream::default()
        };
        self.streams.insert(id, stream);
        Some(id)
    }

    /// Queues `bytes` on stream `id`, then its end when `fin`. Does nothing on a stream that
    /// is gone or was reset.
    pub(crate) fn write(&mut self, id: u64, bytes: &[u8], fin: bool) {
        let Some(stream) = self.streams.get_mut(&id) else {
            return;
        };
        let Some(send) = stream.send.as_mut().filter(|_| stream.reset.is_none()) else {
            return;
        };
        send.write(bytes);
        if fin {
            send.finish();
        }
    }

    /// The bytes now in order on stream `id`, and whether the stream ended. Reading gives the
    /// peer flow control credit back.
    pub(crate) fn read(&mut self, id: u64) -> (Vec<u8>, bool) {
        let Some(stream) = self.streams.get_mut(&id) else {
            return (Vec::new(), false);
        };
        let Some(recv) = stream.recv.as_mut() else {
            return (Vec::new(), false);
        };
        let bytes = recv.read();
        let finished = recv.is_finished();
        let window = if is_server_uni(id) {
            self.limits.uni_window
        } else {
            self.limits.bidi_window
        };
        if !finished && let Some(max) = Limits::moved(recv.read, recv.max, window) {
            recv.max = max;
            stream.max_pending = true;
        }
        self.read_data += u64::try_from(bytes.len()).unwrap_or(0);
        let limits = &mut self.limits;
        if let Some(max) = Limits::moved(self.read_data, limits.max_data, limits.data_window) {
            limits.max_data = max;
            self.owed.max_data = true;
        }
        if finished {
            self.retire_recv(id);
        }
        (bytes, finished)
    }

    /// Resets stream `id`'s sending side, and asks the peer to stop its own, with `code`.
    pub(crate) fn reset(&mut self, id: u64, code: u64) {
        let Some(stream) = self.streams.get_mut(&id) else {
            return;
        };
        if stream.send.is_some() && stream.reset.is_none() {
            stream.reset = Some((code, true));
        }
        if stream.recv.as_ref().is_some_and(|recv| !recv.is_finished()) {
            stream.stop = Some((code, true));
        }
    }

    /// Drops the receiving side of a stream the peer finished or reset; a peer stream that
    /// is then gone lets the peer open another.
    fn retire_recv(&mut self, id: u64) {
        let Some(stream) = self.streams.get_mut(&id) else {
            return;
        };
        stream.recv = None;
        let done = stream.send.as_ref().is_none_or(SendBuf::is_done) && stream.reset.is_none();
        if !done {
            return;
        }
        self.streams.remove(&id);
        if is_server_uni(id) {
            self.limits.max_uni += 1;
            self.owed.max_uni = true;
        }
    }

    /// Takes in a STREAM frame.
    pub(super) fn on_stream(&mut self, chunk: &Chunk<'_>) {
        let id = chunk.id;
        if id & 2 == 2 && !is_server_uni(id) {
            return self.fail(
                code::STREAM_STATE_ERROR,
                "data on our unidirectional stream",
            );
        }
        if !self.accept_peer_stream(id) {
            return;
        }
        let Some(recv) = self
            .streams
            .get_mut(&id)
            .and_then(|stream| stream.recv.as_mut())
        else {
            return;
        };
        let grew = match recv.insert(chunk.offset, chunk.data, chunk.fin) {
            Ok(grew) => grew,
            Err(error) => return self.data_error(error),
        };
        self.received_data += grew;
        if self.received_data > self.limits.max_data {
            return self.fail(code::FLOW_CONTROL_ERROR, "data past the connection limit");
        }
        if recv.has_data() || recv.is_finished() {
            self.events.push_back(Event::Readable(id));
        }
    }

    pub(super) fn data_error(&mut self, error: DataError) {
        match error {
            DataError::FlowControl => {
                self.fail(code::FLOW_CONTROL_ERROR, "data past a stream limit");
            }
            DataError::FinalSize => self.fail(code::FINAL_SIZE_ERROR, "data past the final size"),
            DataError::Fragmented => {
                self.fail(code::INTERNAL_ERROR, "too many out-of-order stream pieces");
            }
        }
    }

    /// Opens a stream the peer started, within the limits we advertised; false if the frame is
    /// for a stream already gone, or broke a limit.
    fn accept_peer_stream(&mut self, id: u64) -> bool {
        if self.streams.contains_key(&id) {
            return true;
        }
        let sequence = id / 4;
        if id & 1 == 0 {
            return self.on_gone_own_stream(sequence);
        }
        let uni = is_server_uni(id);
        let (limit, window, count) = if uni {
            (self.limits.max_uni, self.limits.uni_window, self.peer_uni)
        } else {
            (
                self.limits.max_bidi,
                self.limits.bidi_window,
                self.peer_bidi,
            )
        };
        if sequence >= limit {
            self.fail(
                code::STREAM_LIMIT_ERROR,
                "stream past the limit we advertised",
            );
            return false;
        }
        if sequence < count {
            return false;
        }
        if uni {
            self.peer_uni = sequence + 1;
        } else {
            self.peer_bidi = sequence + 1;
        }
        let stream = Stream {
            recv: Some(RecvBuf::new(window)),
            ..Stream::default()
        };
        self.streams.insert(id, stream);
        true
    }

    /// A frame for our bidirectional stream number `sequence`, which is gone: fine if we
    /// opened it, a violation if not. Always false: nothing is left to take the frame.
    fn on_gone_own_stream(&mut self, sequence: u64) -> bool {
        if sequence >= self.opened_bidi {
            self.fail(
                code::STREAM_STATE_ERROR,
                "frame for a stream we never opened",
            );
        }
        false
    }

    /// Takes in a `RESET_STREAM` frame.
    pub(super) fn on_reset(&mut self, id: u64, error: u64, final_size: u64) {
        if !self.accept_peer_stream(id) {
            return;
        }
        let Some(recv) = self
            .streams
            .get_mut(&id)
            .and_then(|stream| stream.recv.as_mut())
        else {
            return;
        };
        if recv.final_size().is_some_and(|size| size != final_size) || final_size < recv.highest {
            return self.fail(code::FINAL_SIZE_ERROR, "reset moved the final size");
        }
        if final_size > recv.max {
            return self.fail(code::FLOW_CONTROL_ERROR, "reset past a stream limit");
        }
        self.received_data += final_size - recv.highest;
        self.read_data += final_size - recv.read;
        self.events.push_back(Event::Reset { id, code: error });
        self.retire_recv(id);
    }
}
