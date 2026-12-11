//! Stream and CRYPTO data: what is left to send or resend, and what arrived out of order.

use std::collections::{BTreeMap, VecDeque};
use std::ops::Range;

use crate::quic::ranges::{Ranges, cut};

/// Out-of-order pieces one receive buffer holds before the peer is cut off, as Chrome's
/// `QuicStreamSequencerBuffer` caps its intervals.
const MAX_PIECES: usize = 1_024;

/// What a peer did wrong with stream data.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum DataError {
    /// Data past the limit we advertised: `FLOW_CONTROL_ERROR`.
    FlowControl,
    /// Data past the final size, or a final size that moved: `FINAL_SIZE_ERROR`.
    FinalSize,
    /// Too many out-of-order pieces at once.
    Fragmented,
}

/// Bytes to send on one stream, or one CRYPTO level, and what became of each.
#[derive(Debug, Default)]
pub(crate) struct SendBuf {
    data: VecDeque<u8>,
    /// The offset of `data[0]`: everything before it was acknowledged.
    base: u64,
    /// Bytes below this offset went out at least once.
    sent: u64,
    lost: Ranges,
    acked: Ranges,
    fin: Option<u64>,
    fin_pending: bool,
    fin_acked: bool,
    /// The peer's limit for this stream; `u64::MAX` for CRYPTO.
    pub(crate) max: u64,
}

impl SendBuf {
    pub(crate) fn new(max: u64) -> Self {
        Self {
            max,
            ..Self::default()
        }
    }

    pub(crate) fn write(&mut self, bytes: &[u8]) {
        self.data.extend(bytes);
    }

    pub(crate) fn finish(&mut self) {
        if self.fin.is_none() {
            self.fin = Some(self.end());
            self.fin_pending = true;
        }
    }

    fn end(&self) -> u64 {
        self.base + u64::try_from(self.data.len()).unwrap_or(u64::MAX)
    }

    /// How many new bytes, never sent before, the stream limit allows now.
    pub(crate) fn unsent(&self) -> u64 {
        self.end().min(self.max).saturating_sub(self.sent)
    }

    pub(crate) fn wants_to_send(&self) -> bool {
        !self.lost.is_empty() || self.unsent() > 0 || self.fin_pending
    }

    /// The next chunk to send, of at most `room` bytes and `credit` new ones: lost bytes first,
    /// then new ones. Returns its offset, bytes, whether it carries the fin, and how many new
    /// bytes it used.
    pub(crate) fn next(&mut self, room: usize, credit: u64) -> Option<(u64, Vec<u8>, bool, u64)> {
        let room = u64::try_from(room).unwrap_or(u64::MAX);
        let (offset, len, fresh) = if let Some((low, high)) = self.lost.descending().last() {
            (low, (high - low + 1).min(room), 0)
        } else {
            let len = self.unsent().min(credit).min(room);
            (self.sent, len, len)
        };
        let end = offset + len;
        let fin = self.fin_pending && self.fin == Some(end);
        if len == 0 && !fin {
            return None;
        }
        if fresh == 0 && len > 0 {
            self.lost.remove_range(offset, end - 1);
        }
        self.sent = self.sent.max(end);
        if fin {
            self.fin_pending = false;
        }
        let start = usize::try_from(offset.saturating_sub(self.base)).ok()?;
        let stop = usize::try_from(end - self.base).ok()?;
        let bytes = self.data.range(start..stop).copied().collect();
        Some((offset, bytes, fin, fresh))
    }

    pub(crate) fn on_ack(&mut self, offset: u64, len: u64, fin: bool) {
        if len > 0 {
            self.acked.insert(offset, offset + len - 1, usize::MAX);
        }
        self.fin_acked |= fin;
        if let Some(acked_to) = self.acked.run_from(self.base) {
            let drop = usize::try_from(acked_to + 1 - self.base).unwrap_or(usize::MAX);
            self.data.drain(..drop.min(self.data.len()));
            self.base = acked_to + 1;
            self.acked.remove_through(acked_to);
        }
    }

    pub(crate) fn on_lost(&mut self, offset: u64, len: u64, fin: bool) {
        if fin && !self.fin_acked {
            self.fin_pending = true;
        }
        let end = offset + len;
        if len == 0 || end <= self.base {
            return;
        }
        let first = vec![(offset.max(self.base), end - 1)];
        let pieces = self.acked.descending().fold(first, |pieces, (low, high)| {
            let pieces = pieces.into_iter();
            pieces
                .flat_map(|(start, stop)| cut(start, stop, low, high))
                .collect()
        });
        for (start, stop) in pieces {
            self.lost.insert(start, stop, usize::MAX);
        }
    }

    /// Bytes sent at least once: the final size a reset gives.
    pub(crate) const fn sent_len(&self) -> u64 {
        self.sent
    }

    /// Whether everything, fin included, was acknowledged.
    pub(crate) fn is_done(&self) -> bool {
        self.fin_acked && self.data.is_empty()
    }
}

/// Bytes received on one stream, or one CRYPTO level, put back in order.
#[derive(Debug, Default)]
pub(crate) struct RecvBuf {
    pieces: BTreeMap<u64, Vec<u8>>,
    received: Ranges,
    /// Bytes below this offset were handed over.
    pub(crate) read: u64,
    /// The highest offset received, for connection flow control.
    pub(crate) highest: u64,
    final_size: Option<u64>,
    /// The limit we advertised.
    pub(crate) max: u64,
}

impl RecvBuf {
    pub(crate) fn new(max: u64) -> Self {
        Self {
            max,
            ..Self::default()
        }
    }

    /// Takes in `data` at `offset`, keeping only bytes not seen before. Returns how far the
    /// highest offset moved, for connection flow control.
    pub(crate) fn insert(&mut self, offset: u64, data: &[u8], fin: bool) -> Result<u64, DataError> {
        let end = offset + u64::try_from(data.len()).unwrap_or(u64::MAX);
        if end > self.max {
            return Err(DataError::FlowControl);
        }
        if self
            .final_size
            .is_some_and(|size| end > size || fin && end != size)
            || fin && end < self.highest
        {
            return Err(DataError::FinalSize);
        }
        if fin {
            self.final_size = Some(end);
        }
        let grew = end.saturating_sub(self.highest);
        self.highest = self.highest.max(end);
        let mut start = offset.max(self.read);
        while start < end {
            start = match self.received.run_from(start) {
                Some(covered) => covered + 1,
                None => self.store(start..end, offset, data),
            };
        }
        if self.pieces.len() > MAX_PIECES {
            return Err(DataError::Fragmented);
        }
        Ok(grew)
    }

    /// Keeps the bytes of `data`, which starts at `offset`, from the start of `span` up to the
    /// next piece already held or its end, and returns where it stopped.
    fn store(&mut self, span: Range<u64>, offset: u64, data: &[u8]) -> u64 {
        let Range { start, end } = span;
        let stop = self
            .received
            .next_start(start)
            .map_or(end, |next| next.min(end));
        let from = usize::try_from(start - offset).unwrap_or(usize::MAX);
        let to = usize::try_from(stop - offset).unwrap_or(usize::MAX);
        self.pieces
            .insert(start, data.get(from..to).unwrap_or_default().to_vec());
        self.received.insert(start, stop - 1, usize::MAX);
        stop
    }

    /// The bytes now in order, handed over once.
    pub(crate) fn read(&mut self) -> Vec<u8> {
        let mut out = Vec::new();
        while let Some(piece) = self.next_piece() {
            out.extend(piece);
        }
        if self.read > 0 {
            self.received.remove_through(self.read - 1);
        }
        out
    }

    fn next_piece(&mut self) -> Option<Vec<u8>> {
        let entry = self
            .pieces
            .first_entry()
            .filter(|entry| *entry.key() == self.read)?;
        let piece = entry.remove();
        self.read += u64::try_from(piece.len()).unwrap_or(0);
        Some(piece)
    }

    pub(crate) fn has_data(&self) -> bool {
        self.pieces
            .first_key_value()
            .is_some_and(|(at, _)| *at == self.read)
    }

    /// Whether every byte up to the final size was handed over.
    pub(crate) fn is_finished(&self) -> bool {
        self.final_size == Some(self.read)
    }

    pub(crate) fn final_size(&self) -> Option<u64> {
        self.final_size
    }
}

#[cfg(test)]
mod tests;
