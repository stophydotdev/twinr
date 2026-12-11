//! The frames a client sends, appended to a packet payload.

use crate::quic::ranges::Ranges;
use crate::varint;

fn put(value: u64, out: &mut Vec<u8>) {
    varint::put(value.min(varint::MAX), out).ok();
}

fn put_len(len: usize, out: &mut Vec<u8>) {
    put(u64::try_from(len).unwrap_or(varint::MAX), out);
}

/// An ACK frame for `received`, highest first, with up to `max_ranges` ranges, and `delay`
/// already scaled by the ack delay exponent.
pub(crate) fn ack(received: &Ranges, delay: u64, max_ranges: usize, out: &mut Vec<u8>) {
    let mut ranges = received.descending().take(max_ranges);
    let Some((first_low, largest)) = ranges.next() else {
        return;
    };
    let rest: Vec<(u64, u64)> = ranges.collect();
    put(0x02, out);
    put(largest, out);
    put(delay, out);
    put_len(rest.len(), out);
    put(largest - first_low, out);
    let mut previous_low = first_low;
    for (low, high) in rest {
        put(previous_low - high - 2, out);
        put(high - low, out);
        previous_low = low;
    }
}

pub(crate) fn crypto(offset: u64, data: &[u8], out: &mut Vec<u8>) {
    put(0x06, out);
    put(offset, out);
    put_len(data.len(), out);
    out.extend_from_slice(data);
}

/// Bytes of one stream at an offset, and whether the stream ends with them.
pub(crate) struct Chunk<'a> {
    pub(crate) id: u64,
    pub(crate) offset: u64,
    pub(crate) data: &'a [u8],
    pub(crate) fin: bool,
}

/// A STREAM frame with a length field, and an offset field unless it is 0.
pub(crate) fn stream(chunk: &Chunk<'_>, out: &mut Vec<u8>) {
    let offset_bit = if chunk.offset > 0 { 0x04 } else { 0 };
    put(0x08 | 0x02 | offset_bit | u64::from(chunk.fin), out);
    put(chunk.id, out);
    if chunk.offset > 0 {
        put(chunk.offset, out);
    }
    put_len(chunk.data.len(), out);
    out.extend_from_slice(chunk.data);
}

pub(crate) fn max_data(max: u64, out: &mut Vec<u8>) {
    put(0x10, out);
    put(max, out);
}

pub(crate) fn max_stream_data(id: u64, max: u64, out: &mut Vec<u8>) {
    put(0x11, out);
    put(id, out);
    put(max, out);
}

pub(crate) fn max_streams_uni(max: u64, out: &mut Vec<u8>) {
    put(0x13, out);
    put(max, out);
}

pub(crate) fn reset_stream(id: u64, code: u64, final_size: u64, out: &mut Vec<u8>) {
    put(0x04, out);
    put(id, out);
    put(code, out);
    put(final_size, out);
}

pub(crate) fn stop_sending(id: u64, code: u64, out: &mut Vec<u8>) {
    put(0x05, out);
    put(id, out);
    put(code, out);
}

pub(crate) fn path_response(data: [u8; 8], out: &mut Vec<u8>) {
    put(0x1b, out);
    out.extend(data);
}

/// `CONNECTION_CLOSE`: the transport form (0x1c) with frame type 0, or the application form.
pub(crate) fn connection_close(code: u64, application: bool, reason: &[u8], out: &mut Vec<u8>) {
    put(if application { 0x1d } else { 0x1c }, out);
    put(code, out);
    if !application {
        put(0, out);
    }
    put_len(reason.len(), out);
    out.extend_from_slice(reason);
}

#[cfg(test)]
mod tests {
    use crate::quic::frame::{Frame, read_all};
    use crate::quic::ranges::Ranges;

    #[test]
    fn written_frames_read_back() {
        let mut received = Ranges::default();
        for (low, high) in [(0, 3), (6, 6), (9, 12)] {
            received.insert(low, high, 16);
        }
        let mut out = Vec::new();
        super::ack(&received, 5, 2, &mut out);
        let chunk = super::Chunk {
            id: 8,
            offset: 1_000,
            data: b"body",
            fin: true,
        };
        super::stream(&chunk, &mut out);
        super::crypto(0, b"hello", &mut out);
        super::connection_close(0x100, true, b"bye", &mut out);
        let frames = read_all(&out).unwrap();
        let ack = Frame::Ack {
            ranges: vec![(9, 12), (6, 6)],
            delay: 5,
        };
        let stream = Frame::Stream {
            id: 8,
            offset: 1_000,
            data: b"body",
            fin: true,
        };
        let crypto = Frame::Crypto {
            offset: 0,
            data: b"hello",
        };
        let close = Frame::ConnectionClose {
            code: 0x100,
            application: true,
            reason: b"bye",
        };
        assert_eq!(frames, [ack, stream, crypto, close]);
    }
}
