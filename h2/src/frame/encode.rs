//! Frame encoding. Payloads must fit the peer's `SETTINGS_MAX_FRAME_SIZE`; field blocks that
//! may not go through [`encode_field_block`], which splits them into CONTINUATION frames.

use bytes::{BufMut, BytesMut};

use super::values::MAX_31_BIT;
use super::{Frame, FrameHead, MIN_MAX_FRAME_SIZE, Priority, Setting, StreamId, flag, kind};

impl FrameHead {
    /// Appends the nine header bytes to `dst`.
    pub fn encode(self, dst: &mut BytesMut) {
        let [_, l0, l1, l2] = self.length.to_be_bytes();
        dst.put_slice(&[l0, l1, l2, self.kind, self.flags]);
        dst.put_u32(self.stream_id & MAX_31_BIT);
    }
}

/// The HEADERS frame that opens a field block, apart from the block itself.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BlockHead {
    /// The stream.
    pub stream_id: StreamId,
    /// The priority block, if the frame carries one.
    pub priority: Option<Priority>,
    /// Whether the block ends the stream.
    pub end_stream: bool,
}

/// Appends a whole field block: one HEADERS frame, then CONTINUATION frames for whatever does
/// not fit in `max_frame_size`. A size below 16,384, the least any peer may advertise, is
/// raised to it.
pub fn encode_field_block(dst: &mut BytesMut, head: BlockHead, block: &[u8], max_frame_size: u32) {
    let max_frame_size = max_frame_size.max(MIN_MAX_FRAME_SIZE);
    let max = usize::try_from(max_frame_size).unwrap_or(usize::MAX);
    let priority = head.priority.map(priority_bytes);
    let prefix = priority.as_ref().map_or(&[][..], |bytes| bytes.as_slice());
    let (first, mut rest) = split(block, max.saturating_sub(prefix.len()));
    let mut flags = if rest.is_empty() {
        flag::END_HEADERS
    } else {
        0
    };
    if head.end_stream {
        flags |= flag::END_STREAM;
    }
    if priority.is_some() {
        flags |= flag::PRIORITY;
    }
    let stream_id = head.stream_id.get();
    put(
        dst,
        Out::new(kind::HEADERS, flags, stream_id),
        prefix,
        first,
    );
    while !rest.is_empty() {
        let (chunk, tail) = split(rest, max);
        rest = tail;
        let last = bit(rest.is_empty(), flag::END_HEADERS);
        put(
            dst,
            Out::new(kind::CONTINUATION, last, stream_id),
            &[],
            chunk,
        );
    }
}

fn split(bytes: &[u8], at: usize) -> (&[u8], &[u8]) {
    bytes.split_at_checked(at).unwrap_or((bytes, &[]))
}

impl Frame {
    /// Appends the frame's wire bytes to `dst`.
    pub fn encode(&self, dst: &mut BytesMut) {
        match self {
            Self::Data(data) => {
                let flags = bit(data.end_stream, flag::END_STREAM);
                let out = Out::new(kind::DATA, flags, data.stream_id.get()).padded(data.pad_len);
                put(dst, out, &[], &data.payload);
            }
            Self::Headers(headers) => {
                let priority = headers.priority.map(priority_bytes);
                let flags = bit(headers.end_stream, flag::END_STREAM)
                    | bit(headers.end_headers, flag::END_HEADERS)
                    | bit(priority.is_some(), flag::PRIORITY);
                let out = Out::new(kind::HEADERS, flags, headers.stream_id.get());
                let prefix = priority.as_ref().map_or(&[][..], |bytes| bytes.as_slice());
                put(dst, out.padded(headers.pad_len), prefix, &headers.block);
            }
            Self::Priority(frame) => {
                let out = Out::new(kind::PRIORITY, 0, frame.stream_id.get());
                put(dst, out, &[], &priority_bytes(frame.priority));
            }
            Self::Reset(reset) => {
                let out = Out::new(kind::RST_STREAM, 0, reset.stream_id.get());
                put(dst, out, &[], &reset.code.0.to_be_bytes());
            }
            Self::Settings(settings) => encode_settings(settings, dst),
            Self::SettingsAck => put(dst, Out::new(kind::SETTINGS, flag::ACK, 0), &[], &[]),
            Self::PushPromise(promise) => {
                let flags = bit(promise.end_headers, flag::END_HEADERS);
                let out = Out::new(kind::PUSH_PROMISE, flags, promise.stream_id.get());
                let promised = promise.promised.get().to_be_bytes();
                put(dst, out.padded(promise.pad_len), &promised, &promise.block);
            }
            Self::Ping(ping) => {
                let out = Out::new(kind::PING, bit(ping.ack, flag::ACK), 0);
                put(dst, out, &[], &ping.payload);
            }
            Self::GoAway(go_away) => {
                let last = go_away.last_stream_id.map_or(0, StreamId::get);
                let mut prefix = [0; 8];
                let (last_bytes, code_bytes) = prefix.split_at_mut(4);
                last_bytes.copy_from_slice(&last.to_be_bytes());
                code_bytes.copy_from_slice(&go_away.code.0.to_be_bytes());
                put(dst, Out::new(kind::GOAWAY, 0, 0), &prefix, &go_away.debug);
            }
            Self::WindowUpdate(update) => {
                let stream_id = update.stream_id.map_or(0, StreamId::get);
                let out = Out::new(kind::WINDOW_UPDATE, 0, stream_id);
                put(dst, out, &[], &update.increment.get().to_be_bytes());
            }
            Self::Continuation(continuation) => {
                let flags = bit(continuation.end_headers, flag::END_HEADERS);
                let out = Out::new(kind::CONTINUATION, flags, continuation.stream_id.get());
                put(dst, out, &[], &continuation.block);
            }
            Self::Unknown(unknown) => {
                let head = unknown.head;
                let out = Out::new(head.kind, head.flags, head.stream_id);
                put(dst, out, &[], &unknown.payload);
            }
        }
    }
}

fn encode_settings(settings: &[Setting], dst: &mut BytesMut) {
    let length = settings.len().saturating_mul(6);
    Out::new(kind::SETTINGS, 0, 0).head(length).encode(dst);
    for setting in settings {
        dst.put_u16(setting.id().0);
        dst.put_u32(setting.value());
    }
}

const fn bit(set: bool, bit: u8) -> u8 {
    if set { bit } else { 0 }
}

fn priority_bytes(priority: Priority) -> [u8; 5] {
    let dependency = priority.dependency.map_or(0, StreamId::get);
    let exclusive = if priority.exclusive { 0x8000_0000 } else { 0 };
    let [d0, d1, d2, d3] = (dependency | exclusive).to_be_bytes();
    [d0, d1, d2, d3, priority.weight.wire()]
}

#[derive(Clone, Copy)]
struct Out {
    kind: u8,
    flags: u8,
    stream_id: u32,
    pad_len: Option<u8>,
}

impl Out {
    const fn new(kind: u8, flags: u8, stream_id: u32) -> Self {
        Self {
            kind,
            flags,
            stream_id,
            pad_len: None,
        }
    }

    const fn padded(mut self, pad_len: Option<u8>) -> Self {
        if pad_len.is_some() {
            self.flags |= flag::PADDED;
        }
        self.pad_len = pad_len;
        self
    }

    fn head(self, length: usize) -> FrameHead {
        FrameHead {
            length: u32::try_from(length).unwrap_or(u32::MAX),
            kind: self.kind,
            flags: self.flags,
            stream_id: self.stream_id,
        }
    }
}

fn put(dst: &mut BytesMut, out: Out, prefix: &[u8], body: &[u8]) {
    let padding = out.pad_len.map_or(0, |pad| usize::from(pad) + 1);
    out.head(prefix.len() + body.len() + padding).encode(dst);
    if let Some(pad) = out.pad_len {
        dst.put_u8(pad);
    }
    dst.put_slice(prefix);
    dst.put_slice(body);
    if let Some(pad) = out.pad_len {
        dst.put_bytes(0, usize::from(pad));
    }
}
