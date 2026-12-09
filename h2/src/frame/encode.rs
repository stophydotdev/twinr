//! Frame encoding. Payloads must fit the peer's `SETTINGS_MAX_FRAME_SIZE`; field blocks that
//! may not go through [`encode_field_block`], which splits them into CONTINUATION frames.

use bytes::{BufMut, BytesMut};

use super::decode::{ACK, END_HEADERS, END_STREAM, PADDED, PRIORITY};
use super::{
    Continuation, Frame, Headers, MAX_31_BIT, MIN_MAX_FRAME_SIZE, Priority, Setting, StreamId,
    Unknown, kind,
};

impl Frame {
    /// Appends the frame's wire bytes to `dst`.
    pub fn encode(&self, dst: &mut BytesMut) {
        match self {
            Self::Data(data) => {
                let flags = bit(data.end_stream, END_STREAM);
                let head = (kind::DATA, flags, data.stream_id.get());
                put(dst, head, data.pad_len, &[&data.payload]);
            }
            Self::Headers(headers) => {
                let priority = headers.priority.map(priority_bytes);
                let flags = bit(headers.end_stream, END_STREAM)
                    | bit(headers.end_headers, END_HEADERS)
                    | bit(priority.is_some(), PRIORITY);
                let head = (kind::HEADERS, flags, headers.stream_id.get());
                let prefix = priority.as_ref().map_or(&[][..], |bytes| bytes);
                put(dst, head, headers.pad_len, &[prefix, &headers.block]);
            }
            Self::Priority(frame) => {
                let head = (kind::PRIORITY, 0, frame.stream_id.get());
                put(dst, head, None, &[&priority_bytes(frame.priority)]);
            }
            Self::Reset(reset) => {
                let head = (kind::RST_STREAM, 0, reset.stream_id.get());
                put(dst, head, None, &[&reset.code.0.to_be_bytes()]);
            }
            Self::Settings(settings) => {
                let entries: Vec<[u8; 6]> = settings.iter().copied().map(setting_bytes).collect();
                put(dst, (kind::SETTINGS, 0, 0), None, &[entries.as_flattened()]);
            }
            Self::SettingsAck => put(dst, (kind::SETTINGS, ACK, 0), None, &[]),
            Self::PushPromise(promise) => {
                let flags = bit(promise.end_headers, END_HEADERS);
                let head = (kind::PUSH_PROMISE, flags, promise.stream_id.get());
                let promised = promise.promised.get().to_be_bytes();
                put(dst, head, promise.pad_len, &[&promised, &promise.block]);
            }
            Self::Ping(ping) => put(
                dst,
                (kind::PING, bit(ping.ack, ACK), 0),
                None,
                &[&ping.payload],
            ),
            Self::GoAway(go_away) => {
                let last = go_away.last_stream_id.map_or(0, StreamId::get);
                let words = (u64::from(last) << 32 | u64::from(go_away.code.0)).to_be_bytes();
                put(dst, (kind::GOAWAY, 0, 0), None, &[&words, &go_away.debug]);
            }
            Self::WindowUpdate(update) => {
                let head = (
                    kind::WINDOW_UPDATE,
                    0,
                    update.stream_id.map_or(0, StreamId::get),
                );
                put(dst, head, None, &[&update.increment.get().to_be_bytes()]);
            }
            Self::Continuation(continuation) => {
                let flags = bit(continuation.end_headers, END_HEADERS);
                let head = (kind::CONTINUATION, flags, continuation.stream_id.get());
                put(dst, head, None, &[&continuation.block]);
            }
            Self::Unknown(Unknown { head, payload }) => {
                put(
                    dst,
                    (head.kind, head.flags, head.stream_id),
                    None,
                    &[payload],
                );
            }
        }
    }
}

/// Appends a whole field block: a HEADERS frame carrying `headers` but for `END_HEADERS`, then
/// CONTINUATION frames for whatever does not fit in `max_frame_size`, raised to at least 16,384.
pub(crate) fn encode_field_block(dst: &mut BytesMut, headers: &Headers, max_frame_size: u32) {
    let max = usize::try_from(max_frame_size.max(MIN_MAX_FRAME_SIZE)).unwrap_or(usize::MAX);
    let room = max.saturating_sub(if headers.priority.is_some() { 5 } else { 0 });
    let mut rest = headers.block.clone();
    let first = Headers {
        block: rest.split_to(room.min(rest.len())),
        end_headers: rest.is_empty(),
        ..headers.clone()
    };
    Frame::Headers(first).encode(dst);
    while !rest.is_empty() {
        let continuation = Continuation {
            stream_id: headers.stream_id,
            block: rest.split_to(max.min(rest.len())),
            end_headers: rest.is_empty(),
        };
        Frame::Continuation(continuation).encode(dst);
    }
}

const fn bit(set: bool, flag: u8) -> u8 {
    if set { flag } else { 0 }
}

fn priority_bytes(priority: Priority) -> [u8; 5] {
    let dependency = priority.dependency.map_or(0, StreamId::get);
    let exclusive = if priority.exclusive { 1 << 31 } else { 0 };
    let [d0, d1, d2, d3] = (dependency | exclusive).to_be_bytes();
    [d0, d1, d2, d3, priority.weight.0]
}

fn setting_bytes(setting: Setting) -> [u8; 6] {
    let [i0, i1] = setting.id().0.to_be_bytes();
    let [v0, v1, v2, v3] = setting.value().to_be_bytes();
    [i0, i1, v0, v1, v2, v3]
}

/// Writes one frame: the header `(kind, flags, stream)`, then the payload `parts`, padded.
fn put(
    dst: &mut BytesMut,
    (kind, flags, stream_id): (u8, u8, u32),
    pad: Option<u8>,
    parts: &[&[u8]],
) {
    let padding = pad.map_or(0, |pad| usize::from(pad) + 1);
    let length = parts.iter().map(|part| part.len()).sum::<usize>() + padding;
    let [_, l0, l1, l2] = u32::try_from(length).unwrap_or(u32::MAX).to_be_bytes();
    dst.put_slice(&[l0, l1, l2, kind, flags | bit(pad.is_some(), PADDED)]);
    dst.put_u32(stream_id & MAX_31_BIT);
    dst.put_slice(pad.as_slice());
    for part in parts {
        dst.put_slice(part);
    }
    dst.put_bytes(0, padding.saturating_sub(1));
}
