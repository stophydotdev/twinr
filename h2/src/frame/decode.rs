use std::ops::Range;

use bytes::{Buf, Bytes, BytesMut};

use super::{
    Continuation, Data, ErrorCode, Frame, FrameError, FrameHead, GoAway, Headers, MAX_31_BIT, Ping,
    Priority, PriorityFrame, PushPromise, Reset, Setting, SettingId, StreamId, Unknown, Weight,
    WindowIncrement, WindowUpdate, kind,
};

pub(super) const HEAD_LEN: usize = 9;
pub(super) const END_STREAM: u8 = 0x1;
pub(super) const ACK: u8 = 0x1;
pub(super) const END_HEADERS: u8 = 0x4;
pub(super) const PADDED: u8 = 0x8;
pub(super) const PRIORITY: u8 = 0x20;

impl FrameHead {
    pub(super) fn from_bytes([l0, l1, l2, kind, flags, s0, s1, s2, s3]: [u8; HEAD_LEN]) -> Self {
        Self {
            length: u32::from_be_bytes([0, l0, l1, l2]),
            kind,
            flags,
            stream_id: word([s0, s1, s2, s3]),
        }
    }
}

impl Frame {
    /// Takes one whole frame off the front of `buf`, or `Ok(None)` while it is still arriving.
    ///
    /// # Errors
    ///
    /// When the frame is longer than `max_frame_size`, the limit we advertised, or breaks a rule
    /// of its type.
    pub fn parse(buf: &mut BytesMut, max_frame_size: u32) -> Result<Option<Self>, FrameError> {
        let split = Self::split(buf, max_frame_size)?;
        split
            .map(|(head, payload)| Self::decode(head, payload))
            .transpose()
    }

    /// Takes one whole frame off the front of `buf` undecoded, or `Ok(None)` while it is still
    /// arriving, keeping the header's exact flags.
    ///
    /// # Errors
    ///
    /// When the frame is longer than `max_frame_size`.
    pub fn split(
        buf: &mut BytesMut,
        max_frame_size: u32,
    ) -> Result<Option<(FrameHead, Bytes)>, FrameError> {
        let Some(&bytes) = buf.first_chunk() else {
            return Ok(None);
        };
        let head = FrameHead::from_bytes(bytes);
        if head.length > max_frame_size {
            let reason = "frame longer than SETTINGS_MAX_FRAME_SIZE";
            return Err(error(ErrorCode::FRAME_SIZE_ERROR, reason));
        }
        let total = usize::try_from(head.length).map_or(usize::MAX, |length| length + HEAD_LEN);
        if buf.len() < total {
            return Ok(None);
        }
        let mut payload = buf.split_to(total).freeze();
        payload.advance(HEAD_LEN);
        Ok(Some((head, payload)))
    }

    /// Decodes a frame from its header and its payload.
    ///
    /// # Errors
    ///
    /// When the frame breaks a rule of its type.
    pub fn decode(head: FrameHead, payload: Bytes) -> Result<Self, FrameError> {
        let stream = StreamId::new(head.stream_id);
        let ack = head.flags & ACK != 0;
        match head.kind {
            kind::SETTINGS | kind::PING | kind::GOAWAY if stream.is_some() => Err(error(
                ErrorCode::PROTOCOL_ERROR,
                "frame must be on stream zero",
            )),
            kind::SETTINGS => settings(ack, &payload),
            kind::PING => {
                let payload = exact(&payload, "PING must be 8 bytes")?;
                Ok(Self::Ping(Ping { ack, payload }))
            }
            kind::GOAWAY => {
                let mut debug = payload;
                let [s0, s1, s2, s3, c0, c1, c2, c3] = take(&mut debug, "GOAWAY under 8 bytes")?;
                Ok(Self::GoAway(GoAway {
                    last_stream_id: StreamId::new(word([s0, s1, s2, s3])),
                    code: ErrorCode(u32::from_be_bytes([c0, c1, c2, c3])),
                    debug,
                }))
            }
            kind::WINDOW_UPDATE => {
                let increment = exact(&payload, "WINDOW_UPDATE must be 4 bytes")?;
                let increment = WindowIncrement::new(word(increment)).ok_or(FrameError {
                    code: ErrorCode::PROTOCOL_ERROR,
                    reason: "WINDOW_UPDATE increment of zero",
                    stream_id: stream,
                })?;
                let stream_id = stream;
                Ok(Self::WindowUpdate(WindowUpdate {
                    stream_id,
                    increment,
                }))
            }
            kind::DATA
            | kind::HEADERS
            | kind::PRIORITY
            | kind::RST_STREAM
            | kind::PUSH_PROMISE
            | kind::CONTINUATION => {
                let reason = "frame needs a stream";
                let stream_id = stream.ok_or(error(ErrorCode::PROTOCOL_ERROR, reason))?;
                on_stream(head, stream_id, payload)
            }
            _ => Ok(Self::Unknown(Unknown { head, payload })),
        }
    }
}

fn on_stream(head: FrameHead, stream_id: StreamId, payload: Bytes) -> Result<Frame, FrameError> {
    let has = |flag: u8| head.flags & flag != 0;
    let padded = matches!(head.kind, kind::DATA | kind::HEADERS | kind::PUSH_PROMISE);
    let (mut payload, pad_len) = unpad(padded && has(PADDED), payload)?;
    let (end_stream, end_headers) = (has(END_STREAM), has(END_HEADERS));
    match head.kind {
        kind::DATA => Ok(Frame::Data(Data {
            stream_id,
            payload,
            end_stream,
            pad_len,
        })),
        kind::HEADERS => {
            let fields =
                has(PRIORITY).then(|| take(&mut payload, "HEADERS too short for its priority"));
            let priority = fields
                .transpose()?
                .map(|fields| priority(stream_id, fields))
                .transpose()?;
            Ok(Frame::Headers(Headers {
                stream_id,
                priority,
                block: payload,
                end_stream,
                end_headers,
                pad_len,
            }))
        }
        kind::PRIORITY => {
            let priority = priority(stream_id, exact(&payload, "PRIORITY must be 5 bytes")?)?;
            Ok(Frame::Priority(PriorityFrame {
                stream_id,
                priority,
            }))
        }
        kind::RST_STREAM => {
            let code = ErrorCode(u32::from_be_bytes(exact(
                &payload,
                "RST_STREAM must be 4 bytes",
            )?));
            Ok(Frame::Reset(Reset { stream_id, code }))
        }
        kind::PUSH_PROMISE => {
            let promised = take(&mut payload, "PUSH_PROMISE too short for its stream")?;
            let reason = "PUSH_PROMISE promises stream zero";
            let promised =
                StreamId::new(word(promised)).ok_or(error(ErrorCode::PROTOCOL_ERROR, reason))?;
            Ok(Frame::PushPromise(PushPromise {
                stream_id,
                promised,
                block: payload,
                end_headers,
                pad_len,
            }))
        }
        _ => Ok(Frame::Continuation(Continuation {
            stream_id,
            block: payload,
            end_headers,
        })),
    }
}

const fn error(code: ErrorCode, reason: &'static str) -> FrameError {
    FrameError {
        code,
        reason,
        stream_id: None,
    }
}

fn word(bytes: [u8; 4]) -> u32 {
    u32::from_be_bytes(bytes) & MAX_31_BIT
}

fn exact<const N: usize>(payload: &[u8], reason: &'static str) -> Result<[u8; N], FrameError> {
    <[u8; N]>::try_from(payload).map_err(|_| error(ErrorCode::FRAME_SIZE_ERROR, reason))
}

fn take<const N: usize>(payload: &mut Bytes, reason: &'static str) -> Result<[u8; N], FrameError> {
    let fields = payload.first_chunk::<N>().copied();
    let fields = fields.ok_or(error(ErrorCode::FRAME_SIZE_ERROR, reason))?;
    payload.advance(N);
    Ok(fields)
}

fn unpad(padded: bool, payload: Bytes) -> Result<(Bytes, Option<u8>), FrameError> {
    if !padded {
        return Ok((payload, None));
    }
    let (pad_len, content) = padded_content(&payload)?;
    Ok((payload.slice(content), Some(pad_len)))
}

pub(super) fn padded_content(payload: &[u8]) -> Result<(u8, Range<usize>), FrameError> {
    let Some((&pad_len, rest)) = payload.split_first() else {
        let reason = "padded frame without a pad length";
        return Err(error(ErrorCode::FRAME_SIZE_ERROR, reason));
    };
    let content = rest.len().checked_sub(usize::from(pad_len));
    let reason = "padding as long as the payload";
    let content = content.ok_or(error(ErrorCode::PROTOCOL_ERROR, reason))?;
    Ok((pad_len, 1..1 + content))
}

fn priority(
    stream_id: StreamId,
    [d0, d1, d2, d3, weight]: [u8; 5],
) -> Result<Priority, FrameError> {
    let dependency = StreamId::new(word([d0, d1, d2, d3]));
    if dependency == Some(stream_id) {
        return Err(error(ErrorCode::PROTOCOL_ERROR, "stream depends on itself"));
    }
    let exclusive = d0 & 0x80 != 0;
    let weight = Weight::from_wire(weight);
    Ok(Priority {
        exclusive,
        dependency,
        weight,
    })
}

/// The most settings one SETTINGS frame may carry. HTTP/2 defines seven and Chrome sends four; a
/// frame of thousands makes the client apply each, so past this it is a flood, refused with
/// `ENHANCE_YOUR_CALM` as nghttp2's default limit of 32 does (CVE-2020-11080).
const MAX_SETTINGS_PER_FRAME: usize = 32;

fn settings(ack: bool, payload: &[u8]) -> Result<Frame, FrameError> {
    if ack {
        let reason = "SETTINGS ACK with a payload";
        let empty = payload.is_empty();
        return empty
            .then_some(Frame::SettingsAck)
            .ok_or(error(ErrorCode::FRAME_SIZE_ERROR, reason));
    }
    let (entries, rest) = payload.as_chunks::<6>();
    if !rest.is_empty() {
        let reason = "SETTINGS length not a multiple of 6";
        return Err(error(ErrorCode::FRAME_SIZE_ERROR, reason));
    }
    if entries.len() > MAX_SETTINGS_PER_FRAME {
        let reason = "more than 32 settings in one SETTINGS frame";
        return Err(error(ErrorCode::ENHANCE_YOUR_CALM, reason));
    }
    let entry = |&[i0, i1, v0, v1, v2, v3]: &[u8; 6]| {
        let id = SettingId(u16::from_be_bytes([i0, i1]));
        Setting::new(id, u32::from_be_bytes([v0, v1, v2, v3]))
            .map_err(|code| error(code, "setting value out of range"))
    };
    entries
        .iter()
        .map(entry)
        .collect::<Result<_, _>>()
        .map(Frame::Settings)
}
