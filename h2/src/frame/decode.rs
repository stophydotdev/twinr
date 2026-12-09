//! Frame decoding, with every check RFC 9113 asks a receiver to make on a frame by itself.

use bytes::{Buf, Bytes, BytesMut};

use super::values::MAX_31_BIT;
use super::{
    Continuation, Data, ErrorCode, Frame, FrameError, FrameHead, GoAway, Headers, Ping, Priority,
    PriorityFrame, PushPromise, Reset, Setting, SettingId, StreamId, Unknown, Weight,
    WindowIncrement, WindowUpdate, flag, kind,
};

impl Frame {
    /// Takes one whole frame off the front of `buf`, or `Ok(None)` while it is still arriving.
    ///
    /// # Errors
    ///
    /// [`FrameError`] when the frame is longer than `max_frame_size`, the limit we advertised,
    /// or breaks a rule of its type.
    pub fn parse(buf: &mut BytesMut, max_frame_size: u32) -> Result<Option<Self>, FrameError> {
        let Some((head, payload)) = Self::split(buf, max_frame_size)? else {
            return Ok(None);
        };
        Self::decode(head, payload).map(Some)
    }

    /// Takes one whole frame off the front of `buf` undecoded, or `Ok(None)` while it is still
    /// arriving. With [`Self::decode`] this reads any byte stream, such as a client's frames
    /// after its [`PREFACE`](super::PREFACE), keeping the header's exact flags.
    ///
    /// # Errors
    ///
    /// [`FrameError`] when the frame is longer than `max_frame_size`.
    pub fn split(
        buf: &mut BytesMut,
        max_frame_size: u32,
    ) -> Result<Option<(FrameHead, Bytes)>, FrameError> {
        let Some(raw_head) = buf.first_chunk::<{ FrameHead::SIZE }>() else {
            return Ok(None);
        };
        let head = FrameHead::parse(*raw_head);
        if head.length > max_frame_size {
            return Err(error(
                ErrorCode::FRAME_SIZE_ERROR,
                "frame longer than SETTINGS_MAX_FRAME_SIZE",
            ));
        }
        let total = usize::try_from(head.length)
            .ok()
            .and_then(|length| length.checked_add(FrameHead::SIZE))
            .ok_or(error(ErrorCode::FRAME_SIZE_ERROR, "frame length overflows"))?;
        if buf.len() < total {
            return Ok(None);
        }
        let mut payload = buf.split_to(total).freeze();
        payload.advance(FrameHead::SIZE);
        Ok(Some((head, payload)))
    }

    /// Decodes a frame from its header and its payload.
    ///
    /// # Errors
    ///
    /// [`FrameError`] when the frame breaks a rule of its type.
    pub fn decode(head: FrameHead, payload: Bytes) -> Result<Self, FrameError> {
        match head.kind {
            kind::DATA => data(head, payload),
            kind::HEADERS => headers(head, payload),
            kind::PRIORITY => priority_frame(head, &payload),
            kind::RST_STREAM => reset(head, &payload),
            kind::SETTINGS => settings(head, &payload),
            kind::PUSH_PROMISE => push_promise(head, payload),
            kind::PING => ping(head, &payload),
            kind::GOAWAY => go_away(head, payload),
            kind::WINDOW_UPDATE => window_update(head, &payload),
            kind::CONTINUATION => continuation(head, payload),
            _ => Ok(Self::Unknown(Unknown { head, payload })),
        }
    }
}

const fn error(code: ErrorCode, reason: &'static str) -> FrameError {
    FrameError {
        code,
        reason,
        stream_id: None,
    }
}

fn on_stream(head: FrameHead) -> Result<StreamId, FrameError> {
    StreamId::new(head.stream_id).ok_or(error(ErrorCode::PROTOCOL_ERROR, "frame needs a stream"))
}

fn on_connection(head: FrameHead) -> Result<(), FrameError> {
    if head.stream_id == 0 {
        Ok(())
    } else {
        Err(error(
            ErrorCode::PROTOCOL_ERROR,
            "frame must be on stream zero",
        ))
    }
}

const fn has(head: FrameHead, bit: u8) -> bool {
    head.flags & bit != 0
}

fn exact<const N: usize>(payload: &[u8], reason: &'static str) -> Result<[u8; N], FrameError> {
    <[u8; N]>::try_from(payload).map_err(|_| error(ErrorCode::FRAME_SIZE_ERROR, reason))
}

fn take<const N: usize>(payload: &mut Bytes, reason: &'static str) -> Result<[u8; N], FrameError> {
    let fields = payload
        .first_chunk::<N>()
        .copied()
        .ok_or(error(ErrorCode::FRAME_SIZE_ERROR, reason))?;
    payload.advance(N);
    Ok(fields)
}

fn unpad(head: FrameHead, mut payload: Bytes) -> Result<(Bytes, Option<u8>), FrameError> {
    if !has(head, flag::PADDED) {
        return Ok((payload, None));
    }
    let [pad_len] = take::<1>(&mut payload, "padded frame without a pad length")?;
    let content = payload
        .len()
        .checked_sub(usize::from(pad_len))
        .ok_or(error(
            ErrorCode::PROTOCOL_ERROR,
            "padding as long as the payload",
        ))?;
    payload.truncate(content);
    Ok((payload, Some(pad_len)))
}

fn stream_word(bytes: [u8; 4]) -> u32 {
    u32::from_be_bytes(bytes) & MAX_31_BIT
}

fn parse_priority(stream_id: StreamId, fields: [u8; 5]) -> Result<Priority, FrameError> {
    let [d0, d1, d2, d3, weight] = fields;
    let dependency = StreamId::new(stream_word([d0, d1, d2, d3]));
    if dependency == Some(stream_id) {
        return Err(error(ErrorCode::PROTOCOL_ERROR, "stream depends on itself"));
    }
    Ok(Priority {
        exclusive: d0 & 0x80 != 0,
        dependency,
        weight: Weight::from_wire(weight),
    })
}

fn data(head: FrameHead, payload: Bytes) -> Result<Frame, FrameError> {
    let stream_id = on_stream(head)?;
    let (payload, pad_len) = unpad(head, payload)?;
    Ok(Frame::Data(Data {
        stream_id,
        payload,
        end_stream: has(head, flag::END_STREAM),
        pad_len,
    }))
}

fn headers(head: FrameHead, payload: Bytes) -> Result<Frame, FrameError> {
    let stream_id = on_stream(head)?;
    let (mut block, pad_len) = unpad(head, payload)?;
    let priority = if has(head, flag::PRIORITY) {
        let fields = take::<5>(&mut block, "HEADERS too short for its priority")?;
        Some(parse_priority(stream_id, fields)?)
    } else {
        None
    };
    Ok(Frame::Headers(Headers {
        stream_id,
        priority,
        block,
        end_stream: has(head, flag::END_STREAM),
        end_headers: has(head, flag::END_HEADERS),
        pad_len,
    }))
}

fn priority_frame(head: FrameHead, payload: &[u8]) -> Result<Frame, FrameError> {
    let stream_id = on_stream(head)?;
    let fields = exact::<5>(payload, "PRIORITY must be 5 bytes")?;
    Ok(Frame::Priority(PriorityFrame {
        stream_id,
        priority: parse_priority(stream_id, fields)?,
    }))
}

fn reset(head: FrameHead, payload: &[u8]) -> Result<Frame, FrameError> {
    let stream_id = on_stream(head)?;
    let code = exact::<4>(payload, "RST_STREAM must be 4 bytes")?;
    Ok(Frame::Reset(Reset {
        stream_id,
        code: ErrorCode(u32::from_be_bytes(code)),
    }))
}

fn settings(head: FrameHead, payload: &[u8]) -> Result<Frame, FrameError> {
    on_connection(head)?;
    if has(head, flag::ACK) {
        return if payload.is_empty() {
            Ok(Frame::SettingsAck)
        } else {
            Err(error(
                ErrorCode::FRAME_SIZE_ERROR,
                "SETTINGS ACK with a payload",
            ))
        };
    }
    let (entries, rest) = payload.as_chunks::<6>();
    if !rest.is_empty() {
        return Err(error(
            ErrorCode::FRAME_SIZE_ERROR,
            "SETTINGS length not a multiple of 6",
        ));
    }
    entries
        .iter()
        .map(|&[i0, i1, v0, v1, v2, v3]| {
            let id = SettingId(u16::from_be_bytes([i0, i1]));
            Setting::new(id, u32::from_be_bytes([v0, v1, v2, v3]))
                .map_err(|invalid| error(invalid.code, "setting value out of range"))
        })
        .collect::<Result<Vec<_>, _>>()
        .map(Frame::Settings)
}

fn push_promise(head: FrameHead, payload: Bytes) -> Result<Frame, FrameError> {
    let stream_id = on_stream(head)?;
    let (mut block, pad_len) = unpad(head, payload)?;
    let promised = take::<4>(&mut block, "PUSH_PROMISE too short for its stream")?;
    let promised = StreamId::new(stream_word(promised)).ok_or(error(
        ErrorCode::PROTOCOL_ERROR,
        "PUSH_PROMISE promises stream zero",
    ))?;
    Ok(Frame::PushPromise(PushPromise {
        stream_id,
        promised,
        block,
        end_headers: has(head, flag::END_HEADERS),
        pad_len,
    }))
}

fn ping(head: FrameHead, payload: &[u8]) -> Result<Frame, FrameError> {
    on_connection(head)?;
    Ok(Frame::Ping(Ping {
        ack: has(head, flag::ACK),
        payload: exact::<8>(payload, "PING must be 8 bytes")?,
    }))
}

fn go_away(head: FrameHead, mut payload: Bytes) -> Result<Frame, FrameError> {
    on_connection(head)?;
    let [s0, s1, s2, s3, c0, c1, c2, c3] = take::<8>(&mut payload, "GOAWAY shorter than 8 bytes")?;
    Ok(Frame::GoAway(GoAway {
        last_stream_id: StreamId::new(stream_word([s0, s1, s2, s3])),
        code: ErrorCode(u32::from_be_bytes([c0, c1, c2, c3])),
        debug: payload,
    }))
}

fn window_update(head: FrameHead, payload: &[u8]) -> Result<Frame, FrameError> {
    let increment = exact::<4>(payload, "WINDOW_UPDATE must be 4 bytes")?;
    let stream_id = StreamId::new(head.stream_id);
    let increment = WindowIncrement::new(stream_word(increment)).ok_or(FrameError {
        code: ErrorCode::PROTOCOL_ERROR,
        reason: "WINDOW_UPDATE increment of zero",
        stream_id,
    })?;
    Ok(Frame::WindowUpdate(WindowUpdate {
        stream_id,
        increment,
    }))
}

fn continuation(head: FrameHead, payload: Bytes) -> Result<Frame, FrameError> {
    Ok(Frame::Continuation(Continuation {
        stream_id: on_stream(head)?,
        block: payload,
        end_headers: has(head, flag::END_HEADERS),
    }))
}
