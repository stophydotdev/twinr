//! The RFC 9113 frame codec: every frame type, with strict validation on decode.

mod decode;
mod encode;
mod settings;
mod values;

#[cfg(test)]
mod tests;

use bytes::Bytes;

pub use encode::{BlockHead, encode_field_block};
pub use settings::{InvalidSetting, MAX_MAX_FRAME_SIZE, MIN_MAX_FRAME_SIZE, Setting, SettingId};
pub use values::{ErrorCode, MAX_31_BIT, OutOfRange, Priority, StreamId, Weight, WindowIncrement};

/// The 24 bytes every client connection opens with, before its first SETTINGS frame.
pub const PREFACE: &[u8; 24] = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n";

/// The fixed nine-byte header in front of every frame.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FrameHead {
    /// Payload length, 24 bits.
    pub length: u32,
    /// Frame type.
    pub kind: u8,
    /// Type-specific flags.
    pub flags: u8,
    /// Stream identifier with the reserved bit cleared; zero is the connection.
    pub stream_id: u32,
}

impl FrameHead {
    /// The header's size on the wire.
    pub const SIZE: usize = 9;

    /// Parses a header, ignoring the reserved bit as RFC 9113 requires.
    #[must_use]
    pub fn parse(bytes: [u8; Self::SIZE]) -> Self {
        let [l0, l1, l2, kind, flags, s0, s1, s2, s3] = bytes;
        Self {
            length: u32::from_be_bytes([0, l0, l1, l2]),
            kind,
            flags,
            stream_id: u32::from_be_bytes([s0, s1, s2, s3]) & MAX_31_BIT,
        }
    }
}

/// Frame type numbers.
pub mod kind {
    /// DATA.
    pub const DATA: u8 = 0x0;
    /// HEADERS.
    pub const HEADERS: u8 = 0x1;
    /// PRIORITY.
    pub const PRIORITY: u8 = 0x2;
    /// `RST_STREAM`.
    pub const RST_STREAM: u8 = 0x3;
    /// SETTINGS.
    pub const SETTINGS: u8 = 0x4;
    /// `PUSH_PROMISE`.
    pub const PUSH_PROMISE: u8 = 0x5;
    /// PING.
    pub const PING: u8 = 0x6;
    /// GOAWAY.
    pub const GOAWAY: u8 = 0x7;
    /// `WINDOW_UPDATE`.
    pub const WINDOW_UPDATE: u8 = 0x8;
    /// CONTINUATION.
    pub const CONTINUATION: u8 = 0x9;
}

/// Frame flag bits.
pub mod flag {
    /// `END_STREAM` on DATA and HEADERS.
    pub const END_STREAM: u8 = 0x1;
    /// ACK on SETTINGS and PING.
    pub const ACK: u8 = 0x1;
    /// `END_HEADERS` on HEADERS, `PUSH_PROMISE` and CONTINUATION.
    pub const END_HEADERS: u8 = 0x4;
    /// PADDED on DATA, HEADERS and `PUSH_PROMISE`.
    pub const PADDED: u8 = 0x8;
    /// PRIORITY on HEADERS.
    pub const PRIORITY: u8 = 0x20;
}

/// One decoded frame.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Frame {
    /// DATA.
    Data(Data),
    /// HEADERS.
    Headers(Headers),
    /// PRIORITY.
    Priority(PriorityFrame),
    /// `RST_STREAM`.
    Reset(Reset),
    /// SETTINGS carrying values, in wire order.
    Settings(Vec<Setting>),
    /// SETTINGS with the ACK flag.
    SettingsAck,
    /// `PUSH_PROMISE`.
    PushPromise(PushPromise),
    /// PING.
    Ping(Ping),
    /// GOAWAY.
    GoAway(GoAway),
    /// `WINDOW_UPDATE`.
    WindowUpdate(WindowUpdate),
    /// CONTINUATION.
    Continuation(Continuation),
    /// A frame type this codec does not know; receivers ignore it.
    Unknown(Unknown),
}

/// A DATA frame.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Data {
    /// The stream.
    pub stream_id: StreamId,
    /// The payload, padding removed.
    pub payload: Bytes,
    /// `END_STREAM`.
    pub end_stream: bool,
    /// Padding length, when the PADDED flag is set.
    pub pad_len: Option<u8>,
}

impl Data {
    /// Bytes this frame counts against flow control: payload, padding and the pad length byte.
    #[must_use]
    pub fn flow_len(&self) -> usize {
        self.payload.len() + self.pad_len.map_or(0, |pad| usize::from(pad) + 1)
    }
}

/// A HEADERS frame.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Headers {
    /// The stream.
    pub stream_id: StreamId,
    /// The priority block, when the PRIORITY flag is set.
    pub priority: Option<Priority>,
    /// The field block fragment, padding removed.
    pub block: Bytes,
    /// `END_STREAM`.
    pub end_stream: bool,
    /// `END_HEADERS`; when clear, CONTINUATION frames follow.
    pub end_headers: bool,
    /// Padding length, when the PADDED flag is set.
    pub pad_len: Option<u8>,
}

/// A PRIORITY frame.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PriorityFrame {
    /// The stream being prioritised.
    pub stream_id: StreamId,
    /// Its new priority.
    pub priority: Priority,
}

/// A `RST_STREAM` frame.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Reset {
    /// The stream.
    pub stream_id: StreamId,
    /// Why it was reset.
    pub code: ErrorCode,
}

/// A `PUSH_PROMISE` frame.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PushPromise {
    /// The stream the promise belongs to.
    pub stream_id: StreamId,
    /// The stream the server reserves.
    pub promised: StreamId,
    /// The field block fragment, padding removed.
    pub block: Bytes,
    /// `END_HEADERS`.
    pub end_headers: bool,
    /// Padding length, when the PADDED flag is set.
    pub pad_len: Option<u8>,
}

/// A PING frame.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Ping {
    /// ACK.
    pub ack: bool,
    /// Opaque data, echoed in the ACK.
    pub payload: [u8; 8],
}

/// A GOAWAY frame.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GoAway {
    /// The highest stream the sender may have processed; `None` is zero.
    pub last_stream_id: Option<StreamId>,
    /// Why the connection is closing.
    pub code: ErrorCode,
    /// Opaque debug data.
    pub debug: Bytes,
}

/// A `WINDOW_UPDATE` frame.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct WindowUpdate {
    /// The stream, or `None` for the connection window.
    pub stream_id: Option<StreamId>,
    /// The increment.
    pub increment: WindowIncrement,
}

/// A CONTINUATION frame.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Continuation {
    /// The stream.
    pub stream_id: StreamId,
    /// The next field block fragment.
    pub block: Bytes,
    /// `END_HEADERS`.
    pub end_headers: bool,
}

/// A frame of a type this codec does not know.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Unknown {
    /// The frame header.
    pub head: FrameHead,
    /// The raw payload.
    pub payload: Bytes,
}

/// A frame that breaks RFC 9113. Most are connection errors, which RFC 9113 section 5.4 allows
/// even where a stream error would do; the rest name the one stream they break.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FrameError {
    /// The code to send in GOAWAY, or in `RST_STREAM` for a stream error.
    pub code: ErrorCode,
    /// What was wrong.
    pub reason: &'static str,
    /// The stream to reset when RFC 9113 makes this a stream error, such as a zero
    /// `WINDOW_UPDATE` increment on a stream. The frame is already consumed, so parsing can go
    /// on after resetting it.
    pub stream_id: Option<StreamId>,
}

impl std::fmt::Display for FrameError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}: {}", self.code, self.reason)
    }
}

impl std::error::Error for FrameError {}
