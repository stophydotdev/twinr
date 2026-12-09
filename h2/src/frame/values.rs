//! The typed values frames carry, each validated so an impossible one cannot be built.

use std::fmt;
use std::num::NonZeroU32;

use serde::{Deserialize, Serialize};

use super::{MAX_31_BIT, MAX_MAX_FRAME_SIZE, MIN_MAX_FRAME_SIZE};

/// A stream identifier: 31 bits and never zero. Fields that may name the connection, stream
/// zero, hold `None` instead.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(try_from = "u32", into = "u32")]
pub struct StreamId(NonZeroU32);

impl StreamId {
    /// `Some` when `id` is between 1 and `2^31 - 1`.
    #[must_use]
    pub fn new(id: u32) -> Option<Self> {
        NonZeroU32::new(id)
            .filter(|id| id.get() <= MAX_31_BIT)
            .map(Self)
    }

    /// The identifier as a number.
    #[must_use]
    pub const fn get(self) -> u32 {
        self.0.get()
    }
}

impl TryFrom<u32> for StreamId {
    type Error = &'static str;

    fn try_from(id: u32) -> Result<Self, Self::Error> {
        Self::new(id).ok_or("stream id out of range")
    }
}

impl From<StreamId> for u32 {
    fn from(id: StreamId) -> Self {
        id.get()
    }
}

/// A `WINDOW_UPDATE` increment: between 1 and `2^31 - 1`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(try_from = "u32", into = "u32")]
pub struct WindowIncrement(NonZeroU32);

impl WindowIncrement {
    /// `Some` when `increment` is between 1 and `2^31 - 1`.
    #[must_use]
    pub fn new(increment: u32) -> Option<Self> {
        NonZeroU32::new(increment)
            .filter(|n| n.get() <= MAX_31_BIT)
            .map(Self)
    }

    /// The increment in bytes.
    #[must_use]
    pub const fn get(self) -> u32 {
        self.0.get()
    }
}

impl TryFrom<u32> for WindowIncrement {
    type Error = &'static str;

    fn try_from(increment: u32) -> Result<Self, Self::Error> {
        Self::new(increment).ok_or("window increment out of range")
    }
}

impl From<WindowIncrement> for u32 {
    fn from(increment: WindowIncrement) -> Self {
        increment.get()
    }
}

/// A stream weight from 1 to 256, as RFC 9113 means it. The wire byte is one less, so a
/// browser's "weight 256" goes out as `0xff`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(try_from = "u16", into = "u16")]
pub struct Weight(pub(super) u8);

impl Weight {
    pub(crate) fn new(weight: u16) -> Option<Self> {
        let wire = weight.checked_sub(1)?;
        u8::try_from(wire).ok().map(Self)
    }

    /// The weight a wire byte encodes.
    #[must_use]
    pub const fn from_wire(byte: u8) -> Self {
        Self(byte)
    }

    /// The weight, from 1 to 256.
    #[must_use]
    pub fn get(self) -> u16 {
        u16::from(self.0) + 1
    }
}

impl TryFrom<u16> for Weight {
    type Error = &'static str;

    fn try_from(weight: u16) -> Result<Self, Self::Error> {
        Self::new(weight).ok_or("weight must be from 1 to 256")
    }
}

impl From<Weight> for u16 {
    fn from(weight: Weight) -> Self {
        weight.get()
    }
}

/// The priority block of a HEADERS or PRIORITY frame.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Priority {
    /// Whether the stream becomes the sole child of its dependency.
    pub exclusive: bool,
    /// The stream this one depends on; `None` is the root, stream zero.
    pub dependency: Option<StreamId>,
    /// The share of its parent's resources.
    pub weight: Weight,
}

/// An RFC 9113 error code. Unknown codes stay representable because a peer may send any value.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct ErrorCode(pub u32);

impl ErrorCode {
    /// Graceful shutdown.
    pub const NO_ERROR: Self = Self(0x0);
    /// An unspecific protocol error.
    pub const PROTOCOL_ERROR: Self = Self(0x1);
    /// The peer hit an unexpected internal error.
    pub const INTERNAL_ERROR: Self = Self(0x2);
    /// Flow control was violated.
    pub const FLOW_CONTROL_ERROR: Self = Self(0x3);
    /// A frame arrived after the stream was half-closed.
    pub const STREAM_CLOSED: Self = Self(0x5);
    /// A frame had an invalid size.
    pub const FRAME_SIZE_ERROR: Self = Self(0x6);
    /// The stream was refused before any processing; safe to retry.
    pub const REFUSED_STREAM: Self = Self(0x7);
    /// The stream is no longer needed.
    pub const CANCEL: Self = Self(0x8);
    /// The HPACK state could not be maintained.
    pub const COMPRESSION_ERROR: Self = Self(0x9);
    /// The peer is generating excessive load.
    pub const ENHANCE_YOUR_CALM: Self = Self(0xb);
}

impl fmt::Debug for ErrorCode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        const NAMES: [&str; 14] = [
            "NO_ERROR",
            "PROTOCOL_ERROR",
            "INTERNAL_ERROR",
            "FLOW_CONTROL_ERROR",
            "SETTINGS_TIMEOUT",
            "STREAM_CLOSED",
            "FRAME_SIZE_ERROR",
            "REFUSED_STREAM",
            "CANCEL",
            "COMPRESSION_ERROR",
            "CONNECT_ERROR",
            "ENHANCE_YOUR_CALM",
            "INADEQUATE_SECURITY",
            "HTTP_1_1_REQUIRED",
        ];
        let name = usize::try_from(self.0)
            .ok()
            .and_then(|code| NAMES.get(code));
        match name {
            Some(name) => f.write_str(name),
            None => write!(f, "ErrorCode({:#x})", self.0),
        }
    }
}

impl fmt::Display for ErrorCode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Debug::fmt(self, f)
    }
}

/// A SETTINGS identifier. Any 16-bit value is valid, because peers must ignore ids they do
/// not know and browsers send reserved ids on purpose.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(transparent)]
pub struct SettingId(pub u16);

impl SettingId {
    /// `SETTINGS_HEADER_TABLE_SIZE` (1): the HPACK table the sender's decoder allows.
    pub const HEADER_TABLE_SIZE: Self = Self(0x1);
    /// `SETTINGS_ENABLE_PUSH` (2): whether server push is allowed, 0 or 1.
    pub const ENABLE_PUSH: Self = Self(0x2);
    /// `SETTINGS_MAX_CONCURRENT_STREAMS` (3): streams the sender lets its peer open.
    pub const MAX_CONCURRENT_STREAMS: Self = Self(0x3);
    /// `SETTINGS_INITIAL_WINDOW_SIZE` (4): each stream's starting receive window.
    pub const INITIAL_WINDOW_SIZE: Self = Self(0x4);
    /// `SETTINGS_MAX_FRAME_SIZE` (5): the largest frame payload the sender accepts.
    pub const MAX_FRAME_SIZE: Self = Self(0x5);
    /// `SETTINGS_MAX_HEADER_LIST_SIZE` (6): the advisory limit on a decoded field list.
    pub const MAX_HEADER_LIST_SIZE: Self = Self(0x6);
    /// `SETTINGS_ENABLE_CONNECT_PROTOCOL` (8, RFC 8441): extended CONNECT, 0 or 1.
    pub const ENABLE_CONNECT_PROTOCOL: Self = Self(0x8);
    /// `SETTINGS_NO_RFC7540_PRIORITIES` (9, RFC 9218): 1 drops RFC 7540 priorities.
    pub const NO_RFC7540_PRIORITIES: Self = Self(0x9);
}

/// One SETTINGS entry, serialized as `[id, value]`. Known ids only hold values RFC 9113 allows.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(try_from = "(SettingId, u32)", into = "(SettingId, u32)")]
pub struct Setting {
    id: SettingId,
    value: u32,
}

impl Setting {
    /// A setting, checked against the range its id allows.
    ///
    /// # Errors
    ///
    /// The connection error code a peer must answer an out-of-range value with.
    pub fn new(id: SettingId, value: u32) -> Result<Self, ErrorCode> {
        match id {
            SettingId::ENABLE_PUSH
            | SettingId::ENABLE_CONNECT_PROTOCOL
            | SettingId::NO_RFC7540_PRIORITIES
                if value > 1 =>
            {
                Err(ErrorCode::PROTOCOL_ERROR)
            }
            SettingId::INITIAL_WINDOW_SIZE if value > MAX_31_BIT => {
                Err(ErrorCode::FLOW_CONTROL_ERROR)
            }
            SettingId::MAX_FRAME_SIZE
                if !(MIN_MAX_FRAME_SIZE..=MAX_MAX_FRAME_SIZE).contains(&value) =>
            {
                Err(ErrorCode::PROTOCOL_ERROR)
            }
            _ => Ok(Self { id, value }),
        }
    }

    /// The identifier.
    #[must_use]
    pub const fn id(self) -> SettingId {
        self.id
    }

    /// The value.
    #[must_use]
    pub const fn value(self) -> u32 {
        self.value
    }
}

impl TryFrom<(SettingId, u32)> for Setting {
    type Error = &'static str;

    fn try_from((id, value): (SettingId, u32)) -> Result<Self, Self::Error> {
        Self::new(id, value).map_err(|_| "setting value out of range for its id")
    }
}

impl From<Setting> for (SettingId, u32) {
    fn from(setting: Setting) -> Self {
        (setting.id, setting.value)
    }
}
