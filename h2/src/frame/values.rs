//! Typed values carried in frames, each validated so an impossible one cannot be built.

use std::fmt;
use std::num::NonZeroU32;

use serde::{Deserialize, Serialize};

/// A value outside the range HTTP/2 allows for its field.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct OutOfRange(pub &'static str);

impl fmt::Display for OutOfRange {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{} is out of range", self.0)
    }
}

impl std::error::Error for OutOfRange {}

/// The largest 31-bit value: the top stream identifier and the largest flow-control window.
pub const MAX_31_BIT: u32 = 0x7fff_ffff;

/// A stream identifier: 31 bits and never zero. The connection itself, stream zero, is `None`
/// wherever a field may name it.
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
    type Error = OutOfRange;

    fn try_from(id: u32) -> Result<Self, OutOfRange> {
        Self::new(id).ok_or(OutOfRange("stream id"))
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
            .filter(|increment| increment.get() <= MAX_31_BIT)
            .map(Self)
    }

    /// The increment in bytes.
    #[must_use]
    pub const fn get(self) -> u32 {
        self.0.get()
    }
}

impl TryFrom<u32> for WindowIncrement {
    type Error = OutOfRange;

    fn try_from(increment: u32) -> Result<Self, OutOfRange> {
        Self::new(increment).ok_or(OutOfRange("window increment"))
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
pub struct Weight(u8);

impl Weight {
    /// The weight a stream gets when nothing says otherwise: 16.
    pub const DEFAULT: Self = Self(15);

    /// `Some` when `weight` is between 1 and 256.
    #[must_use]
    pub fn new(weight: u16) -> Option<Self> {
        weight
            .checked_sub(1)
            .and_then(|wire| u8::try_from(wire).ok())
            .map(Self)
    }

    /// The weight a wire byte encodes.
    #[must_use]
    pub const fn from_wire(byte: u8) -> Self {
        Self(byte)
    }

    /// The byte that carries this weight on the wire.
    #[must_use]
    pub const fn wire(self) -> u8 {
        self.0
    }

    /// The weight, from 1 to 256.
    #[must_use]
    pub fn get(self) -> u16 {
        u16::from(self.0) + 1
    }
}

impl TryFrom<u16> for Weight {
    type Error = OutOfRange;

    fn try_from(weight: u16) -> Result<Self, OutOfRange> {
        Self::new(weight).ok_or(OutOfRange("weight"))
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

/// An RFC 9113 error code, as carried by `RST_STREAM` and GOAWAY. Unknown codes stay
/// representable because a peer may send any 32-bit value.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct ErrorCode(pub u32);

impl ErrorCode {
    /// Graceful shutdown; no error.
    pub const NO_ERROR: Self = Self(0x0);
    /// An unspecific protocol error.
    pub const PROTOCOL_ERROR: Self = Self(0x1);
    /// The peer hit an unexpected internal error.
    pub const INTERNAL_ERROR: Self = Self(0x2);
    /// Flow control was violated.
    pub const FLOW_CONTROL_ERROR: Self = Self(0x3);
    /// SETTINGS were not acknowledged in time.
    pub const SETTINGS_TIMEOUT: Self = Self(0x4);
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
    /// A CONNECT tunnel failed.
    pub const CONNECT_ERROR: Self = Self(0xa);
    /// The peer is generating excessive load.
    pub const ENHANCE_YOUR_CALM: Self = Self(0xb);
    /// The transport does not meet the security requirements.
    pub const INADEQUATE_SECURITY: Self = Self(0xc);
    /// HTTP/1.1 is required instead.
    pub const HTTP_1_1_REQUIRED: Self = Self(0xd);

    fn name(self) -> Option<&'static str> {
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
        NAMES.get(usize::try_from(self.0).ok()?).copied()
    }
}

impl fmt::Debug for ErrorCode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self.name() {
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
