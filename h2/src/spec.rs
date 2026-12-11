use serde::{Deserialize, Serialize};

use crate::frame::{PriorityFrame, Setting, SettingId, StreamId, Weight, WindowIncrement};

mod hpack;

pub use hpack::{
    HpackPolicy, Huffman, IndexLimit, Indexing, IndexingRule, NameReference, RuleScope,
};

#[cfg(test)]
mod tests;

/// Everything a client connection sends that a fingerprint can see, apart from each request's
/// own header list.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct H2Spec {
    /// The first SETTINGS frame, entry by entry in wire order.
    pub settings: Vec<Setting>,
    /// The connection `WINDOW_UPDATE` sent right after SETTINGS, if any.
    pub connection_window_increment: Option<WindowIncrement>,
    /// PRIORITY frames sent after that, in order. The first request then takes the next odd
    /// stream after the highest one named here, as Firefox did with its idle group streams.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub priority_frames: Vec<PriorityFrame>,
    /// The stream the first request takes when no PRIORITY frame names a later one; `None` is
    /// stream 1. Firefox starts at 3.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub first_stream_id: Option<StreamId>,
    /// The priority block on every request's HEADERS frame; `None` leaves the PRIORITY flag off.
    pub headers_priority: Option<HeadersPriority>,
    /// The order of the four request pseudo-headers.
    pub pseudo_order: PseudoOrder,
    /// How header fields are compressed.
    pub hpack: HpackPolicy,
    /// How many streams may be open at once while the peer has not set
    /// `SETTINGS_MAX_CONCURRENT_STREAMS`, which RFC 9113 leaves unlimited.
    pub assumed_max_concurrent_streams: u32,
    /// When each stream and the connection return the bytes read with `WINDOW_UPDATE`.
    pub window_update_percent: WindowUpdatePercent,
}

impl H2Spec {
    pub(crate) fn setting(&self, id: SettingId) -> Option<u32> {
        let last = self
            .settings
            .iter()
            .rev()
            .find(|setting| setting.id() == id);
        last.map(|setting| setting.value())
    }

    pub(crate) fn first_stream_id(&self) -> u32 {
        let streams = self
            .priority_frames
            .iter()
            .map(|frame| frame.stream_id.get());
        let after_priority = streams.max().map_or(1, |highest| (highest + 2) | 1);
        let first = self.first_stream_id.map_or(1, StreamId::get) | 1;
        after_priority.max(first)
    }
}

/// The share of a receive window, in percent, that the bytes read but not yet returned must
/// exceed before one `WINDOW_UPDATE` returns them all. Below 100, since a peer never sends more
/// than the window.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(try_from = "u8", into = "u8")]
pub struct WindowUpdatePercent(u8);

impl WindowUpdatePercent {
    /// The share, from 0 to 99.
    #[must_use]
    pub const fn get(self) -> u8 {
        self.0
    }
}

impl TryFrom<u8> for WindowUpdatePercent {
    type Error = &'static str;

    fn try_from(percent: u8) -> Result<Self, Self::Error> {
        (percent < 100)
            .then_some(Self(percent))
            .ok_or("window_update_percent must be below 100")
    }
}

impl From<WindowUpdatePercent> for u8 {
    fn from(percent: WindowUpdatePercent) -> Self {
        percent.0
    }
}

/// The priority block a request's HEADERS frame carries.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HeadersPriority {
    /// The exclusive flag.
    pub exclusive: bool,
    /// Which stream the request depends on.
    pub dependency: Dependency,
    /// The weight, from 1 to 256.
    pub weight: Weight,
}

/// How a request picks the stream its HEADERS frame depends on.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Dependency {
    /// Stream zero, the root.
    Root,
    /// A fixed stream, such as one a PRIORITY frame set up.
    Stream(StreamId),
    /// The most recently opened stream that is still open, or the root when none is, chaining
    /// concurrent requests the way Chromium's `Http2PriorityDependencies` does.
    LatestOpen,
}

/// A field name as HTTP/2 carries it: not empty, no uppercase, no whitespace or controls.
#[derive(Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct FieldName(String);

impl FieldName {
    pub(crate) fn new(name: impl Into<String>) -> Option<Self> {
        let name = name.into();
        let visible = |byte: u8| byte.is_ascii_graphic() && !byte.is_ascii_uppercase();
        (!name.is_empty() && name.bytes().all(visible)).then_some(Self(name))
    }

    /// The name.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl TryFrom<String> for FieldName {
    type Error = &'static str;

    fn try_from(name: String) -> Result<Self, Self::Error> {
        Self::new(name).ok_or("field names must be non-empty lowercase visible ASCII")
    }
}

impl From<FieldName> for String {
    fn from(name: FieldName) -> Self {
        name.0
    }
}

/// A request pseudo-header.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum PseudoHeader {
    /// `:method`.
    #[serde(rename = ":method")]
    Method,
    /// `:authority`.
    #[serde(rename = ":authority")]
    Authority,
    /// `:scheme`.
    #[serde(rename = ":scheme")]
    Scheme,
    /// `:path`.
    #[serde(rename = ":path")]
    Path,
}

impl PseudoHeader {
    /// The name, such as `:method`.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Method => ":method",
            Self::Authority => ":authority",
            Self::Scheme => ":scheme",
            Self::Path => ":path",
        }
    }
}

/// The order a request's four pseudo-headers go out in, each exactly once, serialized as a
/// list of names such as `[":method", ":authority", ":scheme", ":path"]`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(try_from = "Vec<PseudoHeader>", into = "Vec<PseudoHeader>")]
pub struct PseudoOrder([PseudoHeader; 4]);

impl PseudoOrder {
    fn new(order: [PseudoHeader; 4]) -> Option<Self> {
        let once =
            |header: &PseudoHeader| order.iter().filter(|other| *other == header).count() == 1;
        order.iter().all(once).then_some(Self(order))
    }

    pub(crate) const fn get(self) -> [PseudoHeader; 4] {
        self.0
    }
}

impl TryFrom<Vec<PseudoHeader>> for PseudoOrder {
    type Error = &'static str;

    fn try_from(order: Vec<PseudoHeader>) -> Result<Self, Self::Error> {
        let order = <[PseudoHeader; 4]>::try_from(order)
            .ok()
            .and_then(Self::new);
        order.ok_or("pseudo_order must list :method, :authority, :scheme and :path once each")
    }
}

impl From<PseudoOrder> for Vec<PseudoHeader> {
    fn from(order: PseudoOrder) -> Self {
        order.0.to_vec()
    }
}
