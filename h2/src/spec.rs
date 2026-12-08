//! The HTTP/2 half of a persona: every choice a fingerprint can see at this layer, as data.

mod hpack_policy;
mod pseudo;

#[cfg(test)]
mod tests;

use serde::{Deserialize, Serialize};

use crate::frame::{PriorityFrame, Setting, SettingId, StreamId, Weight, WindowIncrement};

pub use hpack_policy::{FieldName, HpackPolicy, Huffman, Indexing, IndexingRule};
pub use pseudo::{PseudoHeader, PseudoOrder};

/// Everything a client connection sends that a fingerprint can see, apart from each request's
/// own header list, which the request carries in the exact order it goes out.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct H2Spec {
    /// The first SETTINGS frame, entry by entry in wire order.
    pub settings: Vec<Setting>,
    /// The connection `WINDOW_UPDATE` sent right after SETTINGS, if any.
    pub connection_window_increment: Option<WindowIncrement>,
    /// PRIORITY frames sent after that, in order. The first request then takes the next odd
    /// stream after the highest one named here, as Firefox did with its idle group streams.
    #[serde(default)]
    pub priority_frames: Vec<PriorityFrame>,
    /// The priority block on every request's HEADERS frame; `None` leaves the PRIORITY flag off.
    pub headers_priority: Option<HeadersPriority>,
    /// The order of the four request pseudo-headers.
    pub pseudo_order: PseudoOrder,
    /// How header fields are compressed.
    pub hpack: HpackPolicy,
}

impl H2Spec {
    /// The value this spec's SETTINGS give `id`: its last entry, as a receiver applies them.
    #[must_use]
    pub fn setting(&self, id: SettingId) -> Option<u32> {
        self.settings
            .iter()
            .rev()
            .find(|setting| setting.id() == id)
            .map(|setting| setting.value())
    }

    /// The stream the first request opens: 1, or the next odd id after the PRIORITY frames.
    #[must_use]
    pub fn first_stream_id(&self) -> u32 {
        self.priority_frames
            .iter()
            .map(|frame| frame.stream_id.get())
            .max()
            .map_or(1, |highest| (highest + 2) | 1)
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
    /// The most recently opened stream that is still open, or the root when none is. This
    /// chains concurrent requests of one priority the way Chromium's
    /// `Http2PriorityDependencies` does.
    LatestOpen,
}
