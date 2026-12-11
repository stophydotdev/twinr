use std::time::Duration;

use crate::varint;

/// The limits we advertised in our transport parameters, and how far they have moved since.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Limits {
    pub(crate) idle: Option<Duration>,
    /// The connection's receive window and its current limit.
    pub(crate) data_window: u64,
    pub(crate) max_data: u64,
    /// The receive window of a stream we open.
    pub(crate) bidi_window: u64,
    /// The receive window of a stream the peer opens.
    pub(crate) uni_window: u64,
    /// How many unidirectional streams the peer may open so far.
    pub(crate) max_uni: u64,
    /// How many bidirectional streams the peer may open.
    pub(crate) max_bidi: u64,
}

impl Limits {
    /// Our limits from our transport parameters, decoded.
    pub(crate) fn of(parameters: &[(u64, Vec<u8>)]) -> Self {
        let value = |id: u64| {
            let (_, bytes) = parameters.iter().find(|(found, _)| *found == id)?;
            varint::take(&mut bytes.as_slice())
        };
        let idle = value(0x01)
            .filter(|millis| *millis > 0)
            .map(Duration::from_millis);
        let max_data = value(0x04).unwrap_or(0);
        Self {
            idle,
            data_window: max_data,
            max_data,
            bidi_window: value(0x05).unwrap_or(0),
            uni_window: value(0x07).unwrap_or(0),
            max_uni: value(0x09).unwrap_or(0),
            max_bidi: value(0x08).unwrap_or(0),
        }
    }

    /// The new limit to advertise once `read` bytes of a `window` with limit `max` were read:
    /// a full window ahead when half of it is used, as Chrome's flow controller moves it.
    pub(crate) const fn moved(read: u64, max: u64, window: u64) -> Option<u64> {
        if max.saturating_sub(read) < window / 2 {
            Some(read.saturating_add(window))
        } else {
            None
        }
    }
}
