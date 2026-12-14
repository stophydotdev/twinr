//! The `quic_transport_parameters` TLS extension (RFC 9000 section 18), written the way a
//! [`TransportParameters`] spec says.

use std::fmt;

use serde::{Deserialize, Serialize};

use crate::random::Random;
use crate::spec::{ParameterOrder, TransportParameters};
use crate::varint;

/// A Google QUIC tag: four ASCII bytes such as `ORIG`, serialized as that text.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct QuicTag(pub [u8; 4]);

impl TryFrom<String> for QuicTag {
    type Error = &'static str;

    fn try_from(text: String) -> Result<Self, Self::Error> {
        let bytes = <[u8; 4]>::try_from(text.as_bytes()).ok();
        let tag = bytes.filter(|bytes| bytes.iter().all(u8::is_ascii_graphic));
        tag.map(Self)
            .ok_or("a QUIC tag is four visible ASCII characters")
    }
}

impl From<QuicTag> for String {
    fn from(tag: QuicTag) -> Self {
        String::from_utf8_lossy(&tag.0).into_owned()
    }
}

impl fmt::Debug for QuicTag {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", String::from_utf8_lossy(&self.0))
    }
}

/// One transport parameter a client sends, with its value.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case", deny_unknown_fields)]
pub enum TransportParameter {
    /// `max_idle_timeout` (0x01).
    MaxIdleTimeout {
        /// Milliseconds.
        millis: u64,
    },
    /// `max_udp_payload_size` (0x03).
    MaxUdpPayloadSize {
        /// Bytes.
        bytes: u64,
    },
    /// `initial_max_data` (0x04).
    InitialMaxData {
        /// Bytes.
        bytes: u64,
    },
    /// `initial_max_stream_data_bidi_local` (0x05).
    InitialMaxStreamDataBidiLocal {
        /// Bytes.
        bytes: u64,
    },
    /// `initial_max_stream_data_bidi_remote` (0x06).
    InitialMaxStreamDataBidiRemote {
        /// Bytes.
        bytes: u64,
    },
    /// `initial_max_stream_data_uni` (0x07).
    InitialMaxStreamDataUni {
        /// Bytes.
        bytes: u64,
    },
    /// `initial_max_streams_bidi` (0x08).
    InitialMaxStreamsBidi {
        /// Streams.
        streams: u64,
    },
    /// `initial_max_streams_uni` (0x09).
    InitialMaxStreamsUni {
        /// Streams.
        streams: u64,
    },
    /// `ack_delay_exponent` (0x0a).
    AckDelayExponent {
        /// The exponent.
        exponent: u64,
    },
    /// `max_ack_delay` (0x0b).
    MaxAckDelay {
        /// Milliseconds.
        millis: u64,
    },
    /// `disable_active_migration` (0x0c), empty.
    DisableActiveMigration,
    /// `active_connection_id_limit` (0x0e).
    ActiveConnectionIdLimit {
        /// Connection IDs.
        limit: u64,
    },
    /// `initial_source_connection_id` (0x0f): the connection's source ID, empty when it has none.
    InitialSourceConnectionId,
    /// `version_information` (0x11, RFC 9368): the spec's version as chosen and as the only
    /// available one, plus a reserved version of the form `0x?a?a?a?a` at a random position when
    /// `grease`, as Chrome sends.
    VersionInformation {
        /// Whether a reserved version joins the available versions.
        grease: bool,
    },
    /// `max_datagram_frame_size` (0x20, RFC 9221).
    MaxDatagramFrameSize {
        /// Bytes.
        bytes: u64,
    },
    /// `google_connection_options` (0x3128): Google QUIC connection option tags.
    GoogleConnectionOptions {
        /// Tags in wire order.
        tags: Vec<QuicTag>,
    },
}

impl TransportParameter {
    /// The parameter's identifier on the wire.
    #[must_use]
    pub const fn id(&self) -> u64 {
        match self {
            Self::MaxIdleTimeout { .. } => 0x01,
            Self::MaxUdpPayloadSize { .. } => 0x03,
            Self::InitialMaxData { .. } => 0x04,
            Self::InitialMaxStreamDataBidiLocal { .. } => 0x05,
            Self::InitialMaxStreamDataBidiRemote { .. } => 0x06,
            Self::InitialMaxStreamDataUni { .. } => 0x07,
            Self::InitialMaxStreamsBidi { .. } => 0x08,
            Self::InitialMaxStreamsUni { .. } => 0x09,
            Self::AckDelayExponent { .. } => 0x0a,
            Self::MaxAckDelay { .. } => 0x0b,
            Self::DisableActiveMigration => 0x0c,
            Self::ActiveConnectionIdLimit { .. } => 0x0e,
            Self::InitialSourceConnectionId => 0x0f,
            Self::VersionInformation { .. } => 0x11,
            Self::MaxDatagramFrameSize { .. } => 0x20,
            Self::GoogleConnectionOptions { .. } => 0x3128,
        }
    }

    fn value(&self, version: u32, source_cid: &[u8], random: &mut dyn Random) -> Vec<u8> {
        let integer = |value: u64| {
            let mut out = Vec::new();
            varint::put(value, &mut out);
            out
        };
        match self {
            Self::MaxIdleTimeout { millis: value }
            | Self::MaxUdpPayloadSize { bytes: value }
            | Self::InitialMaxData { bytes: value }
            | Self::InitialMaxStreamDataBidiLocal { bytes: value }
            | Self::InitialMaxStreamDataBidiRemote { bytes: value }
            | Self::InitialMaxStreamDataUni { bytes: value }
            | Self::InitialMaxStreamsBidi { streams: value }
            | Self::InitialMaxStreamsUni { streams: value }
            | Self::AckDelayExponent { exponent: value }
            | Self::MaxAckDelay { millis: value }
            | Self::ActiveConnectionIdLimit { limit: value }
            | Self::MaxDatagramFrameSize { bytes: value } => integer(*value),
            Self::DisableActiveMigration => Vec::new(),
            Self::InitialSourceConnectionId => source_cid.to_vec(),
            Self::VersionInformation { grease } => version_information(version, *grease, random),
            Self::GoogleConnectionOptions { tags } => tags.iter().flat_map(|tag| tag.0).collect(),
        }
    }
}

/// The chosen version, then the available ones: `version` and, when greasing, a reserved
/// version at a random position.
fn version_information(version: u32, grease: bool, random: &mut dyn Random) -> Vec<u8> {
    let mut available = vec![version];
    if grease {
        let reserved = random.u32() & 0xf0f0_f0f0 | 0x0a0a_0a0a;
        available.insert(random.index(available.len() + 1), reserved);
    }
    let versions = std::iter::once(version).chain(available);
    versions.flat_map(u32::to_be_bytes).collect()
}

/// The extension's body for a connection whose source connection ID is `source_cid`.
#[must_use]
pub(crate) fn encode(
    spec: &TransportParameters,
    version: u32,
    source_cid: &[u8],
    random: &mut dyn Random,
) -> Vec<u8> {
    let mut parameters: Vec<(u64, Option<&TransportParameter>)> = (spec.parameters.iter())
        .map(|parameter| (parameter.id(), Some(parameter)))
        .collect();
    let mut grease = Vec::new();
    if spec.grease {
        let id = random.below((1 << 62) - 31) / 31 * 31 + 27;
        grease.resize(random.index(16), 0);
        random.fill(&mut grease);
        parameters.push((id, None));
    }
    if spec.order == ParameterOrder::Shuffled {
        for last in (1..parameters.len()).rev() {
            parameters.swap(last, random.index(last + 1));
        }
    }
    let mut out = Vec::new();
    for (id, parameter) in parameters {
        let value = parameter.map_or_else(
            || grease.clone(),
            |parameter| parameter.value(version, source_cid, random),
        );
        varint::put(id, &mut out);
        varint::put_len(value.len(), &mut out);
        out.extend(value);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::encode;
    use crate::decode_transport_parameters as decode;
    use crate::testing::{Seeded, chrome_spec};

    #[test]
    fn shuffled_parameters_change_order_between_connections() {
        let spec = chrome_spec().quic.transport_parameters;
        let order = |seed| -> Vec<u64> {
            let parameters = decode(&encode(&spec, 1, &[], &mut Seeded(seed))).unwrap();
            parameters.iter().map(|(id, _)| *id).collect()
        };
        let without_grease =
            |ids: Vec<u64>| -> Vec<u64> { ids.into_iter().filter(|id| id % 31 != 27).collect() };
        assert_ne!(without_grease(order(1)), without_grease(order(2)));
        let ids = order(1);
        assert_eq!(ids.len(), spec.parameters.len() + 1);
        assert_eq!(without_grease(ids).len(), spec.parameters.len());
    }
}
