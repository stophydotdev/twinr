use serde::{Deserialize, Serialize};
use twinr_h2::hpack::huffman_len;
use twinr_h2::{Huffman, PseudoOrder};

use crate::transport::TransportParameter;

/// A browser's QUIC client as data: what its first flight looks like on the wire.
///
/// The destination connection ID, GREASE values, shuffles and chaos protection are drawn per
/// connection; the spec fixes how.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct QuicSpec {
    /// The version in every long header and in `version_information`; 1 is RFC 9000.
    pub version: u32,
    /// Bytes of random destination connection ID in the first Initial; Chrome picks 8.
    pub destination_cid_len: u8,
    /// Bytes of source connection ID; Chrome sends none.
    pub source_cid_len: u8,
    /// Every datagram that carries an Initial packet is padded to this size over IPv4.
    pub initial_datagram_size: u16,
    /// The same over IPv6, whose larger header Chrome takes off: 1230 to its 1250.
    pub initial_datagram_size_ipv6: u16,
    /// The first Initial packet's number; Chrome starts at 1.
    pub first_packet_number: u64,
    /// Bytes of packet number in each packet of the first flight, in order; later packets reuse
    /// the last length.
    pub packet_number_lengths: Vec<u8>,
    /// How the ClientHello is cut into CRYPTO frames.
    pub crypto: CryptoLayout,
    /// The `quic_transport_parameters` extension.
    pub transport_parameters: TransportParameters,
}

/// How the ClientHello is cut into CRYPTO frames across the first flight.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case", deny_unknown_fields)]
pub enum CryptoLayout {
    /// In order, one CRYPTO frame per packet, then PADDING.
    Plain,
    /// Chrome's chaos protection: the first packet holds the ClientHello's first bytes and its
    /// end, the rest follows in order; then each packet's CRYPTO frames are split, PINGs added,
    /// PADDING spread between them and the frames shuffled.
    Chaos(Chaos),
}

/// The constants of Chrome's chaos protection (`QuicChaosProtector` and
/// `QuicPacketCreator::MultiPacketChaosProtect`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Chaos {
    /// The fewest ClientHello bytes in the first packet's first CRYPTO frame.
    pub first_frame_min: u16,
    /// Up to this many more bytes, drawn uniformly below it.
    pub first_frame_random: u16,
    /// How many times a packet tries to split one of its CRYPTO frames: drawn from this
    /// inclusive range.
    pub crypto_splits: [u8; 2],
    /// How many PING frames a packet gets: drawn from this inclusive range, at most one per
    /// byte of padding left.
    pub pings: [u8; 2],
}

/// The transport parameters a client sends, and how.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TransportParameters {
    /// Whether they go out as listed or shuffled per connection, as Chrome sends them.
    pub order: ParameterOrder,
    /// Whether a reserved parameter (an ID of the form `31 * N + 27`) with 0 to 15 random bytes
    /// joins them, as Chrome adds one (RFC 9000 section 18.1).
    pub grease: bool,
    /// The parameters, without GREASE, each at most once.
    pub parameters: Vec<TransportParameter>,
}

/// The order of the transport parameters on the wire.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ParameterOrder {
    /// As listed.
    Listed,
    /// Shuffled per connection, GREASE included, as Chrome's `SerializeTransportParameters`.
    Shuffled,
}

/// A browser's HTTP/3 as data: its control stream and how it encodes requests.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct H3Spec {
    /// SETTINGS without GREASE. They go out sorted by identifier, GREASE included, as Chrome's
    /// `HttpEncoder` sorts them.
    pub settings: Vec<Setting>,
    /// The reserved values the control stream carries.
    pub grease: H3Grease,
    /// Whether each request with a `priority` field also announces it in a `PRIORITY_UPDATE`
    /// frame on the control stream, as Chrome does (RFC 9218).
    pub priority_update: bool,
    /// The order of the request pseudo-header fields.
    pub pseudo_order: PseudoOrder,
    /// How requests are QPACK encoded.
    pub qpack: QpackPolicy,
}

/// Reserved HTTP/3 values on the control stream (RFC 9114 sections 7.2.4.1 and 7.2.8), each
/// drawn per connection.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct H3Grease {
    /// Whether SETTINGS carry a reserved setting with a random identifier of the form
    /// `0x1f * N + 0x21` and a random 32-bit value.
    pub setting: bool,
    /// Whether a reserved frame type of that form with 0 to 3 random bytes follows SETTINGS.
    pub frame: bool,
}

/// One HTTP/3 setting.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "id", rename_all = "snake_case", deny_unknown_fields)]
pub enum Setting {
    /// `SETTINGS_QPACK_MAX_TABLE_CAPACITY` (0x01), in bytes.
    QpackMaxTableCapacity {
        /// The value.
        value: u64,
    },
    /// `SETTINGS_MAX_FIELD_SECTION_SIZE` (0x06), in bytes.
    MaxFieldSectionSize {
        /// The value.
        value: u64,
    },
    /// `SETTINGS_QPACK_BLOCKED_STREAMS` (0x07).
    QpackBlockedStreams {
        /// The value.
        value: u64,
    },
    /// `SETTINGS_ENABLE_CONNECT_PROTOCOL` (0x08).
    EnableConnectProtocol {
        /// The value.
        value: u64,
    },
    /// `SETTINGS_H3_DATAGRAM` (0x33).
    H3Datagram {
        /// The value.
        value: u64,
    },
}

impl Setting {
    /// The identifier and the value.
    #[must_use]
    pub const fn pair(self) -> (u64, u64) {
        match self {
            Self::QpackMaxTableCapacity { value } => (0x01, value),
            Self::MaxFieldSectionSize { value } => (0x06, value),
            Self::QpackBlockedStreams { value } => (0x07, value),
            Self::EnableConnectProtocol { value } => (0x08, value),
            Self::H3Datagram { value } => (0x33, value),
        }
    }
}

/// How request fields are QPACK encoded.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct QpackPolicy {
    /// When a string literal is Huffman coded. Chrome codes it when strictly shorter.
    pub huffman: Huffman,
    /// Whether `cookie` is split into one field per crumb, as Chrome does.
    pub cookie_crumbling: bool,
}

impl QpackPolicy {
    /// Whether the policy Huffman codes the string literal `raw`.
    #[must_use]
    pub fn use_huffman(self, raw: &[u8]) -> bool {
        match self.huffman {
            Huffman::Always => true,
            Huffman::Never => false,
            Huffman::WhenShorter => huffman_len(raw) < raw.len(),
        }
    }
}
