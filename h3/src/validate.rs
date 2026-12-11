use std::fmt;

use crate::spec::{CryptoLayout, H3Spec, QuicSpec};
use crate::transport::TransportParameter;
use crate::varint;

/// RFC 9000 section 17.2: connection IDs of QUIC version 1 hold at most 20 bytes.
const MAX_CID_LEN: u8 = 20;
/// RFC 9000 section 7.2: a client's first destination connection ID holds at least 8 bytes.
const MIN_FIRST_DCID_LEN: u8 = 8;
/// RFC 9000 section 14.1: a client pads every datagram carrying an Initial to at least this.
const MIN_INITIAL_DATAGRAM: u16 = 1200;
/// The largest datagram whose Initial `Length` fits the two-byte varint the header reserves.
const MAX_INITIAL_DATAGRAM: u16 = 16_383;

/// Why a spec cannot describe a connection.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Invalid {
    /// Only QUIC version 1 is supported: its Initial salt is the one this crate knows.
    Version(u32),
    /// A connection ID longer than 20 bytes, or a destination one shorter than 8.
    ConnectionIdLength(u8),
    /// An Initial datagram below 1,200 bytes or above 16,383.
    DatagramSize(u16),
    /// No packet number lengths, or one outside 1 to 4.
    PacketNumberLength,
    /// A first-flight packet number too large for its length to carry from a fresh start
    /// (RFC 9000 section 17.1): the server would decode another number.
    FirstPacketNumber,
    /// A chaos protection range whose low end exceeds its high end.
    ChaosRange,
    /// A transport parameter listed twice.
    DuplicateParameter(u64),
    /// A transport parameter value RFC 9000 section 18.2 forbids, or above 2^62 - 1.
    ParameterValue(u64),
    /// `initial_source_connection_id`, which RFC 9000 section 7.3 requires, is missing.
    MissingSourceConnectionId,
    /// A setting listed twice.
    DuplicateSetting(u64),
    /// A setting value above 2^62 - 1.
    SettingValue(u64),
}

impl fmt::Display for Invalid {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Version(version) => write!(f, "QUIC version {version:#x} is not supported"),
            Self::ConnectionIdLength(len) => write!(f, "{len}-byte connection ID"),
            Self::DatagramSize(size) => write!(f, "{size}-byte Initial datagram"),
            Self::PacketNumberLength => f.write_str("packet number lengths must be 1 to 4"),
            Self::FirstPacketNumber => f.write_str("first packet number too large for its length"),
            Self::ChaosRange => f.write_str("chaos protection range runs backwards"),
            Self::DuplicateParameter(id) => write!(f, "transport parameter {id:#x} twice"),
            Self::ParameterValue(id) => write!(f, "transport parameter {id:#x} out of range"),
            Self::MissingSourceConnectionId => f.write_str("initial_source_connection_id missing"),
            Self::DuplicateSetting(id) => write!(f, "setting {id:#x} twice"),
            Self::SettingValue(id) => write!(f, "setting {id:#x} too large"),
        }
    }
}

impl std::error::Error for Invalid {}

impl QuicSpec {
    /// Checks the spec describes a connection this crate can open.
    ///
    /// # Errors
    ///
    /// The first [`Invalid`] rule the spec breaks.
    pub fn validate(&self) -> Result<(), Invalid> {
        if self.version != 1 {
            return Err(Invalid::Version(self.version));
        }
        let bad_id = [
            (self.destination_cid_len, MIN_FIRST_DCID_LEN),
            (self.source_cid_len, 0),
        ]
        .into_iter()
        .find(|&(len, least)| !(least..=MAX_CID_LEN).contains(&len));
        if let Some((len, _)) = bad_id {
            return Err(Invalid::ConnectionIdLength(len));
        }
        let sizes = [self.initial_datagram_size, self.initial_datagram_size_ipv6];
        let bad_size = sizes
            .into_iter()
            .find(|size| !(MIN_INITIAL_DATAGRAM..=MAX_INITIAL_DATAGRAM).contains(size));
        if let Some(size) = bad_size {
            return Err(Invalid::DatagramSize(size));
        }
        let lengths = &self.packet_number_lengths;
        if lengths.is_empty() || lengths.iter().any(|len| !(1..=4).contains(len)) {
            return Err(Invalid::PacketNumberLength);
        }
        let carried = |(index, len): (usize, &u8)| {
            let number = u64::try_from(index).map(|index| self.first_packet_number + index);
            number.is_ok_and(|number| number < 1 << (8 * len - 1))
        };
        if !lengths.iter().enumerate().all(carried) {
            return Err(Invalid::FirstPacketNumber);
        }
        if let CryptoLayout::Chaos(chaos) = self.crypto
            && (chaos.crypto_splits[0] > chaos.crypto_splits[1] || chaos.pings[0] > chaos.pings[1])
        {
            return Err(Invalid::ChaosRange);
        }
        let parameters = &self.transport_parameters.parameters;
        let ids: Vec<u64> = parameters.iter().map(TransportParameter::id).collect();
        if let Some(id) = repeated(&ids) {
            return Err(Invalid::DuplicateParameter(id));
        }
        if let Some(parameter) = parameters.iter().find(|parameter| out_of_range(parameter)) {
            return Err(Invalid::ParameterValue(parameter.id()));
        }
        if !parameters.contains(&TransportParameter::InitialSourceConnectionId) {
            return Err(Invalid::MissingSourceConnectionId);
        }
        Ok(())
    }
}

impl H3Spec {
    /// Checks every setting appears once with a value a varint carries.
    ///
    /// # Errors
    ///
    /// [`Invalid::DuplicateSetting`] for a setting listed twice, [`Invalid::SettingValue`] for
    /// one too large.
    pub fn validate(&self) -> Result<(), Invalid> {
        let pairs = self.settings.iter().map(|setting| setting.pair());
        if let Some((id, _)) = pairs.clone().find(|(_, value)| *value > varint::MAX) {
            return Err(Invalid::SettingValue(id));
        }
        let ids: Vec<u64> = pairs.map(|(id, _)| id).collect();
        repeated(&ids).map_or(Ok(()), |id| Err(Invalid::DuplicateSetting(id)))
    }
}

/// RFC 9000 section 18.2's bounds, and the varint's.
fn out_of_range(parameter: &TransportParameter) -> bool {
    match parameter {
        TransportParameter::MaxUdpPayloadSize { bytes } => !(1200..=65_527).contains(bytes),
        TransportParameter::AckDelayExponent { exponent } => *exponent > 20,
        TransportParameter::MaxAckDelay { millis } => *millis >= 1 << 14,
        TransportParameter::ActiveConnectionIdLimit { limit } => !(2..=varint::MAX).contains(limit),
        TransportParameter::InitialMaxStreamsBidi { streams }
        | TransportParameter::InitialMaxStreamsUni { streams } => *streams > 1 << 60,
        TransportParameter::MaxIdleTimeout { millis: value }
        | TransportParameter::InitialMaxData { bytes: value }
        | TransportParameter::InitialMaxStreamDataBidiLocal { bytes: value }
        | TransportParameter::InitialMaxStreamDataBidiRemote { bytes: value }
        | TransportParameter::InitialMaxStreamDataUni { bytes: value }
        | TransportParameter::MaxDatagramFrameSize { bytes: value } => *value > varint::MAX,
        TransportParameter::DisableActiveMigration
        | TransportParameter::InitialSourceConnectionId
        | TransportParameter::VersionInformation { .. }
        | TransportParameter::GoogleConnectionOptions { .. } => false,
    }
}

fn repeated(ids: &[u64]) -> Option<u64> {
    let seen = |(index, id): (usize, &u64)| ids.iter().take(index).any(|earlier| earlier == id);
    ids.iter()
        .enumerate()
        .find(|entry| seen(*entry))
        .map(|(_, id)| *id)
}

#[cfg(test)]
mod tests {
    use super::Invalid;
    use crate::testing::chrome_spec;
    use crate::{QuicSpec, Setting, TransportParameter};

    #[test]
    fn chromes_spec_is_valid_and_round_trips_through_json() {
        let spec = chrome_spec();
        spec.quic.validate().unwrap();
        spec.h3.validate().unwrap();
        let json = serde_json::to_string(&spec.quic).unwrap();
        assert_eq!(serde_json::from_str::<QuicSpec>(&json).unwrap(), spec.quic);
    }

    #[test]
    fn contradictions_and_misspellings_are_refused() {
        let mut quic = chrome_spec().quic;
        quic.packet_number_lengths.push(5);
        assert_eq!(quic.validate(), Err(Invalid::PacketNumberLength));
        let mut twice = chrome_spec().quic;
        let parameters = &mut twice.transport_parameters.parameters;
        parameters.push(TransportParameter::MaxIdleTimeout { millis: 1 });
        assert_eq!(twice.validate(), Err(Invalid::DuplicateParameter(0x01)));
        let edited = |edit: fn(&mut QuicSpec)| {
            let mut spec = chrome_spec().quic;
            edit(&mut spec);
            spec.validate()
        };
        let short_dcid = edited(|spec| spec.destination_cid_len = 7);
        assert_eq!(short_dcid, Err(Invalid::ConnectionIdLength(7)));
        let huge = edited(|spec| spec.initial_datagram_size = 20_000);
        assert_eq!(huge, Err(Invalid::DatagramSize(20_000)));
        let late_start = edited(|spec| spec.first_packet_number = 128);
        assert_eq!(late_start, Err(Invalid::FirstPacketNumber));
        let no_source = edited(|spec| {
            let source = TransportParameter::InitialSourceConnectionId;
            spec.transport_parameters
                .parameters
                .retain(|kept| *kept != source);
        });
        assert_eq!(no_source, Err(Invalid::MissingSourceConnectionId));
        let big_exponent = edited(|spec| {
            (spec.transport_parameters.parameters)
                .push(TransportParameter::AckDelayExponent { exponent: 21 });
        });
        assert_eq!(big_exponent, Err(Invalid::ParameterValue(0x0a)));
        let mut h3 = chrome_spec().h3;
        h3.settings
            .push(Setting::EnableConnectProtocol { value: 1 << 62 });
        assert_eq!(h3.validate(), Err(Invalid::SettingValue(0x08)));
        let json = include_str!("../testdata/chrome159.json");
        for (from, to) in [("\"millis\"", "\"milis\""), ("\"ORIG\"", "\"ORIGIN\"")] {
            let broken = json.replacen(from, to, 1);
            let value: serde_json::Value = serde_json::from_str(&broken).unwrap();
            assert!(
                serde_json::from_value::<QuicSpec>(value["quic"].clone()).is_err(),
                "{to}"
            );
        }
    }
}
