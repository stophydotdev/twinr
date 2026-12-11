use std::fmt;

use crate::spec::{CryptoLayout, H3Spec, QuicSpec};
use crate::transport::TransportParameter;
use crate::varint;

/// RFC 9000 section 17.2: connection IDs of QUIC version 1 hold at most 20 bytes.
const MAX_CID_LEN: u8 = 20;
/// RFC 9000 section 14.1: a client pads every datagram carrying an Initial to at least this.
const MIN_INITIAL_DATAGRAM: u16 = 1200;

/// Why a spec cannot describe a connection.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Invalid {
    /// Only QUIC version 1 is supported: its Initial salt is the one this crate knows.
    Version(u32),
    /// A connection ID longer than 20 bytes.
    ConnectionIdLength(u8),
    /// An Initial datagram below 1,200 bytes.
    DatagramSize(u16),
    /// No packet number lengths, or one outside 1 to 4.
    PacketNumberLength,
    /// A chaos protection range whose low end exceeds its high end.
    ChaosRange,
    /// A transport parameter listed twice.
    DuplicateParameter(u64),
    /// A transport parameter value above 2^62 - 1.
    ParameterValue(u64),
    /// A setting listed twice.
    DuplicateSetting(u64),
}

impl fmt::Display for Invalid {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Version(version) => write!(f, "QUIC version {version:#x} is not supported"),
            Self::ConnectionIdLength(len) => write!(f, "{len}-byte connection ID over 20"),
            Self::DatagramSize(size) => write!(f, "{size}-byte Initial datagram under 1200"),
            Self::PacketNumberLength => f.write_str("packet number lengths must be 1 to 4"),
            Self::ChaosRange => f.write_str("chaos protection range runs backwards"),
            Self::DuplicateParameter(id) => write!(f, "transport parameter {id:#x} twice"),
            Self::ParameterValue(id) => write!(f, "transport parameter {id:#x} too large"),
            Self::DuplicateSetting(id) => write!(f, "setting {id:#x} twice"),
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
        let long_id = [self.destination_cid_len, self.source_cid_len]
            .into_iter()
            .find(|&len| len > MAX_CID_LEN);
        if let Some(len) = long_id {
            return Err(Invalid::ConnectionIdLength(len));
        }
        if self.initial_datagram_size < MIN_INITIAL_DATAGRAM {
            return Err(Invalid::DatagramSize(self.initial_datagram_size));
        }
        let lengths = &self.packet_number_lengths;
        if lengths.is_empty() || lengths.iter().any(|len| !(1..=4).contains(len)) {
            return Err(Invalid::PacketNumberLength);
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
        match parameters.iter().find(|parameter| too_large(parameter)) {
            Some(parameter) => Err(Invalid::ParameterValue(parameter.id())),
            None => Ok(()),
        }
    }
}

impl H3Spec {
    /// Checks every setting appears once.
    ///
    /// # Errors
    ///
    /// [`Invalid::DuplicateSetting`] for a setting listed twice.
    pub fn validate(&self) -> Result<(), Invalid> {
        let ids: Vec<u64> = self
            .settings
            .iter()
            .map(|setting| setting.pair().0)
            .collect();
        repeated(&ids).map_or(Ok(()), |id| Err(Invalid::DuplicateSetting(id)))
    }
}

fn too_large(parameter: &TransportParameter) -> bool {
    match parameter {
        TransportParameter::MaxIdleTimeout { millis: value }
        | TransportParameter::MaxUdpPayloadSize { bytes: value }
        | TransportParameter::InitialMaxData { bytes: value }
        | TransportParameter::InitialMaxStreamDataBidiLocal { bytes: value }
        | TransportParameter::InitialMaxStreamDataBidiRemote { bytes: value }
        | TransportParameter::InitialMaxStreamDataUni { bytes: value }
        | TransportParameter::InitialMaxStreamsBidi { streams: value }
        | TransportParameter::InitialMaxStreamsUni { streams: value }
        | TransportParameter::AckDelayExponent { exponent: value }
        | TransportParameter::MaxAckDelay { millis: value }
        | TransportParameter::ActiveConnectionIdLimit { limit: value }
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
    use crate::{QuicSpec, TransportParameter};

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
