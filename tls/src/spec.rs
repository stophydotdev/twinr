//! [`TlsSpec`]: everything a persona says about its ClientHello.

use serde::{Deserialize, Deserializer, Serialize};

use crate::codepoint::{CipherSuite, ExtensionType, NamedGroup, SignatureScheme, TrustAnchorId};
use crate::protocol::{Alpn, AlpsCodepoint, CertCompression, PskMode, TlsVersion};

/// A browser's ClientHello as data: what it offers, in what order.
///
/// Record and handshake framing, the random, the 32-byte session ID, key share bytes and GREASE values
/// are generated per connection the way BoringSSL generates them, which is how Chrome generates them.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TlsSpec {
    /// Cipher suites in wire order, without GREASE.
    pub cipher_suites: Vec<CipherSuite>,
    /// Oldest version offered.
    pub min_version: TlsVersion,
    /// Newest version offered.
    pub max_version: TlsVersion,
    /// RFC 8701 GREASE the way BoringSSL places it: first cipher suite, first group, first key
    /// share, first signature scheme, first version, an empty first extension and a one-byte last one.
    pub grease: bool,
    /// Whether [`extensions`](Self::extensions) go out as listed or shuffled per connection.
    pub extension_order: ExtensionOrder,
    /// When to add the `padding` extension.
    pub padding: Padding,
    /// Extensions without GREASE, `padding` or `pre_shared_key`, each at most once.
    pub extensions: Vec<Extension>,
}

/// How the extensions are ordered on the wire.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ExtensionOrder {
    /// In the order [`TlsSpec::extensions`] lists them, as Firefox and Safari send them.
    Listed,
    /// Shuffled per connection with BoringSSL's permutation, as Chrome sends them.
    Permuted,
}

/// When the ClientHello carries a `padding` extension (type 21).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Padding {
    /// Never, as Chrome sends.
    Never,
    /// Pads a ClientHello of 256 to 511 bytes up to 512, the RFC 7685 workaround for F5 servers that
    /// NSS and older BoringSSL apply.
    To512,
}

/// One ClientHello extension and the values it carries.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case", deny_unknown_fields)]
pub enum Extension {
    /// `server_name` (0), filled with the host being dialled, and left out when that host is an IP
    /// address, as browsers leave it out.
    #[serde(deserialize_with = "no_fields")]
    ServerName,
    /// `extended_master_secret` (23).
    #[serde(deserialize_with = "no_fields")]
    ExtendedMasterSecret,
    /// `renegotiation_info` (65281), empty.
    #[serde(deserialize_with = "no_fields")]
    RenegotiationInfo,
    /// `supported_groups` (10).
    SupportedGroups {
        /// Groups in preference order, without GREASE.
        groups: Vec<NamedGroup>,
    },
    /// `ec_point_formats` (11), offering only uncompressed points.
    #[serde(deserialize_with = "no_fields")]
    EcPointFormats,
    /// `session_ticket` (35), empty.
    #[serde(deserialize_with = "no_fields")]
    SessionTicket,
    /// `application_layer_protocol_negotiation` (16).
    Alpn {
        /// Protocols in preference order.
        protocols: Vec<Alpn>,
    },
    /// `status_request` (5), asking for a stapled OCSP response.
    #[serde(deserialize_with = "no_fields")]
    StatusRequest,
    /// `signature_algorithms` (13).
    SignatureAlgorithms {
        /// Schemes in preference order, without GREASE.
        schemes: Vec<SignatureScheme>,
    },
    /// `signed_certificate_timestamp` (18), empty.
    #[serde(deserialize_with = "no_fields")]
    SignedCertificateTimestamp,
    /// `key_share` (51).
    KeyShare {
        /// Groups that get a key share, in order, without GREASE. Each must be in `supported_groups`.
        groups: Vec<NamedGroup>,
    },
    /// `psk_key_exchange_modes` (45).
    PskKeyExchangeModes {
        /// Modes in wire order.
        modes: Vec<PskMode>,
    },
    /// `supported_versions` (43): every version from [`TlsSpec::max_version`] down to
    /// [`TlsSpec::min_version`].
    #[serde(deserialize_with = "no_fields")]
    SupportedVersions,
    /// `compress_certificate` (27).
    CompressCertificate {
        /// Algorithms in preference order.
        algorithms: Vec<CertCompression>,
    },
    /// `application_settings` (ALPS), at either codepoint.
    ApplicationSettings {
        /// Which codepoint.
        codepoint: AlpsCodepoint,
        /// Protocols with settings. Each must also be offered in ALPN.
        protocols: Vec<Alpn>,
    },
    /// `encrypted_client_hello` (65037) carrying a GREASE payload, as Chrome sends with no ECH config.
    #[serde(deserialize_with = "no_fields")]
    EncryptedClientHello,
    /// `trust_anchors` (`0xca34`).
    TrustAnchors {
        /// Trust anchor IDs in wire order.
        ids: Vec<TrustAnchorId>,
    },
    /// `record_size_limit` (28).
    RecordSizeLimit {
        /// Largest record plaintext the client accepts.
        limit: u16,
    },
    /// `delegated_credentials` (34).
    DelegatedCredentials {
        /// Schemes accepted for delegated credentials, in preference order.
        schemes: Vec<SignatureScheme>,
    },
}

/// Reads a unit variant's map, which holds nothing but its tag. Without this, serde ignores
/// extra properties on internally tagged unit variants despite `deny_unknown_fields`.
fn no_fields<'de, D: Deserializer<'de>>(deserializer: D) -> Result<(), D::Error> {
    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    struct NoFields {}
    NoFields::deserialize(deserializer).map(|NoFields {}| ())
}

impl Extension {
    /// The extension's type on the wire.
    #[must_use]
    pub fn kind(&self) -> ExtensionType {
        ExtensionType(match self {
            Self::ServerName => 0,
            Self::StatusRequest => 5,
            Self::SupportedGroups { .. } => 10,
            Self::EcPointFormats => 11,
            Self::SignatureAlgorithms { .. } => 13,
            Self::Alpn { .. } => 16,
            Self::SignedCertificateTimestamp => 18,
            Self::ExtendedMasterSecret => 23,
            Self::CompressCertificate { .. } => 27,
            Self::RecordSizeLimit { .. } => 28,
            Self::DelegatedCredentials { .. } => 34,
            Self::SessionTicket => 35,
            Self::SupportedVersions => 43,
            Self::PskKeyExchangeModes { .. } => 45,
            Self::KeyShare { .. } => 51,
            Self::ApplicationSettings {
                codepoint: AlpsCodepoint::Old,
                ..
            } => 17_513,
            Self::ApplicationSettings {
                codepoint: AlpsCodepoint::New,
                ..
            } => 17_613,
            Self::TrustAnchors { .. } => 0xca34,
            Self::EncryptedClientHello => 0xfe0d,
            Self::RenegotiationInfo => 0xff01,
        })
    }
}

impl TlsSpec {
    /// The listed extension of this type, if any.
    #[must_use]
    pub fn extension(&self, kind: ExtensionType) -> Option<&Extension> {
        self.extensions
            .iter()
            .find(|extension| extension.kind() == kind)
    }
}

#[cfg(test)]
mod tests {
    use crate::TlsSpec;
    use crate::testing::{CHROMIUM_156, chromium_156};

    #[test]
    fn persona_json_round_trips() {
        let spec = chromium_156();
        let json = serde_json::to_string(&spec).unwrap();
        assert_eq!(serde_json::from_str::<TlsSpec>(&json).unwrap(), spec);
    }

    #[test]
    fn misspelled_fields_fail_to_load() {
        for (from, to) in [
            ("\"grease\"", "\"greese\""),
            ("\"groups\": [\"0x11ec\"", "\"group\": [\"0x11ec\""),
            (
                "\"type\": \"session_ticket\"",
                "\"type\": \"session_tickets\"",
            ),
            ("\"http/1.1\"", "\"http1.1\""),
            (
                "{ \"type\": \"server_name\" }",
                "{ \"type\": \"server_name\", \"host\": \"x\" }",
            ),
        ] {
            assert!(CHROMIUM_156.contains(from), "{from}");
            let json = CHROMIUM_156.replacen(from, to, 1);
            assert!(serde_json::from_str::<TlsSpec>(&json).is_err(), "{to}");
        }
    }
}
