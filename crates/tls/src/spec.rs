use serde::{Deserialize, Deserializer, Serialize};

use crate::codepoint::{CipherSuite, ExtensionType, NamedGroup, SignatureScheme, TrustAnchorId};
use crate::hello::{Hex, kind};
use crate::protocol::{Alpn, AlpsCodepoint, CertCompression, PskMode, TlsVersion};

/// A browser's ClientHello as data: what it offers, in what order.
///
/// Framing, the random, the session ID, key share bytes and GREASE values are generated per
/// connection the way BoringSSL, and so Chrome, generates them.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TlsSpec {
    /// Cipher suites in wire order, without GREASE.
    pub cipher_suites: Vec<CipherSuite>,
    /// Oldest version offered.
    pub min_version: TlsVersion,
    /// Newest version offered.
    pub max_version: TlsVersion,
    /// RFC 8701 GREASE where BoringSSL places it: first suite, group, key share, scheme and
    /// version, an empty first extension and a one-byte last one. `signature_algorithms` can
    /// leave its scheme out.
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
    /// As listed, as Firefox and Safari send them.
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
    /// Pads a ClientHello of 256 to 511 bytes to 512, as NSS and older BoringSSL do (RFC 7685).
    To512,
}

/// One ClientHello extension and the values it carries.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case", deny_unknown_fields)]
pub enum Extension {
    /// `server_name` (0) with the host dialled, left out for an IP address as browsers do.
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
        /// Whether a GREASE scheme leads the list when the spec greases, as Chromium sends since
        /// 152.
        #[serde(default = "always", skip_serializing_if = "is_true")]
        grease: bool,
    },
    /// `signed_certificate_timestamp` (18), empty.
    #[serde(deserialize_with = "no_fields")]
    SignedCertificateTimestamp,
    /// `key_share` (51).
    KeyShare {
        /// Groups that get a key share, in `supported_groups` order, without GREASE.
        groups: Vec<NamedGroup>,
    },
    /// `psk_key_exchange_modes` (45).
    PskKeyExchangeModes {
        /// Modes in wire order.
        modes: Vec<PskMode>,
    },
    /// `supported_versions` (43): every version from `max_version` down to `min_version`.
    #[serde(deserialize_with = "no_fields")]
    SupportedVersions,
    /// `compress_certificate` (27).
    CompressCertificate {
        /// Algorithms in preference order.
        algorithms: Vec<CertCompression>,
    },
    /// `application_settings` (ALPS).
    ApplicationSettings {
        /// Which codepoint.
        codepoint: AlpsCodepoint,
        /// Protocols in wire order, each also offered in ALPN, with the settings sent for it.
        protocols: Vec<AlpsProtocol>,
    },
    /// `encrypted_client_hello` (65037) with a GREASE payload, as browsers send without an ECH
    /// config.
    EncryptedClientHello {
        /// The payload's length, as NSS fixes it for a host name of up to 100 bytes; `None` lets
        /// BoringSSL pick 144 to 240 bytes per connection, as Chrome sends. NSS sends a longer
        /// payload for a longer name; twinr keeps this length.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        payload_length: Option<u16>,
        /// Whether each connection picks AES-128-GCM or ChaCha20-Poly1305 at random, as NSS does,
        /// rather than by whether the CPU has AES instructions, as BoringSSL does.
        #[serde(default, skip_serializing_if = "is_false")]
        random_aead: bool,
    },
    /// `trust_anchors` (`0xca34`).
    TrustAnchors {
        /// Trust anchor IDs in wire order.
        ids: Vec<TrustAnchorId>,
    },
    /// `record_size_limit` (28).
    RecordSizeLimit {
        /// Largest record plaintext the client accepts, counting TLS 1.3's content type byte. At
        /// least 16,385: BoringSSL holds the records it receives to no smaller limit.
        limit: u16,
    },
    /// `quic_transport_parameters` (57), which makes the spec a QUIC one: its connections run
    /// over QUIC through [`TlsConnector::quic`](crate::TlsConnector::quic), which supplies the
    /// parameters, and BoringSSL then offers TLS 1.3 alone.
    #[serde(deserialize_with = "no_fields")]
    QuicTransportParameters,
    /// `delegated_credentials` (34).
    DelegatedCredentials {
        /// Schemes accepted for delegated credentials, in preference order.
        schemes: Vec<SignatureScheme>,
    },
}

/// A protocol the ALPS extension offers, and the settings the client sends for it.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AlpsProtocol {
    /// The protocol.
    pub protocol: Alpn,
    /// The settings the client sends once the server accepts ALPS for this protocol. They travel
    /// encrypted after the ClientHello, so the self-check cannot compare them: this field alone
    /// decides them.
    pub settings: Hex,
}

const fn always() -> bool {
    true
}

#[expect(
    clippy::trivially_copy_pass_by_ref,
    reason = "serde's skip_serializing_if passes the field by reference"
)]
const fn is_true(value: &bool) -> bool {
    *value
}

#[expect(
    clippy::trivially_copy_pass_by_ref,
    reason = "serde's skip_serializing_if passes the field by reference"
)]
const fn is_false(value: &bool) -> bool {
    !*value
}

/// Refuses properties beside the tag, which serde ignores on internally tagged unit variants
/// despite `deny_unknown_fields`.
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
            Self::ServerName => kind::SERVER_NAME,
            Self::StatusRequest => kind::STATUS_REQUEST,
            Self::SupportedGroups { .. } => kind::SUPPORTED_GROUPS,
            Self::EcPointFormats => kind::EC_POINT_FORMATS,
            Self::SignatureAlgorithms { .. } => kind::SIGNATURE_ALGORITHMS,
            Self::Alpn { .. } => kind::ALPN,
            Self::SignedCertificateTimestamp => kind::SIGNED_CERTIFICATE_TIMESTAMP,
            Self::ExtendedMasterSecret => kind::EXTENDED_MASTER_SECRET,
            Self::CompressCertificate { .. } => kind::COMPRESS_CERTIFICATE,
            Self::RecordSizeLimit { .. } => kind::RECORD_SIZE_LIMIT,
            Self::DelegatedCredentials { .. } => kind::DELEGATED_CREDENTIALS,
            Self::SessionTicket => kind::SESSION_TICKET,
            Self::SupportedVersions => kind::SUPPORTED_VERSIONS,
            Self::PskKeyExchangeModes { .. } => kind::PSK_KEY_EXCHANGE_MODES,
            Self::KeyShare { .. } => kind::KEY_SHARE,
            Self::QuicTransportParameters => kind::QUIC_TRANSPORT_PARAMETERS,
            Self::ApplicationSettings {
                codepoint: AlpsCodepoint::Old,
                ..
            } => kind::ALPS_OLD,
            Self::ApplicationSettings {
                codepoint: AlpsCodepoint::New,
                ..
            } => kind::ALPS,
            Self::TrustAnchors { .. } => kind::TRUST_ANCHORS,
            Self::EncryptedClientHello { .. } => kind::ENCRYPTED_CLIENT_HELLO,
            Self::RenegotiationInfo => kind::RENEGOTIATION_INFO,
        })
    }
}

impl TlsSpec {
    /// Whether connections run over QUIC: the spec lists `quic_transport_parameters`.
    #[must_use]
    pub fn is_quic(&self) -> bool {
        self.extensions
            .contains(&Extension::QuicTransportParameters)
    }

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
            ("\"session_ticket\"", "\"session_tickets\""),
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
