use std::fmt;

use serde::{Deserialize, Deserializer, Serialize, Serializer, de};

const GREASE: &str = "GREASE";

macro_rules! extension_names {
    ($($constant:ident = $kind:literal => $name:literal,)*) => {
        /// Extension types by their RFC or draft name.
        pub mod kind {
            $(
                #[doc = concat!("`", $name, "`.")]
                pub const $constant: u16 = $kind;
            )*
        }

        /// The name of extension type `kind`: its RFC or draft name, `"GREASE"`, or `"unknown"`.
        #[must_use]
        pub const fn extension_name(kind: u16) -> &'static str {
            if is_grease(kind) {
                return GREASE;
            }
            match kind {
                $(kind::$constant => $name,)*
                _ => "unknown",
            }
        }
    };
}

extension_names! {
    SERVER_NAME = 0 => "server_name",
    MAX_FRAGMENT_LENGTH = 1 => "max_fragment_length",
    STATUS_REQUEST = 5 => "status_request",
    SUPPORTED_GROUPS = 10 => "supported_groups",
    EC_POINT_FORMATS = 11 => "ec_point_formats",
    SIGNATURE_ALGORITHMS = 13 => "signature_algorithms",
    ALPN = 16 => "application_layer_protocol_negotiation",
    SIGNED_CERTIFICATE_TIMESTAMP = 18 => "signed_certificate_timestamp",
    PADDING = 21 => "padding",
    ENCRYPT_THEN_MAC = 22 => "encrypt_then_mac",
    EXTENDED_MASTER_SECRET = 23 => "extended_master_secret",
    COMPRESS_CERTIFICATE = 27 => "compress_certificate",
    RECORD_SIZE_LIMIT = 28 => "record_size_limit",
    DELEGATED_CREDENTIALS = 34 => "delegated_credentials",
    SESSION_TICKET = 35 => "session_ticket",
    PRE_SHARED_KEY = 41 => "pre_shared_key",
    EARLY_DATA = 42 => "early_data",
    SUPPORTED_VERSIONS = 43 => "supported_versions",
    COOKIE = 44 => "cookie",
    PSK_KEY_EXCHANGE_MODES = 45 => "psk_key_exchange_modes",
    POST_HANDSHAKE_AUTH = 49 => "post_handshake_auth",
    SIGNATURE_ALGORITHMS_CERT = 50 => "signature_algorithms_cert",
    KEY_SHARE = 51 => "key_share",
    QUIC_TRANSPORT_PARAMETERS = 57 => "quic_transport_parameters",
    ALPS_OLD = 17_513 => "application_settings_old",
    ALPS = 17_613 => "application_settings",
    TRUST_ANCHORS = 51_764 => "trust_anchors",
    ENCRYPTED_CLIENT_HELLO = 65_037 => "encrypted_client_hello",
    RENEGOTIATION_INFO = 65_281 => "renegotiation_info",
}

/// Whether `value` is a GREASE codepoint (RFC 8701): two equal bytes of the form `0x?A`.
#[must_use]
pub const fn is_grease(value: u16) -> bool {
    let [high, low] = value.to_be_bytes();
    high == low && low & 0x0f == 0x0a
}

/// A 16-bit codepoint as a view shows it: the number, or `"GREASE"` for a value RFC 8701
/// reserves, which clients pick at random per connection.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(untagged)]
pub enum Codepoint {
    /// A GREASE value.
    #[serde(serialize_with = "write_grease", deserialize_with = "read_grease")]
    Grease,
    /// Any other value.
    Value(u16),
}

fn write_grease<S: Serializer>(serializer: S) -> Result<S::Ok, S::Error> {
    serializer.serialize_str(GREASE)
}

fn read_grease<'de, D: Deserializer<'de>>(deserializer: D) -> Result<(), D::Error> {
    let marker = String::deserialize(deserializer)?;
    if marker == GREASE {
        Ok(())
    } else {
        Err(de::Error::custom(format!(
            "expected a number or \"GREASE\", got {marker:?}"
        )))
    }
}

impl fmt::Display for Codepoint {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Grease => formatter.write_str(GREASE),
            Self::Value(value) => write!(formatter, "{value:#06x}"),
        }
    }
}

impl From<u16> for Codepoint {
    fn from(value: u16) -> Self {
        if is_grease(value) {
            Self::Grease
        } else {
            Self::Value(value)
        }
    }
}
