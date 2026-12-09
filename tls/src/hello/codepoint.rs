//! TLS codepoints: GREASE detection, extension names, and how a view shows a codepoint.

use std::fmt;

use serde::{Deserialize, Serialize};

use self::kind::{
    ALPN, ALPS, ALPS_OLD, COMPRESS_CERTIFICATE, DELEGATED_CREDENTIALS, EC_POINT_FORMATS,
    ENCRYPTED_CLIENT_HELLO, KEY_SHARE, PADDING, PRE_SHARED_KEY, PSK_KEY_EXCHANGE_MODES,
    RECORD_SIZE_LIMIT, RENEGOTIATION_INFO, SERVER_NAME, SESSION_TICKET, SIGNATURE_ALGORITHMS,
    STATUS_REQUEST, SUPPORTED_GROUPS, SUPPORTED_VERSIONS, TRUST_ANCHORS,
};

/// Extension types the views decode.
pub mod kind {
    /// `server_name`.
    pub const SERVER_NAME: u16 = 0;
    /// `status_request`.
    pub const STATUS_REQUEST: u16 = 5;
    /// `supported_groups`.
    pub const SUPPORTED_GROUPS: u16 = 10;
    /// `ec_point_formats`.
    pub const EC_POINT_FORMATS: u16 = 11;
    /// `signature_algorithms`.
    pub const SIGNATURE_ALGORITHMS: u16 = 13;
    /// `application_layer_protocol_negotiation`.
    pub const ALPN: u16 = 16;
    /// `padding`.
    pub const PADDING: u16 = 21;
    /// `compress_certificate`.
    pub const COMPRESS_CERTIFICATE: u16 = 27;
    /// `record_size_limit`.
    pub const RECORD_SIZE_LIMIT: u16 = 28;
    /// `delegated_credentials`.
    pub const DELEGATED_CREDENTIALS: u16 = 34;
    /// `session_ticket`.
    pub const SESSION_TICKET: u16 = 35;
    /// `supported_versions`.
    pub const SUPPORTED_VERSIONS: u16 = 43;
    /// `psk_key_exchange_modes`.
    pub const PSK_KEY_EXCHANGE_MODES: u16 = 45;
    /// `key_share`.
    pub const KEY_SHARE: u16 = 51;
    /// `application_settings` at its first codepoint.
    pub const ALPS_OLD: u16 = 17_513;
    /// `application_settings` at the codepoint Chromium 156 sends.
    pub const ALPS: u16 = 17_613;
    /// `encrypted_client_hello`.
    pub const ENCRYPTED_CLIENT_HELLO: u16 = 65_037;
    /// `renegotiation_info`.
    pub const RENEGOTIATION_INFO: u16 = 65_281;
    /// `pre_shared_key`, which a client always sends last.
    pub const PRE_SHARED_KEY: u16 = 41;
    /// `trust_anchors`, at the codepoint BoringSSL uses for the draft.
    pub const TRUST_ANCHORS: u16 = 51_764;
}

const GREASE: &str = "GREASE";

/// Whether `value` is a GREASE codepoint (RFC 8701): two equal bytes of the form `0x?A`.
#[must_use]
pub const fn is_grease(value: u16) -> bool {
    let [high, low] = value.to_be_bytes();
    high == low && low & 0x0f == 0x0a
}

/// The name of extension type `kind`: its RFC or draft name, `"GREASE"`, or `"unknown"`.
///
/// 51764 (`0xca34`) is named `trust_anchors` after the codepoint BoringSSL uses for the draft TLS
/// Trust Anchor IDs extension.
#[must_use]
pub const fn extension_name(kind: u16) -> &'static str {
    if is_grease(kind) {
        return GREASE;
    }
    match kind {
        SERVER_NAME => "server_name",
        1 => "max_fragment_length",
        STATUS_REQUEST => "status_request",
        SUPPORTED_GROUPS => "supported_groups",
        EC_POINT_FORMATS => "ec_point_formats",
        SIGNATURE_ALGORITHMS => "signature_algorithms",
        ALPN => "application_layer_protocol_negotiation",
        18 => "signed_certificate_timestamp",
        PADDING => "padding",
        22 => "encrypt_then_mac",
        23 => "extended_master_secret",
        COMPRESS_CERTIFICATE => "compress_certificate",
        RECORD_SIZE_LIMIT => "record_size_limit",
        DELEGATED_CREDENTIALS => "delegated_credentials",
        SESSION_TICKET => "session_ticket",
        PRE_SHARED_KEY => "pre_shared_key",
        42 => "early_data",
        SUPPORTED_VERSIONS => "supported_versions",
        44 => "cookie",
        PSK_KEY_EXCHANGE_MODES => "psk_key_exchange_modes",
        49 => "post_handshake_auth",
        50 => "signature_algorithms_cert",
        KEY_SHARE => "key_share",
        57 => "quic_transport_parameters",
        ALPS_OLD => "application_settings_old",
        ALPS => "application_settings",
        TRUST_ANCHORS => "trust_anchors",
        ENCRYPTED_CLIENT_HELLO => "encrypted_client_hello",
        RENEGOTIATION_INFO => "renegotiation_info",
        _ => "unknown",
    }
}

/// A 16-bit codepoint as a view shows it: the number, or `"GREASE"` for a value RFC 8701 reserves.
///
/// Clients pick GREASE values at random per connection, so the view marks the position and the raw records keep the value.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(into = "Shown", try_from = "Shown")]
pub enum Codepoint {
    /// A GREASE value.
    Grease,
    /// Any other value.
    Value(u16),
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

#[derive(Serialize, Deserialize)]
#[serde(untagged)]
enum Shown {
    Value(u16),
    Marker(String),
}

impl From<Codepoint> for Shown {
    fn from(codepoint: Codepoint) -> Self {
        match codepoint {
            Codepoint::Grease => Self::Marker(GREASE.to_owned()),
            Codepoint::Value(value) => Self::Value(value),
        }
    }
}

impl TryFrom<Shown> for Codepoint {
    type Error = String;

    fn try_from(shown: Shown) -> Result<Self, String> {
        match shown {
            Shown::Value(value) => Ok(Self::Value(value)),
            Shown::Marker(marker) if marker == GREASE => Ok(Self::Grease),
            Shown::Marker(marker) => {
                Err(format!("expected a number or \"GREASE\", got {marker:?}"))
            }
        }
    }
}
