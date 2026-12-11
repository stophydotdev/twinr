use boring::ssl::SslVersion;
use serde::{Deserialize, Serialize};

/// A TLS protocol version.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum TlsVersion {
    /// TLS 1.0, which Safari still lists in `supported_versions`.
    #[serde(rename = "TLSv1.0")]
    Tls10,
    /// TLS 1.1.
    #[serde(rename = "TLSv1.1")]
    Tls11,
    /// TLS 1.2.
    #[serde(rename = "TLSv1.2")]
    Tls12,
    /// TLS 1.3.
    #[serde(rename = "TLSv1.3")]
    Tls13,
}

impl TlsVersion {
    pub(crate) fn boring(self) -> SslVersion {
        match self {
            Self::Tls10 => SslVersion::TLS1,
            Self::Tls11 => SslVersion::TLS1_1,
            Self::Tls12 => SslVersion::TLS1_2,
            Self::Tls13 => SslVersion::TLS1_3,
        }
    }

    /// The version's codepoint, such as `0x0304` for TLS 1.3.
    #[must_use]
    pub const fn wire(self) -> u16 {
        match self {
            Self::Tls10 => 0x0301,
            Self::Tls11 => 0x0302,
            Self::Tls12 => 0x0303,
            Self::Tls13 => 0x0304,
        }
    }
}

/// An ALPN protocol a browser offers.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum Alpn {
    /// HTTP/2.
    #[serde(rename = "h2")]
    H2,
    /// HTTP/1.1.
    #[serde(rename = "http/1.1")]
    Http11,
    /// HTTP/3, offered only over QUIC.
    #[serde(rename = "h3")]
    H3,
}

impl Alpn {
    /// The protocol ID on the wire.
    #[must_use]
    pub fn id(self) -> &'static [u8] {
        match self {
            Self::H2 => b"h2",
            Self::Http11 => b"http/1.1",
            Self::H3 => b"h3",
        }
    }
}

/// A certificate compression algorithm from RFC 8879.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum CertCompression {
    /// zlib, codepoint 1.
    Zlib,
    /// Brotli, codepoint 2.
    Brotli,
    /// Zstandard, codepoint 3.
    Zstd,
}

impl CertCompression {
    /// The algorithm's codepoint in `compress_certificate`.
    #[must_use]
    pub const fn wire(self) -> u16 {
        match self {
            Self::Zlib => 1,
            Self::Brotli => 2,
            Self::Zstd => 3,
        }
    }
}

/// A TLS 1.3 PSK key exchange mode.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PskMode {
    /// PSK-only key establishment, mode 0.
    PskKe,
    /// PSK with (EC)DHE key establishment, mode 1.
    PskDheKe,
}

impl PskMode {
    /// The mode's byte in `psk_key_exchange_modes`.
    #[must_use]
    pub const fn wire(self) -> u8 {
        match self {
            Self::PskKe => 0,
            Self::PskDheKe => 1,
        }
    }
}

/// Which codepoint the ALPS (`application_settings`) extension uses.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum AlpsCodepoint {
    /// 17513 (`0x4469`), the first draft codepoint.
    Old,
    /// 17613 (`0x44cd`), the codepoint Chromium 156 sends.
    New,
}
