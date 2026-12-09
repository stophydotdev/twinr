//! Why a connector could not be built or a handshake failed.

use std::fmt;

use boring::error::ErrorStack;

use crate::codepoint::{ExtensionType, SignatureScheme};
use crate::gap::Gap;
use crate::protocol::{Alpn, CertCompression};

/// A [`TlsSpec`](crate::TlsSpec) that contradicts itself.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Invalid {
    /// The extension is listed twice.
    DuplicateExtension(ExtensionType),
    /// The certificate compression algorithm is listed twice; BoringSSL registers each once.
    DuplicateCertCompression(CertCompression),
    /// The signature scheme is listed twice; BoringSSL refuses a list that repeats one.
    DuplicateSignatureScheme(SignatureScheme),
    /// `min_version` is newer than `max_version`.
    VersionRange,
    /// A key share group is missing from `supported_groups` or out of its order.
    KeyShareNotOffered,
    /// The ALPS protocol is missing from ALPN, which BoringSSL requires of every ALPS protocol.
    ApplicationSettingsNotOffered(Alpn),
    /// A trust anchor ID is over 255 bytes or the list over 65,535, too long to frame.
    TrustAnchorTooLong,
}

/// Everything that can go wrong building a [`TlsConnector`](crate::TlsConnector) or connecting.
#[derive(Debug)]
pub enum Error {
    /// The spec contradicts itself.
    Invalid(Invalid),
    /// Stock BoringSSL would send a different ClientHello than the spec, in each of these ways.
    Unsupported(Vec<Gap>),
    /// No root certificate to trust: a PEM bundle held none, or BoringSSL's default verify paths
    /// hold none.
    NoRoots,
    /// BoringSSL refused a setting.
    Tls(ErrorStack),
    /// The server's certificate failed verification, for this reason.
    Certificate(&'static str),
    /// The handshake failed for a reason other than the certificate.
    Handshake(String),
}

impl fmt::Display for Error {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Invalid(invalid) => write!(formatter, "invalid TLS spec: {invalid:?}"),
            Self::Unsupported(gaps) => {
                formatter.write_str("stock BoringSSL cannot send this ClientHello:")?;
                gaps.iter().try_for_each(|gap| write!(formatter, " {gap};"))
            }
            Self::NoRoots => formatter.write_str("no root certificate to trust"),
            Self::Tls(stack) => write!(formatter, "BoringSSL: {stack}"),
            Self::Certificate(reason) => write!(formatter, "certificate rejected: {reason}"),
            Self::Handshake(reason) => write!(formatter, "TLS handshake failed: {reason}"),
        }
    }
}

impl std::error::Error for Error {}

impl From<ErrorStack> for Error {
    fn from(stack: ErrorStack) -> Self {
        Self::Tls(stack)
    }
}

impl From<Invalid> for Error {
    fn from(invalid: Invalid) -> Self {
        Self::Invalid(invalid)
    }
}
