//! TLS for twinr: a BoringSSL connector that sends the ClientHello a persona describes.
//!
//! A [`TlsSpec`] is the ClientHello as data. [`TlsConnector::new`] builds it with stock BoringSSL
//! through the safe `boring` API, or returns [`Error::Unsupported`] listing every [`Gap`] where the
//! wire would differ from the spec. It never sends a ClientHello that silently differs.

mod codepoint;
mod compress;
mod configure;
mod connector;
mod error;
mod gap;
mod protocol;
mod spec;

pub use codepoint::{CipherSuite, ExtensionType, NamedGroup, SignatureScheme, TrustAnchorId};
pub use connector::{Roots, TlsConnector, TlsStream, negotiated_alpn};
pub use error::{Error, Invalid};
pub use gap::Gap;
pub use protocol::{Alpn, AlpsCodepoint, CertCompression, PskMode, TlsVersion};
pub use spec::{Extension, ExtensionOrder, Padding, TlsSpec};

#[cfg(test)]
mod testing;
