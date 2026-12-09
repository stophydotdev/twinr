//! TLS for twinr: a BoringSSL connector that sends the ClientHello a persona describes.
//!
//! A [`TlsSpec`] is the ClientHello as data. [`TlsConnector::new`] builds it with stock BoringSSL
//! through the safe `boring` API, and `twinr-ffi` for ALPS and `trust_anchors`, generates one
//! ClientHello in memory and compares it with the spec, and returns [`Error::Unsupported`] listing
//! every [`Gap`] where the wire differs. It never sends a ClientHello that silently differs.
//! [`hello`] is the parser that comparison reads with.

mod check;
mod codepoint;
mod compress;
mod configure;
mod connector;
mod error;
mod gap;
pub mod hello;
mod per_connection;
mod probe;
mod protocol;
mod roots;
mod spec;

pub use codepoint::{CipherSuite, ExtensionType, NamedGroup, SignatureScheme, TrustAnchorId};
pub use connector::{TlsConnector, TlsStream, negotiated_alpn};
pub use error::{Error, Invalid};
pub use gap::Gap;
pub use protocol::{Alpn, AlpsCodepoint, CertCompression, PskMode, TlsVersion};
pub use roots::Roots;
pub use spec::{Extension, ExtensionOrder, Padding, TlsSpec};

#[cfg(test)]
mod testing;
