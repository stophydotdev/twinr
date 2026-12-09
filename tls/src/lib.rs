//! TLS for twinr: a BoringSSL connector that sends the ClientHello a [`TlsSpec`] describes.
//!
//! [`TlsConnector::new`] configures stock BoringSSL, generates one ClientHello in memory, parses
//! it with [`hello`] and compares it with the spec. It returns [`Error::Unsupported`] with every
//! [`Gap`] where the wire differs, so it never sends a ClientHello that silently differs.

mod check;
mod codepoint;
mod compress;
mod configure;
mod connector;
mod error;
pub mod ffi;
mod gap;
pub mod hello;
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
