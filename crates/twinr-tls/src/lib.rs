//! TLS for twinr: a BoringSSL connector that sends the ClientHello a [`TlsSpec`] describes.

mod anchors;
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
mod records;
mod resume;
mod roots;
mod spec;

pub use anchors::warm_anchors;
pub use codepoint::{CipherSuite, ExtensionType, NamedGroup, SignatureScheme, TrustAnchorId};
pub use connector::{TlsConnector, TlsStream, negotiated_alpn};
pub use error::{Error, Invalid};
pub use gap::Gap;
pub use protocol::{Alpn, AlpsCodepoint, CertCompression, PskMode, TlsVersion};
pub use records::RecordStream;
#[cfg(feature = "fuzzing")]
pub use records::fuzzing;
pub use resume::Tickets;
pub use roots::{Roots, warm_roots};
pub use spec::{AlpsProtocol, Extension, ExtensionOrder, Padding, TlsSpec};

#[cfg(test)]
mod testing;
