//! TLS for twinr: a BoringSSL connector that sends the ClientHello a [`TlsSpec`] describes.

mod anchors;
mod check;
mod codepoint;
mod compress;
mod configure;
mod connector;
mod error;
pub(crate) mod ffi;
mod gap;
pub mod hello;
mod protocol;
mod roots;
mod spec;
mod stream;

pub use anchors::warm_anchors;
pub use codepoint::{CipherSuite, ExtensionType, NamedGroup, SignatureScheme, TrustAnchorId};
pub use connector::TlsConnector;
pub use error::{Error, Invalid};
pub use ffi::ErrorStack;
pub use gap::Gap;
pub use protocol::{Alpn, AlpsCodepoint, CertCompression, PskMode, TlsVersion};
pub use roots::{Roots, warm_roots};
pub use spec::{AlpsProtocol, Extension, ExtensionOrder, Padding, TlsSpec};
pub use stream::TlsStream;

#[cfg(test)]
pub(crate) mod testing;
