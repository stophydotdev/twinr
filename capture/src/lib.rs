//! Records the TLS and HTTP/2 bytes a real browser sends, as golden data for twinr's personas.
//!
//! [`server::CaptureServer`] accepts a browser's connection and keeps the raw TLS records that
//! carry its ClientHello before rustls reads them. It completes the handshake with a self-signed
//! certificate, keeps every HTTP/2 byte up to the first request, and answers with a small page.
//! The result is a [`Capture`]: the raw bytes, views decoded from them, and JA3, JA4 and Akamai
//! fingerprints.
//!
//! The decoders are twinr's own: the ClientHello parser from `twinr-tls` ([`tls`] re-exports
//! it) and the frame and HPACK decoders from `twinr-h2`, so a golden test reads twinr's bytes
//! and a browser's the same way.

mod capture;
mod error;
pub mod fingerprint;
#[cfg(test)]
mod golden;
pub mod http2;
mod json;
pub mod server;
pub mod tls;

pub use capture::Capture;
pub use error::Error;
