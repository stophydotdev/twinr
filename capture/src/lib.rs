//! Records the TLS and HTTP/2 bytes a real browser sends, as golden data for twinr's personas.
//!
//! [`server::CaptureServer`] accepts a browser's connection and keeps the raw TLS records that carry its
//! ClientHello before rustls reads them. It completes the handshake with a self-signed certificate, records
//! every HTTP/2 frame up to the first request, and answers with a small page. The result is a [`Capture`]:
//! the raw ClientHello, a parsed view of it, JA3, JA4 and Akamai fingerprints, and the frames with each
//! header's HPACK encoding.
//!
//! The parsers are public so golden tests can read twinr's own bytes the same way:
//! [`tls::read_client_hello`], [`tls::ClientHello::parse`] and [`fingerprint::Fingerprints::new`].

mod capture;
mod error;
pub mod fingerprint;
#[cfg(test)]
mod golden;
pub mod hex;
pub mod http2;
mod json;
pub mod server;
pub mod tls;
mod wire;

pub use capture::Capture;
pub use error::Error;
