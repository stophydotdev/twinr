//! Records the TLS and HTTP/2 bytes a real browser sends, as golden data for twinr's personas.
//!
//! [`server::CaptureServer`] keeps a browser's raw ClientHello records and HTTP/2 bytes up to its
//! first request. [`Capture`] decodes them with twinr's own parsers from `twinr-tls` and
//! `twinr-h2`, so a golden test reads twinr's bytes and a browser's the same way.

mod capture;
pub mod fingerprint;
pub mod http2;
pub mod server;
pub mod tls;

use std::io;

pub use capture::Capture;
use twinr_h2::frame::FrameError;
use twinr_h2::hpack::HpackError;
use twinr_tls::hello::ParseError;

/// Why a capture step failed.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// The client's first bytes were not a ClientHello.
    #[error("ClientHello: {0}")]
    Hello(#[from] ParseError),
    /// A client frame broke RFC 9113.
    #[error("frame: {0}")]
    Frame(#[from] FrameError),
    /// A client header block broke RFC 7541.
    #[error("hpack: {0}")]
    Hpack(#[from] HpackError),
    /// The client's HTTP/2 broke a rule the capture enforces; the text names it.
    #[error("malformed: {0}")]
    Malformed(&'static str),
    /// A socket or file operation failed.
    #[error("i/o: {0}")]
    Io(#[from] io::Error),
    /// rustls rejected the configuration or the handshake.
    #[error("tls: {0}")]
    Tls(#[from] rustls::Error),
    /// Generating the self-signed certificate failed.
    #[error("certificate: {0}")]
    Certificate(#[from] rcgen::Error),
    /// Reading or writing capture JSON failed.
    #[error("json: {0}")]
    Json(#[from] serde_json::Error),
}
