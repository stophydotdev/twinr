//! The error every capture step returns.

use std::{error, fmt, io};

use twinr_h2::frame::FrameError;
use twinr_h2::hpack::HpackError;
use twinr_tls::hello::ParseError;

/// Why a capture step failed.
#[derive(Debug)]
pub enum Error {
    /// The client's first bytes were not a ClientHello.
    Hello(ParseError),
    /// A client frame broke RFC 9113.
    Frame(FrameError),
    /// A client header block broke RFC 7541.
    Hpack(HpackError),
    /// The client's HTTP/2 broke a rule the capture enforces; the text names it.
    Malformed(&'static str),
    /// A socket or file operation failed.
    Io(io::Error),
    /// rustls rejected the configuration or the handshake.
    Tls(rustls::Error),
    /// Generating the self-signed certificate failed.
    Certificate(rcgen::Error),
    /// Reading or writing capture JSON failed.
    Json(serde_json::Error),
}

impl fmt::Display for Error {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Hello(error) => write!(formatter, "ClientHello: {error}"),
            Self::Frame(error) => write!(formatter, "frame: {error}"),
            Self::Hpack(error) => write!(formatter, "hpack: {error}"),
            Self::Malformed(rule) => write!(formatter, "malformed: {rule}"),
            Self::Io(error) => write!(formatter, "i/o: {error}"),
            Self::Tls(error) => write!(formatter, "tls: {error}"),
            Self::Certificate(error) => write!(formatter, "certificate: {error}"),
            Self::Json(error) => write!(formatter, "json: {error}"),
        }
    }
}

impl error::Error for Error {
    fn source(&self) -> Option<&(dyn error::Error + 'static)> {
        match self {
            Self::Malformed(_) => None,
            Self::Hello(error) => Some(error),
            Self::Frame(error) => Some(error),
            Self::Hpack(error) => Some(error),
            Self::Io(error) => Some(error),
            Self::Tls(error) => Some(error),
            Self::Certificate(error) => Some(error),
            Self::Json(error) => Some(error),
        }
    }
}

impl From<ParseError> for Error {
    fn from(error: ParseError) -> Self {
        Self::Hello(error)
    }
}

impl From<FrameError> for Error {
    fn from(error: FrameError) -> Self {
        Self::Frame(error)
    }
}

impl From<HpackError> for Error {
    fn from(error: HpackError) -> Self {
        Self::Hpack(error)
    }
}

impl From<io::Error> for Error {
    fn from(error: io::Error) -> Self {
        Self::Io(error)
    }
}

impl From<rustls::Error> for Error {
    fn from(error: rustls::Error) -> Self {
        Self::Tls(error)
    }
}

impl From<rcgen::Error> for Error {
    fn from(error: rcgen::Error) -> Self {
        Self::Certificate(error)
    }
}

impl From<serde_json::Error> for Error {
    fn from(error: serde_json::Error) -> Self {
        Self::Json(error)
    }
}
