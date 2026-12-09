//! The error every capture step returns.

use std::{error, fmt, io};

/// Why a capture step failed.
#[derive(Debug)]
pub enum Error {
    /// The bytes ended inside a field.
    Truncated,
    /// The bytes break the wire format; the text names the broken rule.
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
            Self::Truncated => formatter.write_str("the bytes ended inside a field"),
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
            Self::Truncated | Self::Malformed(_) => None,
            Self::Io(error) => Some(error),
            Self::Tls(error) => Some(error),
            Self::Certificate(error) => Some(error),
            Self::Json(error) => Some(error),
        }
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
