use std::sync::Arc;
use std::{fmt, io};

use crate::quic::ConnectionError;

/// Why an HTTP/3 request or connection failed.
#[derive(Clone, Debug)]
pub enum Error {
    /// The UDP socket failed.
    Io(Arc<io::Error>),
    /// The QUIC connection ended.
    Connection(ConnectionError),
    /// The handshake did not finish in time.
    Timeout,
    /// The server broke HTTP/3, so we closed the connection with this code.
    Protocol {
        /// The HTTP/3 error code we sent, such as `0x0105` for `H3_FRAME_UNEXPECTED`.
        code: u64,
        /// What the server did.
        reason: &'static str,
    },
    /// The server reset the request stream with this HTTP/3 error code.
    Reset(u64),
    /// The request was not processed: the server sent GOAWAY, or the driver stopped. It is safe
    /// to retry on a new connection.
    Refused,
    /// The response broke HTTP/3's message rules.
    Malformed(&'static str),
    /// The response body grew past this many bytes, so we cancelled the stream.
    BodyTooLarge(usize),
    /// The server chose an ALPN protocol other than `h3`.
    NotH3,
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io(error) => write!(f, "UDP failed: {error}"),
            Self::Connection(error) => error.fmt(f),
            Self::Timeout => f.write_str("QUIC handshake timed out"),
            Self::Protocol { code, reason } => write!(f, "peer broke HTTP/3 ({code:#x}): {reason}"),
            Self::Reset(code) => write!(f, "peer reset the stream: {code:#x}"),
            Self::Refused => f.write_str("request not processed; safe to retry"),
            Self::Malformed(reason) => write!(f, "malformed response: {reason}"),
            Self::BodyTooLarge(limit) => write!(f, "response body larger than {limit} bytes"),
            Self::NotH3 => f.write_str("server did not choose h3"),
        }
    }
}

impl std::error::Error for Error {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Io(error) => Some(error.as_ref()),
            Self::Connection(error) => Some(error),
            Self::Timeout
            | Self::Protocol { .. }
            | Self::Reset(_)
            | Self::Refused
            | Self::Malformed(_)
            | Self::BodyTooLarge(_)
            | Self::NotH3 => None,
        }
    }
}

impl From<io::Error> for Error {
    fn from(error: io::Error) -> Self {
        Self::Io(Arc::new(error))
    }
}

/// RFC 9114 section 8.1 error codes.
pub(crate) mod code {
    pub(crate) const NO_ERROR: u64 = 0x0100;
    pub(crate) const GENERAL_PROTOCOL_ERROR: u64 = 0x0101;
    pub(crate) const STREAM_CREATION_ERROR: u64 = 0x0103;
    pub(crate) const CLOSED_CRITICAL_STREAM: u64 = 0x0104;
    pub(crate) const FRAME_UNEXPECTED: u64 = 0x0105;
    pub(crate) const FRAME_ERROR: u64 = 0x0106;
    pub(crate) const EXCESSIVE_LOAD: u64 = 0x0107;
    pub(crate) const ID_ERROR: u64 = 0x0108;
    pub(crate) const SETTINGS_ERROR: u64 = 0x0109;
    pub(crate) const MISSING_SETTINGS: u64 = 0x010a;
    pub(crate) const REQUEST_CANCELLED: u64 = 0x010c;
    pub(crate) const MESSAGE_ERROR: u64 = 0x010e;
    pub(crate) const QPACK_DECOMPRESSION_FAILED: u64 = 0x0200;
    pub(crate) const QPACK_ENCODER_STREAM_ERROR: u64 = 0x0201;
}
