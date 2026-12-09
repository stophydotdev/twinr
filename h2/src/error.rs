//! What can go wrong with a request or a connection.

use std::fmt;
use std::io;
use std::sync::Arc;

use crate::frame::{ErrorCode, FrameError};
use crate::hpack::HpackError;

/// Why a request or a connection failed. Cheap to clone, so one connection failure can reach
/// every stream on it.
#[derive(Clone, Debug)]
pub enum Error {
    /// The transport failed; the connection is gone.
    Io(Arc<io::Error>),
    /// The peer broke the protocol. We sent GOAWAY with this code and closed the connection.
    Protocol {
        /// The error code we sent.
        code: ErrorCode,
        /// What the peer did wrong.
        reason: &'static str,
    },
    /// The peer closed the connection with an error while this stream was in flight.
    GoAway(ErrorCode),
    /// The peer reset the stream.
    Reset(ErrorCode),
    /// The request was never processed: refused, beyond the peer's GOAWAY, or out of stream
    /// ids. It is safe to retry on a new connection.
    Refused,
    /// The peer broke HTTP/2 on this stream alone, such as a malformed response, so we reset
    /// the stream and the connection carries on.
    Malformed(&'static str),
    /// The request breaks HTTP/2's message rules and was not sent.
    InvalidRequest(&'static str),
    /// The connection ended before the stream did.
    Closed,
}

impl Error {
    pub(crate) fn io(error: io::Error) -> Self {
        Self::Io(Arc::new(error))
    }

    pub(crate) const fn protocol(code: ErrorCode, reason: &'static str) -> Self {
        Self::Protocol { code, reason }
    }
}

impl From<FrameError> for Error {
    fn from(error: FrameError) -> Self {
        Self::protocol(error.code, error.reason)
    }
}

impl From<HpackError> for Error {
    fn from(_: HpackError) -> Self {
        Self::protocol(ErrorCode::COMPRESSION_ERROR, "undecodable field block")
    }
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io(error) => write!(f, "connection failed: {error}"),
            Self::Protocol { code, reason } => write!(f, "peer broke HTTP/2 ({code}): {reason}"),
            Self::GoAway(code) => write!(f, "peer closed the connection: {code}"),
            Self::Reset(code) => write!(f, "peer reset the stream: {code}"),
            Self::Refused => f.write_str("request not processed; safe to retry"),
            Self::Malformed(reason) => write!(f, "malformed response: {reason}"),
            Self::InvalidRequest(reason) => write!(f, "invalid request: {reason}"),
            Self::Closed => f.write_str("connection closed before the stream ended"),
        }
    }
}

impl std::error::Error for Error {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Io(error) => Some(error.as_ref()),
            Self::Protocol { .. }
            | Self::GoAway(_)
            | Self::Reset(_)
            | Self::Refused
            | Self::Malformed(_)
            | Self::InvalidRequest(_)
            | Self::Closed => None,
        }
    }
}
