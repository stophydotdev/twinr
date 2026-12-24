//! HTTP/2 for twinr: frames, HPACK and a client connection whose every byte a persona controls.

/// Gives a validated newtype the `TryFrom<$raw>` serde loads it through, by its `new`, and the
/// `From` back to `$raw` it saves through, by `$into`.
macro_rules! validated {
    ($name:ty, $raw:ty, $message:literal, |$value:ident| $into:expr) => {
        impl TryFrom<$raw> for $name {
            type Error = &'static str;

            fn try_from(raw: $raw) -> Result<Self, Self::Error> {
                Self::new(raw).ok_or($message)
            }
        }

        impl From<$name> for $raw {
            fn from($value: $name) -> Self {
                $into
            }
        }
    };
}

mod client;
pub mod frame;
pub mod hpack;
mod spec;

use std::{fmt, io, sync::Arc};

use bytes::Bytes;

pub use client::{
    Body, Charge, Client, Driver, Request, Response, Tunnel, Upload, Uploading, connect, upload,
};
use frame::ErrorCode;
pub use spec::{
    Dependency, FieldName, H2Spec, HeadersPriority, HpackPolicy, Huffman, IndexLimit, Indexing,
    IndexingRule, NameReference, PseudoHeader, PseudoOrder, RuleScope, WindowUpdatePercent,
};

/// One header field: a lowercase name and a value, as raw bytes.
#[derive(Clone, PartialEq, Eq, Hash)]
pub struct Field {
    /// The name, lowercase on HTTP/2.
    pub name: Bytes,
    /// The value.
    pub value: Bytes,
}

impl Field {
    /// A field from anything that converts into [`Bytes`], such as `&'static str` or `String`.
    #[must_use]
    pub fn new(name: impl Into<Bytes>, value: impl Into<Bytes>) -> Self {
        Self {
            name: name.into(),
            value: value.into(),
        }
    }

    /// What RFC 7541 charges this field against a dynamic table: name, value and 32 bytes.
    #[must_use]
    pub fn size(&self) -> usize {
        self.name.len() + self.value.len() + 32
    }
}

impl fmt::Debug for Field {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let text = String::from_utf8_lossy;
        write!(f, "{}: {}", text(&self.name), text(&self.value))
    }
}

/// Why a request or a connection failed.
#[derive(Clone, Debug)]
#[non_exhaustive]
pub enum Error {
    /// The transport failed; the connection is gone.
    Io(Arc<io::Error>),
    /// The peer broke the protocol, so we sent GOAWAY with this code and closed the connection.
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
    /// The peer broke HTTP/2 on this stream alone, so we reset it and the connection goes on.
    Malformed(&'static str),
    /// The request breaks HTTP/2's message rules and was not sent.
    InvalidRequest(&'static str),
    /// The connection ended before the stream did.
    Closed,
    /// A buffered response body grew past this many bytes, so we reset its stream with CANCEL.
    BodyTooLarge(usize),
}

impl From<frame::FrameError> for Error {
    fn from(error: frame::FrameError) -> Self {
        Self::Protocol {
            code: error.code,
            reason: error.reason,
        }
    }
}

impl From<hpack::HpackError> for Error {
    fn from(_: hpack::HpackError) -> Self {
        Self::Protocol {
            code: ErrorCode::COMPRESSION_ERROR,
            reason: "undecodable field block",
        }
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
            Self::BodyTooLarge(limit) => write!(f, "response body larger than {limit} bytes"),
        }
    }
}

impl std::error::Error for Error {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        if let Self::Io(error) = self {
            Some(error.as_ref())
        } else {
            None
        }
    }
}

#[cfg(test)]
fn hex(text: &str) -> Vec<u8> {
    let digits: Vec<u8> = text.bytes().filter(u8::is_ascii_hexdigit).collect();
    let pairs = digits
        .chunks(2)
        .map(|pair| std::str::from_utf8(pair).unwrap());
    pairs
        .map(|pair| u8::from_str_radix(pair, 16).unwrap())
        .collect()
}
