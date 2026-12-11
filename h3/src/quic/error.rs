use std::fmt;
use std::sync::Arc;

/// Why a QUIC connection ended.
#[derive(Clone, Debug)]
pub enum ConnectionError {
    /// The TLS handshake failed: the certificate, or the server's messages.
    Tls(Arc<twinr_tls::Error>),
    /// The peer broke QUIC, so we closed the connection with this transport error code.
    Protocol {
        /// The code we sent, such as `0x0a` for `PROTOCOL_VIOLATION`.
        code: u64,
        /// What the peer did.
        reason: &'static str,
    },
    /// The peer closed the connection.
    PeerClosed {
        /// Its error code.
        code: u64,
        /// Whether the code is the application's (HTTP/3's) rather than QUIC's.
        application: bool,
        /// Its reason phrase.
        reason: String,
    },
    /// Nothing arrived for the idle timeout, or the handshake never finished.
    IdleTimeout,
    /// The server does not speak QUIC version 1.
    VersionNegotiation,
    /// We closed the connection.
    Closed,
}

impl fmt::Display for ConnectionError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Tls(error) => write!(f, "QUIC TLS failed: {error}"),
            Self::Protocol { code, reason } => write!(f, "peer broke QUIC ({code:#x}): {reason}"),
            Self::PeerClosed {
                code,
                application: true,
                reason,
            } => write!(f, "peer closed the connection (HTTP/3 {code:#x}): {reason}"),
            Self::PeerClosed { code, reason, .. } => {
                write!(f, "peer closed the connection (QUIC {code:#x}): {reason}")
            }
            Self::IdleTimeout => f.write_str("QUIC connection timed out"),
            Self::VersionNegotiation => f.write_str("server does not speak QUIC version 1"),
            Self::Closed => f.write_str("QUIC connection closed"),
        }
    }
}

impl std::error::Error for ConnectionError {}

/// RFC 9000 section 20.1 transport error codes.
pub(crate) mod code {
    pub(crate) const INTERNAL_ERROR: u64 = 0x01;
    pub(crate) const FLOW_CONTROL_ERROR: u64 = 0x03;
    pub(crate) const STREAM_LIMIT_ERROR: u64 = 0x04;
    pub(crate) const STREAM_STATE_ERROR: u64 = 0x05;
    pub(crate) const FINAL_SIZE_ERROR: u64 = 0x06;
    pub(crate) const FRAME_ENCODING_ERROR: u64 = 0x07;
    pub(crate) const TRANSPORT_PARAMETER_ERROR: u64 = 0x08;
    pub(crate) const PROTOCOL_VIOLATION: u64 = 0x0a;
    pub(crate) const CRYPTO_BUFFER_EXCEEDED: u64 = 0x0d;
    pub(crate) const APPLICATION_ERROR: u64 = 0x0c;
    pub(crate) const CRYPTO_ERROR: u64 = 0x100;
}
