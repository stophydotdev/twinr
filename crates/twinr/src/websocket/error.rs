use std::io;

/// Why a WebSocket did not open, or failed once open.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum WebSocketError {
    /// The server answered the handshake with this status rather than `101`, or
    /// `200` over HTTP/2. Browsers follow no
    /// redirect here.
    #[error("the server answered the handshake with {0}")]
    Refused(u16),
    /// The server's `101`, or `200` over HTTP/2, broke RFC 6455 or accepted something never offered; the text names it.
    #[error("invalid handshake response: {0}")]
    Handshake(&'static str),
    /// A page on `https` may open `ws://` only to a loopback host: browsers block mixed content.
    #[error("a page on https cannot open ws://")]
    MixedContent,
    /// A subprotocol is not a token, or is named twice.
    #[error("invalid subprotocol: {0:?}")]
    InvalidProtocol(String),
    /// The server broke the protocol, and was told so with close code 1002.
    #[error("the server broke the WebSocket protocol: {0}")]
    Protocol(&'static str),
    /// The server sent a message larger than the session's
    /// [`max_body_size`](crate::SessionBuilder::max_body_size), as sent or once decompressed.
    #[error("message larger than {limit} bytes")]
    TooLarge {
        /// The limit in bytes.
        limit: usize,
    },
    /// The connection failed or ended without a close frame, which a page sees as code 1006.
    #[error("connection lost: {0}")]
    Lost(#[source] io::Error),
    /// The server did not answer the close frame in time.
    #[error("the server did not finish the close handshake")]
    CloseTimeout,
    /// The socket has closed.
    #[error("the WebSocket is closed")]
    Closed,
    /// A page may close only with 1000 or 3000 to 4999, and a reason of at most 123 bytes.
    #[error("a page cannot close with code {0} and that reason")]
    InvalidClose(u16),
}
