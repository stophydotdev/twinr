//! Everything that can go wrong building a session or sending a request.

use std::fmt;
use std::io;

/// Why a persona failed to load, a session failed to build, or a request failed.
#[derive(Debug)]
pub enum Error {
    /// The persona file is not persona JSON.
    PersonaJson(serde_json::Error),
    /// The persona contradicts itself.
    InvalidPersona(String),
    /// A locale is not a language tag such as `en-US` or `de`.
    InvalidLocale(String),
    /// Two settings contradict each other or the persona. twinr refuses rather than picking one.
    Conflict(String),
    /// The TLS connector could not be built, or a handshake failed.
    Tls(twinr_tls::Error),
    /// A URL did not parse, or has no host.
    InvalidUrl(String),
    /// Only `https` URLs: plain `http` needs HTTP/1.1, which twinr does not speak yet.
    UnsupportedScheme(String),
    /// The proxy URL is not an `http://` proxy twinr can use.
    InvalidProxy(String),
    /// The proxy answered `CONNECT` with this status code instead of 2xx. Only the code is kept:
    /// a proxy's reason phrase or body may echo the credentials sent to it.
    ProxyRefused(u16),
    /// The proxy closed or broke the `CONNECT` exchange before a tunnel opened.
    ProxyFailed(&'static str),
    /// Connecting failed.
    Io(io::Error),
    /// TCP, the proxy's `CONNECT` and the TLS handshake to `origin` took longer than the
    /// session's connect timeout.
    ConnectTimeout {
        /// The `host:port` being dialed.
        origin: String,
    },
    /// The request, its redirects and its body took longer than the session's timeout.
    Timeout,
    /// A response body, as it arrived or after a content coding, grew past the session's limit.
    BodyTooLarge {
        /// The limit in bytes.
        limit: usize,
    },
    /// The server chose HTTP/1.1, or no protocol, over ALPN. twinr speaks only HTTP/2 so far.
    Http1 {
        /// The `host:port` that chose it.
        origin: String,
    },
    /// The HTTP/2 connection or stream failed.
    H2(twinr_h2::Error),
    /// The server redirected more times than the session allows.
    TooManyRedirects(usize),
    /// A response body did not decode with the content coding it declared.
    Decode {
        /// The content coding, such as `gzip`.
        coding: &'static str,
        /// What the decoder reported.
        reason: String,
    },
    /// A request header twinr sets itself, or one HTTP/2 cannot carry.
    InvalidHeader(String),
    /// A cookie could not be imported.
    Cookie(String),
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::PersonaJson(error) => write!(f, "persona JSON: {error}"),
            Self::InvalidPersona(reason) => write!(f, "invalid persona: {reason}"),
            Self::InvalidLocale(tag) => write!(f, "not a language tag: {tag:?}"),
            Self::Conflict(reason) => write!(f, "contradictory settings: {reason}"),
            Self::Tls(error) => write!(f, "TLS: {error}"),
            Self::InvalidUrl(reason) => write!(f, "invalid URL: {reason}"),
            Self::UnsupportedScheme(url) => {
                write!(f, "only https URLs are supported so far: {url}")
            }
            Self::InvalidProxy(reason) => write!(f, "invalid proxy: {reason}"),
            Self::ProxyRefused(status) => write!(f, "proxy refused CONNECT with {status}"),
            Self::ProxyFailed(reason) => write!(f, "proxy broke CONNECT: {reason}"),
            Self::Io(error) => write!(f, "connection failed: {error}"),
            Self::ConnectTimeout { origin } => write!(f, "connecting to {origin} timed out"),
            Self::Timeout => f.write_str("request timed out"),
            Self::BodyTooLarge { limit } => write!(f, "body larger than {limit} bytes"),
            Self::Http1 { origin } => write!(
                f,
                "{origin} did not choose h2 over ALPN; twinr speaks only HTTP/2 so far"
            ),
            Self::H2(error) => write!(f, "HTTP/2: {error}"),
            Self::TooManyRedirects(max) => write!(f, "more than {max} redirects"),
            Self::Decode { coding, reason } => write!(f, "{coding} body did not decode: {reason}"),
            Self::InvalidHeader(reason) => write!(f, "invalid header: {reason}"),
            Self::Cookie(reason) => write!(f, "cookie not imported: {reason}"),
        }
    }
}

impl std::error::Error for Error {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::PersonaJson(error) => Some(error),
            Self::Tls(error) => Some(error),
            Self::Io(error) => Some(error),
            Self::H2(error) => Some(error),
            Self::InvalidPersona(_)
            | Self::InvalidLocale(_)
            | Self::Conflict(_)
            | Self::InvalidUrl(_)
            | Self::UnsupportedScheme(_)
            | Self::InvalidProxy(_)
            | Self::ProxyRefused(_)
            | Self::ProxyFailed(_)
            | Self::ConnectTimeout { .. }
            | Self::Timeout
            | Self::BodyTooLarge { .. }
            | Self::Http1 { .. }
            | Self::TooManyRedirects(_)
            | Self::Decode { .. }
            | Self::InvalidHeader(_)
            | Self::Cookie(_) => None,
        }
    }
}

impl From<io::Error> for Error {
    fn from(error: io::Error) -> Self {
        Self::Io(error)
    }
}
