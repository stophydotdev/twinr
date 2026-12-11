//! HTTP/1.1 on one connection at a time: the request head in the persona's order and casing, and
//! a response parsed strictly enough that no framing ambiguity can smuggle a second response.

#[cfg_attr(
    not(test),
    expect(
        dead_code,
        reason = "sessions speak HTTP/1.1 once the pool holds its connections"
    )
)]
mod body;
#[cfg_attr(
    not(test),
    expect(
        dead_code,
        reason = "sessions speak HTTP/1.1 once the pool holds its connections"
    )
)]
mod conn;
#[cfg_attr(
    not(test),
    expect(
        dead_code,
        reason = "sessions send HTTP/1.1 once the pool holds its connections"
    )
)]
mod head;
#[cfg_attr(
    not(test),
    expect(
        dead_code,
        reason = "sessions speak HTTP/1.1 once the pool holds its connections"
    )
)]
mod parse;

use std::io;

pub(crate) use head::is_token;
#[cfg_attr(
    not(test),
    expect(
        unused_imports,
        reason = "sessions send HTTP/1.1 once the pool holds its connections"
    )
)]
pub(crate) use head::{encode, ordered, template};
/// Why an HTTP/1.1 exchange failed.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum Http1Error {
    /// The connection failed or closed before any byte of the response arrived, as a pooled
    /// connection the server closed while it sat idle does. The server may never have seen the
    /// request.
    #[error("connection lost before the response: {0}")]
    Lost(#[source] io::Error),
    /// The connection failed or closed partway through the response.
    #[error("connection failed mid-response: {0}")]
    Io(#[source] io::Error),
    /// The response broke HTTP/1.1 in a way twinr refuses rather than guess at; the text names
    /// the rule.
    #[error("malformed response: {0}")]
    Malformed(&'static str),
}
