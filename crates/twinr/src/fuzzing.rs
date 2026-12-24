//! Entry points for the fuzz targets in `fuzz/`, built only with the `fuzzing` feature. They
//! reach parsers a hostile server feeds, which the public API keeps behind a session.

use std::time::SystemTime;

use bytes::{Bytes, BytesMut};
use url::Url;

use crate::cookies::{Context, Jar};
use crate::response::EventParser;
use crate::websocket::fuzz_decoder;
use crate::{Cookie, Error, Field, Message, ServerEvent};

/// Undoes `content_encoding` on `body`, refusing any layer that decodes past `limit` bytes.
///
/// # Errors
///
/// When a layer is malformed or decodes past `limit`.
pub fn decode(body: Bytes, content_encoding: &str, limit: usize) -> Result<Bytes, Error> {
    crate::decode::decode(body, content_encoding, limit)
}

/// What a jar made of the `set-cookie` lines a response from `url` carried.
#[derive(Debug)]
pub struct Remembered {
    /// The `cookie` header a same-site navigation back to `url` would send.
    pub header: Option<String>,
    /// Every unexpired cookie the jar kept.
    pub cookies: Vec<Cookie>,
}

/// Feeds `set_cookie` lines from a response from `url` into an empty jar.
#[must_use]
pub fn remember(url: &Url, set_cookie: &[&[u8]]) -> Remembered {
    let now = SystemTime::now();
    let jar = Jar::default();
    let headers: Vec<Field> = set_cookie
        .iter()
        .map(|line| Field::new("set-cookie", Bytes::copy_from_slice(line)))
        .collect();
    jar.remember(url, &headers, now);
    let context = Context::SameSite;
    Remembered {
        header: jar.header(url, context, now),
        cookies: jar.export(),
    }
}

/// Imports `cookies` into an empty jar, as [`crate::Session::import_cookies`] does, and exports
/// what it kept.
///
/// # Errors
///
/// When a cookie breaks a rule the jar enforces.
pub fn import(cookies: Vec<Cookie>) -> Result<Vec<Cookie>, Error> {
    let jar = Jar::default();
    jar.import(cookies)?;
    Ok(jar.export())
}

/// Feeds `chunks` of a server's WebSocket bytes, one read each, to a decoder that agreed on
/// `extension`, and returns the messages it made and whether it refused what came next.
#[must_use]
pub fn websocket(extension: &str, limit: usize, chunks: &[&[u8]]) -> (Vec<Message>, bool) {
    let mut decoder = fuzz_decoder(extension, limit);
    let (mut unread, mut messages) = (BytesMut::new(), Vec::new());
    for chunk in chunks {
        unread.extend_from_slice(chunk);
        loop {
            match decoder.next(&mut unread) {
                Ok(Some(event)) => messages.extend(event.message()),
                Ok(None) => break,
                Err(_) => return (messages, true),
            }
        }
    }
    (messages, false)
}

/// Feeds `chunks` of a `text/event-stream` body, one read each, to a parser that takes no line and
/// no event's data past `limit` bytes, and returns the events it made and whether it refused what
/// came next.
#[must_use]
pub fn events(limit: usize, chunks: &[&[u8]]) -> (Vec<ServerEvent>, bool) {
    let (mut parser, mut events) = (EventParser::new(limit), Vec::new());
    for chunk in chunks {
        let mut unread = Bytes::copy_from_slice(chunk);
        loop {
            match parser.next(&mut unread) {
                Ok(Some(event)) => events.push(event),
                Ok(None) => break,
                Err(_) => return (events, true),
            }
        }
    }
    (events, false)
}
