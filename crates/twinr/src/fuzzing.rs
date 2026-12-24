//! Entry points for the fuzz targets in `fuzz/`, built only with the `fuzzing` feature. They
//! reach parsers a hostile server feeds, which the public API keeps behind a session.

use std::time::SystemTime;

use bytes::{Bytes, BytesMut};
use url::Url;

use crate::cookies::{Context, Jar};
use crate::decode::{Piece, Pieces, codings};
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

/// Undoes `content_encoding` on a body that arrives in `chunks`, as a streamed response does,
/// asking the decoder for what it holds back after each chunk marked `true`. Returns what decoded
/// before the body ended or failed, and whether it failed, which passing `limit` bytes does too.
#[must_use]
pub fn decode_streamed(
    chunks: &[(&[u8], bool)],
    content_encoding: &str,
    limit: usize,
) -> (Vec<u8>, bool) {
    let mut decoded = Vec::new();
    let pieces = codings(content_encoding).map(|codings| Pieces::new(&codings, limit));
    let Ok(Some(mut pieces)) = pieces else {
        return (decoded, true);
    };
    for (chunk, flush) in chunks {
        pieces.feed(Bytes::copy_from_slice(chunk));
        match drain(&mut pieces, *flush, (&mut decoded, limit)) {
            Drained::Starved => {}
            Drained::Ended => return (decoded, false),
            Drained::Failed => return (decoded, true),
        }
    }
    pieces.end();
    let ended = drain(&mut pieces, false, (&mut decoded, limit));
    (decoded, !matches!(ended, Drained::Ended))
}

enum Drained {
    Starved,
    Ended,
    Failed,
}

fn drain(pieces: &mut Pieces, flush: bool, (out, limit): (&mut Vec<u8>, usize)) -> Drained {
    loop {
        match pieces.next() {
            Ok(Piece::Decoded(decoded)) if decoded.len() <= limit - out.len() => {
                out.extend_from_slice(&decoded);
            }
            Ok(Piece::Starved) if flush && pieces.holds_back() => pieces.flush(),
            Ok(Piece::Starved) => return Drained::Starved,
            Ok(Piece::End) => return Drained::Ended,
            Ok(Piece::Decoded(_)) | Err(_) => return Drained::Failed,
        }
    }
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
    jar.remember((url, &headers), (None, false), now);
    let context = Context::SameSite;
    Remembered {
        header: jar.header(url, (context, None), now),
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
