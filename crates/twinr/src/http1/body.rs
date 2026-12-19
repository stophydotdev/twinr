use std::{fmt, io};

use bytes::{Buf, Bytes, BytesMut};

use super::Http1Error;
use super::conn::Conn;
use super::head::is_token;
use super::parse::{Framing, MAX_HEAD, fields};

/// The longest chunk size line, extensions included, that is read.
const MAX_SIZE_LINE: usize = 4096;
const CRLF: &[u8] = b"\r\n";

/// Where a connection goes once its response is read and it may carry another request.
pub(crate) type Park = Box<dyn FnOnce(Conn) + Send>;

/// A response body still on its connection, read by the caller. Read to its end with the
/// connection kept alive, the connection is parked; dropped before, it closes.
pub(crate) struct Body {
    conn: Option<(Conn, Park)>,
    decoder: Decoder,
    keep_alive: bool,
    closed: bool,
}

impl fmt::Debug for Body {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Body")
            .field("open", &self.conn.is_some())
            .field("decoder", &self.decoder)
            .field("keep_alive", &self.keep_alive)
            .field("closed", &self.closed)
            .finish_non_exhaustive()
    }
}

impl Body {
    pub(super) fn new(conn: Conn, park: Park, framing: Framing, keep_alive: bool) -> Self {
        let mut body = Self {
            conn: Some((conn, park)),
            decoder: Decoder::new(framing),
            keep_alive,
            closed: false,
        };
        if matches!(body.decoder, Decoder::Done) {
            body.finish();
        }
        body
    }

    /// The bytes a `content-length` body still has to send, before any of it is read.
    pub(crate) const fn length_left(&self) -> Option<u64> {
        if let Decoder::Length(left) = self.decoder {
            Some(left)
        } else {
            None
        }
    }

    /// The next bytes of the body, `None` at its end.
    pub(crate) async fn chunk(&mut self) -> Option<Result<Bytes, Http1Error>> {
        let next = self.next().await;
        if next.is_err() {
            self.conn = None;
        }
        next.transpose()
    }

    async fn next(&mut self) -> Result<Option<Bytes>, Http1Error> {
        while let Some((conn, _)) = self.conn.as_mut() {
            match self.decoder.step(&mut conn.unread, self.closed)? {
                Step::Data(bytes) => return Ok(Some(bytes)),
                Step::Done => self.finish(),
                Step::More => self.closed = conn.read_more().await.map_err(Http1Error::Io)? == 0,
            }
        }
        Ok(None)
    }

    fn finish(&mut self) {
        let Some((conn, park)) = self.conn.take() else {
            return;
        };
        if self.keep_alive && !self.closed && conn.unread.is_empty() {
            park(conn);
        }
    }
}

/// Where a body stands between reads.
#[derive(Debug, PartialEq, Eq)]
pub(super) enum Decoder {
    /// Bytes left of a `content-length` body.
    Length(u64),
    /// Before a chunk size line.
    Size,
    /// Bytes left of a chunk.
    Data(u64),
    /// Before the CRLF that ends a chunk.
    DataEnd,
    /// Inside the trailers, with how many bytes they took so far.
    Trailers(usize),
    /// Until the server closes.
    Close,
    Done,
}

#[derive(Debug, PartialEq, Eq)]
pub(super) enum Step {
    Data(Bytes),
    More,
    Done,
}

impl Decoder {
    pub(super) const fn new(framing: Framing) -> Self {
        match framing {
            Framing::Empty | Framing::Length(0) => Self::Done,
            Framing::Length(length) => Self::Length(length),
            Framing::Chunked => Self::Size,
            Framing::Close => Self::Close,
        }
    }

    /// The next step with what `unread` holds; `closed` once the server closed the connection.
    pub(super) fn step(&mut self, unread: &mut BytesMut, closed: bool) -> Result<Step, Http1Error> {
        let mut progress = Progress::Again;
        while matches!(progress, Progress::Again) {
            progress = self.advance(unread, closed)?;
        }
        match progress {
            Progress::Step(step) => Ok(step),
            Progress::Stuck if closed => Err(Http1Error::Io(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "the body was cut short",
            ))),
            Progress::Stuck | Progress::Again => Ok(Step::More),
        }
    }

    fn advance(&mut self, unread: &mut BytesMut, closed: bool) -> Result<Progress, Http1Error> {
        Ok(match self {
            Self::Done => Progress::Step(Step::Done),
            Self::Close if !unread.is_empty() => {
                Progress::Step(Step::Data(unread.split().freeze()))
            }
            Self::Close if closed => {
                *self = Self::Done;
                Progress::Again
            }
            Self::Close => Progress::Stuck,
            Self::Length(_) | Self::Data(_) if unread.is_empty() => Progress::Stuck,
            Self::Length(_) | Self::Data(_) => self.take(unread),
            Self::DataEnd => self.data_end(unread)?,
            Self::Size | Self::Trailers(_) => self.line(unread)?,
        })
    }

    /// Takes what `unread` holds of a `content-length` body or a chunk.
    fn take(&mut self, unread: &mut BytesMut) -> Progress {
        let (Self::Length(left) | Self::Data(left)) = self else {
            return Progress::Stuck;
        };
        let taken = usize::try_from(*left).map_or(unread.len(), |left| left.min(unread.len()));
        *left -= u64::try_from(taken).unwrap_or(*left);
        let ended = *left == 0;
        if ended && matches!(self, Self::Data(_)) {
            *self = Self::DataEnd;
        } else if ended {
            *self = Self::Done;
        }
        Progress::Step(Step::Data(unread.split_to(taken).freeze()))
    }

    fn data_end(&mut self, unread: &mut BytesMut) -> Result<Progress, Http1Error> {
        let Some(end) = unread.get(..CRLF.len()) else {
            return Ok(Progress::Stuck);
        };
        if end != CRLF {
            return Err(Http1Error::Malformed("chunk data not followed by CRLF"));
        }
        unread.advance(CRLF.len());
        *self = Self::Size;
        Ok(Progress::Again)
    }

    fn line(&mut self, unread: &mut BytesMut) -> Result<Progress, Http1Error> {
        let Some(line) = line(unread, *self == Self::Size)? else {
            return Ok(Progress::Stuck);
        };
        *self = match *self {
            Self::Trailers(seen) => trailer(seen, &line)?,
            Self::Size => match chunk_size(&line)? {
                0 => Self::Trailers(0),
                size => Self::Data(size),
            },
            Self::Length(_) | Self::Data(_) | Self::DataEnd | Self::Close | Self::Done => {
                return Ok(Progress::Stuck);
            }
        };
        Ok(Progress::Again)
    }
}

/// What one move of the decoder did.
enum Progress {
    Step(Step),
    Again,
    Stuck,
}

/// The decoder after trailer line `line`, with `seen` trailer bytes before it: done at the empty
/// line, refused for a line no header could be.
fn trailer(seen: usize, line: &[u8]) -> Result<Decoder, Http1Error> {
    if line == CRLF {
        return Ok(Decoder::Done);
    }
    let seen = seen + line.len();
    if seen > MAX_HEAD {
        return Err(Http1Error::Malformed("trailers over 256 KiB"));
    }
    match fields(line).find_map(|(name, _)| name.err()) {
        Some(refused) => Err(refused),
        None => Ok(Decoder::Trailers(seen)),
    }
}

/// The next line of `unread`, its CRLF included, once it is whole.
fn line(unread: &mut BytesMut, size: bool) -> Result<Option<BytesMut>, Http1Error> {
    let Some(end) = unread.windows(CRLF.len()).position(|end| end == CRLF) else {
        let limit = if size { MAX_SIZE_LINE } else { MAX_HEAD };
        if unread.len() > limit {
            return Err(Http1Error::Malformed(
                "a chunk size or trailer line too long",
            ));
        }
        return Ok(None);
    };
    Ok(Some(unread.split_to(end + CRLF.len())))
}

/// A chunk size line's size: hex digits, then nothing or RFC 9112 extensions, which are skipped.
fn chunk_size(line: &[u8]) -> Result<u64, Http1Error> {
    let line = line.strip_suffix(CRLF).unwrap_or(line);
    let digits = line
        .iter()
        .take_while(|byte| byte.is_ascii_hexdigit())
        .count();
    let (hex, extensions) = line.split_at(digits);
    if hex.is_empty() || !is_chunk_ext(extensions) {
        return Err(Http1Error::Malformed("an invalid chunk size line"));
    }
    let hex = std::str::from_utf8(hex).unwrap_or_default();
    u64::from_str_radix(hex, 16).map_err(|_| Http1Error::Malformed("a chunk size over 64 bits"))
}

/// Whether `rest` is RFC 9112 `chunk-ext`: any number of `;name` or `;name=value`, with optional
/// spaces and tabs around `;` and `=`, where a name is a token and a value a token or a quoted
/// string.
fn is_chunk_ext(mut rest: &[u8]) -> bool {
    while let Some(after) = one_extension(rest) {
        rest = after;
    }
    rest.is_empty()
}

/// What follows the one extension at the start of `rest`, or `None` when none starts there.
fn one_extension(rest: &[u8]) -> Option<&[u8]> {
    let after = without_whitespace(rest).strip_prefix(b";")?;
    let (name, after) = token(without_whitespace(after));
    if name.is_empty() {
        return None;
    }
    match without_whitespace(after).strip_prefix(b"=") {
        Some(value) => past_value(without_whitespace(value)),
        None => Some(after),
    }
}

/// What follows a token or a quoted string at the start of `value`, or `None` when neither does.
fn past_value(value: &[u8]) -> Option<&[u8]> {
    let Some(mut quoted) = value.strip_prefix(b"\"") else {
        let (name, after) = token(value);
        return (!name.is_empty()).then_some(after);
    };
    loop {
        quoted = match quoted {
            [b'"', after @ ..] => return Some(after),
            [b'\\', escaped, after @ ..] if is_quotable(*escaped) => after,
            [byte, after @ ..] if is_quoted_text(*byte) => after,
            _ => return None,
        };
    }
}

/// Whether `byte` may stand unescaped in a quoted string: RFC 9110 `qdtext`.
const fn is_quoted_text(byte: u8) -> bool {
    matches!(byte, b'\t' | b' ' | 0x21 | 0x23..=0x5b | 0x5d..=0x7e | 0x80..)
}

/// Whether `byte` may follow a backslash in a quoted string: RFC 9110 `quoted-pair`.
const fn is_quotable(byte: u8) -> bool {
    matches!(byte, b'\t' | b' '..=0x7e | 0x80..)
}

fn token(bytes: &[u8]) -> (&[u8], &[u8]) {
    let length = bytes.iter().take_while(|&&byte| is_token(&[byte])).count();
    bytes.split_at(length)
}

fn without_whitespace(bytes: &[u8]) -> &[u8] {
    let blank = bytes
        .iter()
        .take_while(|byte| matches!(byte, b' ' | b'\t'))
        .count();
    bytes.get(blank..).unwrap_or_default()
}

#[cfg(test)]
mod tests;
