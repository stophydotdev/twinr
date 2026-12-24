use std::{fmt, io};

use bytes::{Buf, Bytes, BytesMut};

use super::Http1Error;
use super::conn::Conn;
use super::parse::{Framing, MAX_HEAD, fields};
use extension::is_chunk_ext;

/// The longest chunk size line, extensions included, that is read.
pub(super) const MAX_SIZE_LINE: usize = 4096;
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

    /// Reads and drops the rest of a body that ends within `limit` bytes, so a kept-alive
    /// connection is parked; a longer body, or one that ends only when the server closes, is
    /// dropped with its connection.
    pub(crate) async fn drain(mut self, limit: usize) {
        let longer = (self.length_left())
            .is_some_and(|left| left > u64::try_from(limit).unwrap_or(u64::MAX));
        if longer || !self.keep_alive {
            return;
        }
        let mut left = limit;
        while let Ok(Some(bytes)) = self.next(left).await
            && !bytes.is_empty()
        {
            left -= bytes.len();
        }
    }

    /// The next bytes of the body, `None` at its end.
    pub(crate) async fn chunk(&mut self) -> Option<Result<Bytes, Http1Error>> {
        let next = self.next(usize::MAX).await;
        if next.is_err() {
            self.conn = None;
        }
        next.transpose()
    }

    /// The next bytes of the body, at most `max` of them, `None` at its end.
    async fn next(&mut self, max: usize) -> Result<Option<Bytes>, Http1Error> {
        while let Some((conn, _)) = self.conn.as_mut() {
            match self.decoder.step(&mut conn.unread, self.closed, max)? {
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
    /// Inside the trailers, with how many bytes the whole lines took so far and how much of the
    /// unread line was already searched for its end.
    Trailers {
        seen: usize,
        scanned: usize,
    },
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

    /// The next step with what `unread` holds, data of at most `max` bytes; `closed` once the
    /// server closed the connection.
    pub(super) fn step(
        &mut self,
        unread: &mut BytesMut,
        closed: bool,
        max: usize,
    ) -> Result<Step, Http1Error> {
        let mut progress = Progress::Again;
        while matches!(progress, Progress::Again) {
            progress = self.advance(unread, closed, max)?;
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

    fn advance(
        &mut self,
        unread: &mut BytesMut,
        closed: bool,
        max: usize,
    ) -> Result<Progress, Http1Error> {
        Ok(match self {
            Self::Done => Progress::Step(Step::Done),
            Self::Close if !unread.is_empty() => {
                let taken = unread.len().min(max);
                Progress::Step(Step::Data(unread.split_to(taken).freeze()))
            }
            Self::Close if closed => {
                *self = Self::Done;
                Progress::Again
            }
            Self::Close => Progress::Stuck,
            Self::Length(_) | Self::Data(_) if unread.is_empty() => Progress::Stuck,
            Self::Length(_) | Self::Data(_) => self.take(unread, max),
            Self::DataEnd => self.data_end(unread)?,
            Self::Size | Self::Trailers { .. } => self.line(unread)?,
        })
    }

    /// Takes what `unread` holds of a `content-length` body or a chunk, at most `max` bytes.
    fn take(&mut self, unread: &mut BytesMut, max: usize) -> Progress {
        let (Self::Length(left) | Self::Data(left)) = self else {
            return Progress::Stuck;
        };
        let held = unread.len().min(max);
        let taken = usize::try_from(*left).map_or(held, |left| left.min(held));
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
        let mut size_scanned = 0;
        let (limit, scanned) = match self {
            Self::Trailers { seen, scanned } => (MAX_HEAD.saturating_sub(*seen), scanned),
            Self::Length(_)
            | Self::Size
            | Self::Data(_)
            | Self::DataEnd
            | Self::Close
            | Self::Done => (MAX_SIZE_LINE, &mut size_scanned),
        };
        let Some(line) = line(unread, limit, scanned)? else {
            return Ok(Progress::Stuck);
        };
        *self = match *self {
            Self::Trailers { seen, .. } => trailer(seen, &line)?,
            Self::Size => match chunk_size(&line)? {
                0 => Self::Trailers {
                    seen: 0,
                    scanned: 0,
                },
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
        None => Ok(Decoder::Trailers { seen, scanned: 0 }),
    }
}

/// The next line of `unread`, its CRLF included, once it is whole and no longer than `limit`;
/// `scanned` is how far an earlier call searched for its end.
fn line(
    unread: &mut BytesMut,
    limit: usize,
    scanned: &mut usize,
) -> Result<Option<BytesMut>, Http1Error> {
    let from = scanned.saturating_sub(CRLF.len() - 1);
    let tail = unread.get(from..).unwrap_or_default();
    let found = tail.windows(CRLF.len()).position(|end| end == CRLF);
    *scanned = unread.len();
    let Some(end) = found.map(|at| from + at) else {
        if unread.len() > limit {
            return Err(Http1Error::Malformed(
                "a chunk size or trailer line too long",
            ));
        }
        return Ok(None);
    };
    *scanned = 0;
    if end + CRLF.len() > limit {
        return Err(Http1Error::Malformed(
            "a chunk size or trailer line too long",
        ));
    }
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

mod extension;

#[cfg(test)]
mod tests;
