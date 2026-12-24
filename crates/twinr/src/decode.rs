use std::io::{self, Cursor, Read};
use std::sync::Arc;
use std::sync::atomic::AtomicBool;

use bytes::Bytes;

use crate::error::Error;
use layers::layers;
pub(crate) use pieces::{Piece, Pieces};

/// The most content codings one body may stack; real servers send one.
const MAX_CODINGS: usize = 5;

/// The most a decoder produces between two charges.
const CHARGE_STEP: usize = 64 * 1024;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Coding {
    Gzip,
    Deflate,
    Brotli,
    Zstd,
}

/// The codings `content_encoding` lists, in the order they were applied: none when any is not
/// one of the four, `identity` included, so the body stays as it arrived, as Chromium's
/// `URLRequestHttpJob` passes it through; empty list elements are skipped.
pub(crate) fn codings(content_encoding: &str) -> Result<Vec<Coding>, Error> {
    let codings: Option<Vec<Coding>> = content_encoding
        .split(',')
        .map(str::trim)
        .filter(|coding| !coding.is_empty())
        .map(|coding| match coding.to_ascii_lowercase().as_str() {
            "gzip" | "x-gzip" => Some(Coding::Gzip),
            "deflate" => Some(Coding::Deflate),
            "br" => Some(Coding::Brotli),
            "zstd" => Some(Coding::Zstd),
            _ => None,
        })
        .collect();
    let codings = codings.unwrap_or_default();
    if codings.len() > MAX_CODINGS {
        return Err(Error::Decode {
            coding: "content-encoding",
            reason: format!("{} codings, more than {MAX_CODINGS}", codings.len()),
        });
    }
    Ok(codings)
}

/// Undoes `content_encoding`, refusing any layer that decodes past `limit` bytes.
#[cfg(any(test, feature = "crawl", feature = "fuzzing"))]
pub(crate) fn decode(body: Bytes, content_encoding: &str, limit: usize) -> Result<Bytes, Error> {
    decode_charged(body, content_encoding, limit, &mut |_| Ok(()))
}

/// Undoes `content_encoding` as `decode` does, calling `charge` with the output's length so far
/// before that output is kept, so a caller can admit the decoded bytes as they are produced and
/// stop the decoder. The layers run together, so only the last one's output is held.
pub(crate) fn decode_charged(
    body: Bytes,
    content_encoding: &str,
    limit: usize,
    charge: Charge<'_>,
) -> Result<Bytes, Error> {
    if content_encoding.is_empty() || body.is_empty() {
        return Ok(body);
    }
    let codings = codings(content_encoding)?;
    let whole = Arc::new(AtomicBool::new(false));
    let Some(reader) = layers(&codings, Cursor::new(body.clone()), (limit, &whole)) else {
        return Ok(body);
    };
    let mut out = Vec::new();
    let mut charging = Charging {
        reader,
        held: 0,
        limit,
        charge,
    };
    let read = charging.read_to_end(&mut out);
    read.map_err(refused)?;
    Ok(out.into())
}

/// Called with a decoder's output length so far; an error stops the decoder with it.
pub(crate) type Charge<'a> = &'a mut dyn FnMut(usize) -> Result<(), Error>;

/// A decoder's output, at most `limit` bytes of it, passed through `charge` before it is kept.
struct Charging<'a, R> {
    reader: R,
    held: usize,
    limit: usize,
    charge: Charge<'a>,
}

impl<R: Read> Read for Charging<'_, R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let step = buf.len().min(CHARGE_STEP);
        let read = self.reader.read(buf.get_mut(..step).unwrap_or_default())?;
        self.held += read;
        if self.held > self.limit {
            let limit = self.limit;
            return Err(io::Error::other(Error::BodyTooLarge { limit }));
        }
        (self.charge)(self.held).map_err(io::Error::other)?;
        Ok(read)
    }
}

/// The error a decoder's `error` carries.
fn refused(error: io::Error) -> Error {
    error.downcast().unwrap_or_else(Error::Io)
}

mod layers;
mod pieces;
#[cfg(test)]
mod properties;
#[cfg(test)]
mod tests;
mod zstd;
