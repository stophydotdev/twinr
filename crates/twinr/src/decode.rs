use std::io::Read;

use bytes::Bytes;
use flate2::read::{DeflateDecoder, MultiGzDecoder, ZlibDecoder};
use ruzstd::decoding::StreamingDecoder;
use ruzstd::decoding::errors::{FrameDecoderError, ReadFrameHeaderError};

use crate::error::Error;

const BROTLI_BUFFER: usize = 4096;

/// The most content codings one body may stack. Each layer's output is held while the next is
/// decoded, so a long stack such as `gzip, gzip, ...` would hold far more than the budget
/// charges; real servers send one.
const MAX_CODINGS: usize = 5;

/// The largest zstd window decoded: 8 MiB, the most RFC 9659 lets an HTTP encoder use and,
/// inferred from Chromium's `ZstdSourceStream`, the most Chrome accepts. It bounds the memory one
/// frame header can ask for.
const ZSTD_MAX_WINDOW: u64 = 8 * 1024 * 1024;

#[derive(Clone, Copy, Debug)]
enum Coding {
    Gzip,
    Deflate,
    Brotli,
    Zstd,
}

/// When any listed coding is not one of the four, `identity` included, the body stays as it
/// arrived, as Chromium's `URLRequestHttpJob` passes it through; empty list elements are skipped.
#[cfg(any(test, feature = "crawl", feature = "fuzzing"))]
pub(crate) fn decode(body: Bytes, content_encoding: &str, limit: usize) -> Result<Bytes, Error> {
    decode_charged(body, content_encoding, limit, &mut |_| Ok(()))
}

/// Undoes `content_encoding` as `decode` does, calling `charge` with each layer's output length so far before that output is
/// kept, so a caller can admit the decoded bytes as they are produced and stop the decoder.
pub(crate) fn decode_charged(
    body: Bytes,
    content_encoding: &str,
    limit: usize,
    charge: Charge<'_>,
) -> Result<Bytes, Error> {
    if content_encoding.is_empty() || body.is_empty() {
        return Ok(body);
    }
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
    match codings {
        Some(codings) if codings.len() > MAX_CODINGS => Err(Error::Decode {
            coding: "content-encoding",
            reason: format!("{} codings, more than {MAX_CODINGS}", codings.len()),
        }),
        Some(codings) => {
            let undo = |layer: Bytes, coding: &Coding| coding.undo(&layer, limit, &mut *charge);
            codings.iter().rev().try_fold(body, undo)
        }
        None => Ok(body),
    }
}

impl Coding {
    fn undo(self, body: &[u8], limit: usize, charge: Charge<'_>) -> Result<Bytes, Error> {
        match self {
            Self::Gzip => read("gzip", MultiGzDecoder::new(body), limit, charge),
            Self::Deflate => match read("deflate", ZlibDecoder::new(body), limit, &mut *charge) {
                Err(Error::Decode { .. }) => {
                    read("deflate", DeflateDecoder::new(body), limit, charge)
                }
                decoded => decoded,
            },
            Self::Brotli => {
                let reader = brotli_decompressor::Decompressor::new(body, BROTLI_BUFFER);
                read("br", reader, limit, charge)
            }
            Self::Zstd => zstd(body, limit, charge),
        }
    }
}

/// The most a decoder produces between two charges.
const CHARGE_STEP: usize = 64 * 1024;

/// Called with a decoder's output length so far; an error stops the decoder with it.
pub(crate) type Charge<'a> = &'a mut dyn FnMut(usize) -> Result<(), Error>;

/// A decoder's output, passed through `charge` before it is kept: `held` bytes came before.
struct Charging<'a, R> {
    reader: R,
    held: usize,
    limit: usize,
    charge: Charge<'a>,
    refused: Option<Error>,
}

impl<R: Read> Read for Charging<'_, R> {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        let step = buf.len().min(CHARGE_STEP);
        let read = self.reader.read(buf.get_mut(..step).unwrap_or_default())?;
        self.held += read;
        if self.held > self.limit {
            return Ok(read);
        }
        if let Err(refused) = (self.charge)(self.held) {
            self.refused = Some(refused);
            return Err(std::io::Error::other(
                "the body budget refused the decoded bytes",
            ));
        }
        Ok(read)
    }
}

/// Reads `reader` onto `out`, at most `limit` bytes in all, charging each read first.
fn charged(
    coding: &'static str,
    reader: impl Read,
    (limit, charge): (usize, Charge<'_>),
    out: &mut Vec<u8>,
) -> Result<(), Error> {
    let held = out.len();
    let room = limit.saturating_sub(held);
    let mut charging = Charging {
        reader: reader.take(past(room)),
        held,
        limit,
        charge,
        refused: None,
    };
    let read = charging.read_to_end(out);
    if let Some(refused) = charging.refused {
        return Err(refused);
    }
    read.map_err(|error| failed(coding, &error))?;
    Ok(())
}

fn read(
    coding: &'static str,
    reader: impl Read,
    limit: usize,
    charge: Charge<'_>,
) -> Result<Bytes, Error> {
    let mut out = Vec::new();
    charged(coding, reader, (limit, charge), &mut out)?;
    within(out, limit).map(Bytes::from)
}

fn past(limit: usize) -> u64 {
    u64::try_from(limit).map_or(u64::MAX, |limit| limit.saturating_add(1))
}

fn within(out: Vec<u8>, limit: usize) -> Result<Vec<u8>, Error> {
    if out.len() > limit {
        return Err(Error::BodyTooLarge { limit });
    }
    Ok(out)
}

/// A zstd body may hold several frames back to back, and skippable frames among them.
fn zstd(mut body: &[u8], limit: usize, charge: Charge<'_>) -> Result<Bytes, Error> {
    let mut out = Vec::new();
    while !body.is_empty() {
        match StreamingDecoder::new_with_max_window_size(&mut body, ZSTD_MAX_WINDOW) {
            Ok(frame) => {
                charged("zstd", frame, (limit, &mut *charge), &mut out)?;
                out = within(out, limit)?;
            }
            Err(FrameDecoderError::ReadFrameHeaderError(ReadFrameHeaderError::SkipFrame {
                length,
                ..
            })) => {
                body = usize::try_from(length)
                    .ok()
                    .and_then(|length| body.get(length..))
                    .ok_or_else(|| failed("zstd", &"a skippable frame runs past the body"))?;
            }
            Err(error) => return Err(failed("zstd", &error)),
        }
    }
    Ok(out.into())
}

fn failed(coding: &'static str, error: &dyn std::fmt::Display) -> Error {
    Error::Decode {
        coding,
        reason: error.to_string(),
    }
}

#[cfg(test)]
mod properties;
#[cfg(test)]
mod tests;
