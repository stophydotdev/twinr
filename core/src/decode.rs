//! Content decoding for the four codings Chrome advertises: gzip, deflate, br and zstd.

use std::io::Read;

use bytes::Bytes;
use flate2::read::{DeflateDecoder, MultiGzDecoder, ZlibDecoder};
use ruzstd::decoding::StreamingDecoder;
use ruzstd::decoding::errors::{FrameDecoderError, ReadFrameHeaderError};

use crate::error::Error;

const BROTLI_BUFFER: usize = 4096;

/// The largest zstd window decoded: 8 MiB, the most RFC 9659 lets an HTTP encoder use and,
/// inferred from Chromium's `ZstdSourceStream`, the most Chrome accepts. It bounds the memory one
/// frame header can ask for.
const ZSTD_MAX_WINDOW: u64 = 8 * 1024 * 1024;

/// A content coding Chrome decodes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Coding {
    Gzip,
    Deflate,
    Brotli,
    Zstd,
}

/// Undoes `content_encoding`, a comma-separated list of codings applied in order, last first.
/// No layer may decode to more than `limit` bytes.
///
/// When any listed coding is not one of the four, `identity` included, the body stays as it
/// arrived, as Chromium's `URLRequestHttpJob` passes it through untouched; empty list elements are
/// skipped. An empty body stays empty.
pub(crate) fn decode(body: Bytes, content_encoding: &str, limit: usize) -> Result<Bytes, Error> {
    let codings: Option<Vec<Coding>> = content_encoding
        .split(',')
        .map(str::trim)
        .filter(|coding| !coding.is_empty())
        .map(Coding::parse)
        .collect();
    let Some(codings) = codings else {
        return Ok(body);
    };
    if body.is_empty() {
        return Ok(body);
    }
    codings
        .iter()
        .rev()
        .try_fold(body, |layer, coding| coding.undo(&layer, limit))
}

impl Coding {
    fn parse(name: &str) -> Option<Self> {
        match name.to_ascii_lowercase().as_str() {
            "gzip" | "x-gzip" => Some(Self::Gzip),
            "deflate" => Some(Self::Deflate),
            "br" => Some(Self::Brotli),
            "zstd" => Some(Self::Zstd),
            _ => None,
        }
    }

    const fn name(self) -> &'static str {
        match self {
            Self::Gzip => "gzip",
            Self::Deflate => "deflate",
            Self::Brotli => "br",
            Self::Zstd => "zstd",
        }
    }

    fn undo(self, body: &[u8], limit: usize) -> Result<Bytes, Error> {
        match self {
            Self::Gzip => read(self, MultiGzDecoder::new(body), limit),
            Self::Deflate => inflate(body, limit),
            Self::Brotli => read(
                self,
                brotli_decompressor::Decompressor::new(body, BROTLI_BUFFER),
                limit,
            ),
            Self::Zstd => zstd(body, limit),
        }
    }
}

/// Reads `reader` to its end, failing once it yields more than `limit` bytes.
fn read(coding: Coding, reader: impl Read, limit: usize) -> Result<Bytes, Error> {
    let mut out = Vec::new();
    reader
        .take(past(limit))
        .read_to_end(&mut out)
        .map_err(|error| failed(coding, &error))?;
    within(out, limit).map(Bytes::from)
}

/// One byte past `limit`, so a read that reaches it proves the output is too large.
fn past(limit: usize) -> u64 {
    u64::try_from(limit).map_or(u64::MAX, |limit| limit.saturating_add(1))
}

fn within(out: Vec<u8>, limit: usize) -> Result<Vec<u8>, Error> {
    if out.len() > limit {
        return Err(Error::BodyTooLarge { limit });
    }
    Ok(out)
}

/// `deflate` is zlib-wrapped by the standard, but some servers send a raw stream; Chrome takes both.
fn inflate(body: &[u8], limit: usize) -> Result<Bytes, Error> {
    match read(Coding::Deflate, ZlibDecoder::new(body), limit) {
        Err(Error::Decode { .. }) => read(Coding::Deflate, DeflateDecoder::new(body), limit),
        decoded => decoded,
    }
}

/// A zstd body may hold several frames back to back, and skippable frames among them.
fn zstd(mut body: &[u8], limit: usize) -> Result<Bytes, Error> {
    let mut out = Vec::new();
    while !body.is_empty() {
        match StreamingDecoder::new_with_max_window_size(&mut body, ZSTD_MAX_WINDOW) {
            Ok(frame) => {
                let room = limit.saturating_sub(out.len());
                frame
                    .take(past(room))
                    .read_to_end(&mut out)
                    .map_err(|error| failed(Coding::Zstd, &error))?;
                out = within(out, limit)?;
            }
            Err(FrameDecoderError::ReadFrameHeaderError(ReadFrameHeaderError::SkipFrame {
                length,
                ..
            })) => {
                body = usize::try_from(length)
                    .ok()
                    .and_then(|length| body.get(length..))
                    .ok_or_else(|| failed(Coding::Zstd, &"a skippable frame runs past the body"))?;
            }
            Err(error) => return Err(failed(Coding::Zstd, &error)),
        }
    }
    Ok(out.into())
}

fn failed(coding: Coding, error: &dyn std::fmt::Display) -> Error {
    Error::Decode {
        coding: coding.name(),
        reason: error.to_string(),
    }
}

#[cfg(test)]
mod tests;
