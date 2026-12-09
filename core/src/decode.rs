//! Content decoding for the four codings Chrome advertises: gzip, deflate, br and zstd.

use std::io::Read;

use bytes::Bytes;
use flate2::read::{DeflateDecoder, MultiGzDecoder, ZlibDecoder};
use ruzstd::decoding::StreamingDecoder;

use crate::error::Error;

const BROTLI_BUFFER: usize = 4096;

/// Undoes `content_encoding`, a comma-separated list of codings applied in order, last first.
///
/// `identity` is skipped. An unknown coding leaves the body as it arrived, as Chrome does, since the
/// codings beneath it cannot be reached. An empty body stays empty.
pub(crate) fn decode(body: Bytes, content_encoding: &str) -> Result<Bytes, Error> {
    let codings: Vec<String> = content_encoding
        .split(',')
        .map(|coding| coding.trim().to_ascii_lowercase())
        .filter(|coding| !coding.is_empty() && coding != "identity")
        .collect();
    if body.is_empty() {
        return Ok(body);
    }
    let mut decoded = body.clone();
    for coding in codings.iter().rev() {
        decoded = match coding.as_str() {
            "gzip" | "x-gzip" => read("gzip", MultiGzDecoder::new(&decoded[..]))?,
            "deflate" => inflate(&decoded)?,
            "br" => read(
                "br",
                brotli_decompressor::Decompressor::new(&decoded[..], BROTLI_BUFFER),
            )?,
            "zstd" => zstd(&decoded)?,
            _ => return Ok(body),
        };
    }
    Ok(decoded)
}

fn read(coding: &'static str, mut reader: impl Read) -> Result<Bytes, Error> {
    let mut out = Vec::new();
    reader
        .read_to_end(&mut out)
        .map_err(|error| failed(coding, &error))?;
    Ok(out.into())
}

/// `deflate` is zlib-wrapped by the standard, but some servers send a raw stream; Chrome takes both.
fn inflate(body: &[u8]) -> Result<Bytes, Error> {
    read("deflate", ZlibDecoder::new(body)).or_else(|_| read("deflate", DeflateDecoder::new(body)))
}

/// A zstd body may hold several frames back to back.
fn zstd(mut body: &[u8]) -> Result<Bytes, Error> {
    let mut out = Vec::new();
    while !body.is_empty() {
        let mut frame = StreamingDecoder::new(&mut body).map_err(|error| failed("zstd", &error))?;
        frame
            .read_to_end(&mut out)
            .map_err(|error| failed("zstd", &error))?;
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
mod tests {
    use bytes::Bytes;

    use super::decode;
    use crate::Error;
    use crate::tests::{PAGE, encoded};

    #[test]
    fn every_advertised_coding_decodes() {
        for coding in ["gzip", "deflate", "br", "zstd", "identity"] {
            let body = Bytes::from(encoded(coding));
            assert_eq!(decode(body, coding).unwrap(), PAGE, "{coding}");
        }
        let raw = Bytes::from(encoded("raw-deflate"));
        assert_eq!(decode(raw, "deflate").unwrap(), PAGE);
    }

    #[test]
    fn stacked_codings_decode_last_first_and_unknown_ones_pass_through() {
        let gzip_then_zstd = Bytes::from(ruzstd::encoding::compress_to_vec(
            &encoded("gzip")[..],
            ruzstd::encoding::CompressionLevel::Fastest,
        ));
        assert_eq!(decode(gzip_then_zstd, "gzip, zstd").unwrap(), PAGE);
        let unknown = Bytes::from(encoded("gzip"));
        assert_eq!(decode(unknown.clone(), "gzip, sdch").unwrap(), unknown);
        assert!(matches!(
            decode(Bytes::from_static(b"not gzip"), "gzip"),
            Err(Error::Decode { coding: "gzip", .. })
        ));
    }

    #[test]
    fn two_zstd_frames_decode_back_to_back() {
        let frame = encoded("zstd");
        let body = Bytes::from([frame.clone(), frame].concat());
        assert_eq!(decode(body, "zstd").unwrap(), [PAGE, PAGE].concat());
    }
}
