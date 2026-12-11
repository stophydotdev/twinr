//! Certificate decompression (RFC 8879). BoringSSL sizes each output buffer to the length the
//! server declared, so a server cannot make a callback write more than that.

use std::io::{self, Read, Write};

use boring::ssl::{CertificateCompressionAlgorithm, CertificateCompressor};

const MAX_INFLATED_BYTES: usize = 1 << 20;

pub(crate) struct Brotli;

impl CertificateCompressor for Brotli {
    const ALGORITHM: CertificateCompressionAlgorithm = CertificateCompressionAlgorithm::BROTLI;
    const CAN_COMPRESS: bool = false;
    const CAN_DECOMPRESS: bool = true;

    fn decompress<W: Write>(&self, input: &[u8], output: &mut W) -> io::Result<()> {
        let mut reader = input;
        brotli_decompressor::BrotliDecompress(&mut reader, output)
    }
}

pub(crate) struct Zlib;

impl CertificateCompressor for Zlib {
    const ALGORITHM: CertificateCompressionAlgorithm = CertificateCompressionAlgorithm::ZLIB;
    const CAN_COMPRESS: bool = false;
    const CAN_DECOMPRESS: bool = true;

    fn decompress<W: Write>(&self, input: &[u8], output: &mut W) -> io::Result<()> {
        let inflated =
            miniz_oxide::inflate::decompress_to_vec_zlib_with_limit(input, MAX_INFLATED_BYTES)
                .map_err(|error| io::Error::other(error.to_string()))?;
        output.write_all(&inflated)
    }
}

/// The certificate `input` holds compressed with zstd, if it inflates to exactly `length` bytes,
/// at most 1 MiB, from a frame whose window is at most 1 MiB.
pub(crate) fn zstd(input: &[u8], length: usize) -> Option<Vec<u8>> {
    if length > MAX_INFLATED_BYTES {
        return None;
    }
    let mut reader = input;
    let window = u64::try_from(MAX_INFLATED_BYTES).ok()?;
    let decoder =
        ruzstd::decoding::StreamingDecoder::new_with_max_window_size(&mut reader, window).ok()?;
    let mut inflated = Vec::with_capacity(length);
    let limit = u64::try_from(length).ok()?.saturating_add(1);
    decoder.take(limit).read_to_end(&mut inflated).ok()?;
    (inflated.len() == length).then_some(inflated)
}
