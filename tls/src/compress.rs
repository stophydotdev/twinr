//! Certificate decompression, so a server that compresses its chain (RFC 8879) still verifies.
//!
//! BoringSSL hands each callback a buffer sized to the length the server declared, so a server cannot
//! make a callback write more than that.

use std::io::{self, Write};

use boring::ssl::{CertificateCompressionAlgorithm, CertificateCompressor};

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

/// Caps the inflated chain held in memory before BoringSSL's own length check.
const MAX_INFLATED_BYTES: usize = 1 << 20;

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
