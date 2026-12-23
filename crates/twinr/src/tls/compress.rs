//! Certificate decompression (RFC 8879), of at most 1 MiB and exactly the length the server
//! declared.

use std::io::Read;

const MAX_INFLATED_BYTES: usize = 1 << 20;
const BROTLI_BUFFER: usize = 4096;

/// The certificate `input` holds compressed with the algorithm of that codepoint, if it inflates
/// to exactly `length` bytes. A zstd frame's window is at most 1 MiB too.
pub(crate) fn inflate(algorithm: u16, input: &[u8], length: usize) -> Option<Vec<u8>> {
    match algorithm {
        1 => exactly(length, flate2::read::ZlibDecoder::new(input)),
        2 => exactly(
            length,
            brotli_decompressor::Decompressor::new(input, BROTLI_BUFFER),
        ),
        3 => {
            let window = u64::try_from(MAX_INFLATED_BYTES).ok()?;
            let decoder =
                ruzstd::decoding::StreamingDecoder::new_with_max_window_size(input, window).ok()?;
            exactly(length, decoder)
        }
        _ => None,
    }
}

fn exactly(length: usize, decoder: impl Read) -> Option<Vec<u8>> {
    if length > MAX_INFLATED_BYTES {
        return None;
    }
    let mut inflated = Vec::with_capacity(length);
    let limit = u64::try_from(length).ok()?.saturating_add(1);
    decoder.take(limit).read_to_end(&mut inflated).ok()?;
    (inflated.len() == length).then_some(inflated)
}

#[cfg(test)]
mod tests;
