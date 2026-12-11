//! QPACK (RFC 9204): the field section encoder a persona drives, and a decoder for responses.

mod decode;
mod encode;
mod static_table;

pub use decode::{Decoded, Decoder};
pub use encode::encode_field_section;

use std::fmt;

use twinr_h2::hpack::{huffman_decode, huffman_encode, huffman_len};

/// A field section or an encoder stream instruction QPACK cannot decode. Each is a connection
/// error: `QPACK_DECOMPRESSION_FAILED` on a request stream, `QPACK_ENCODER_STREAM_ERROR` on
/// the encoder stream.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum QpackError {
    /// The input ended inside a representation.
    Truncated,
    /// An integer is too large to represent.
    IntegerOverflow,
    /// A Huffman string holds an invalid code, the EOS symbol, or bad padding.
    Huffman,
    /// An index points outside the static or dynamic table.
    InvalidIndex,
    /// The required insert count or base is impossible.
    InvalidPrefix,
    /// An insert or a capacity exceeds the capacity we advertised.
    TableFull,
}

impl fmt::Display for QpackError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Truncated => "input ends inside a representation",
            Self::IntegerOverflow => "integer too large",
            Self::Huffman => "invalid Huffman string",
            Self::InvalidIndex => "index outside the tables",
            Self::InvalidPrefix => "impossible required insert count or base",
            Self::TableFull => "insert or capacity above the advertised capacity",
        })
    }
}

impl std::error::Error for QpackError {}

/// The prefix an integer or string starts in: its low `bits` bits, the bits above them set
/// from `flags`.
#[derive(Clone, Copy)]
struct Prefix {
    bits: u32,
    flags: u8,
}

const fn prefix(bits: u32, flags: u8) -> Prefix {
    Prefix { bits, flags }
}

/// Appends `value` as an integer in `prefix` (RFC 7541 section 5.1).
fn put_int(value: u64, prefix: Prefix, out: &mut Vec<u8>) {
    let max_prefix = (1_u64 << prefix.bits) - 1;
    let low_byte = |number: u64| number.to_le_bytes().first().copied().unwrap_or(0);
    if value < max_prefix {
        return out.push(prefix.flags | low_byte(value));
    }
    out.push(prefix.flags | low_byte(max_prefix));
    let mut rest = value - max_prefix;
    while rest >= 0x80 {
        out.push(0x80 | low_byte(rest & 0x7f));
        rest >>= 7;
    }
    out.push(low_byte(rest));
}

/// Reads an integer with a `prefix_bits`-bit prefix from the front of `input`.
fn take_int(input: &mut &[u8], prefix_bits: u32) -> Result<u64, QpackError> {
    let max_prefix = (1_u64 << prefix_bits) - 1;
    let mut next = || {
        let (&byte, rest) = input.split_first().ok_or(QpackError::Truncated)?;
        *input = rest;
        Ok(byte)
    };
    let mut value = u64::from(next()?) & max_prefix;
    if value < max_prefix {
        return Ok(value);
    }
    for shift in (0..=56).step_by(7) {
        let byte = next()?;
        let digit = u64::from(byte & 0x7f).checked_shl(shift);
        let sum = digit.and_then(|digit| value.checked_add(digit));
        value = sum.ok_or(QpackError::IntegerOverflow)?;
        if byte & 0x80 == 0 {
            return Ok(value);
        }
    }
    Err(QpackError::IntegerOverflow)
}

/// Appends a string literal whose length fills `prefix`, preceded by the Huffman flag.
fn put_string(raw: &[u8], huffman: bool, prefix: Prefix, out: &mut Vec<u8>) {
    let length = |len: usize| u64::try_from(len).unwrap_or(u64::MAX);
    if huffman {
        let flagged = Prefix {
            flags: prefix.flags | 1 << prefix.bits,
            ..prefix
        };
        put_int(length(huffman_len(raw)), flagged, out);
        huffman_encode(raw, out);
    } else {
        put_int(length(raw.len()), prefix, out);
        out.extend_from_slice(raw);
    }
}

/// Reads a string literal whose Huffman flag sits just above a `prefix_bits`-bit length.
fn take_string(input: &mut &[u8], prefix_bits: u32) -> Result<Vec<u8>, QpackError> {
    let huffman = input
        .first()
        .is_some_and(|first| first & (1 << prefix_bits) != 0);
    let len = take_int(input, prefix_bits)?;
    let len = usize::try_from(len).map_err(|_| QpackError::Truncated)?;
    let (raw, rest) = input.split_at_checked(len).ok_or(QpackError::Truncated)?;
    *input = rest;
    if huffman {
        huffman_decode(raw)
            .map(|decoded| decoded.to_vec())
            .map_err(|_| QpackError::Huffman)
    } else {
        Ok(raw.to_vec())
    }
}

#[cfg(test)]
mod tests;
