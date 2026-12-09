//! HPACK integers and string literals (RFC 7541 sections 5.1 and 5.2).

use bytes::{Buf, BufMut, Bytes, BytesMut};

use super::{HpackError, huffman};

/// The largest continuation shift we follow: five continuation bytes, enough for any size a
/// sane peer sends and few enough that the value cannot overflow 64 bits.
const MAX_SHIFT: u32 = 28;

/// Writes `value` with an N-bit prefix, OR-ing `flags` into the first byte's high bits.
pub(crate) fn encode(value: usize, prefix_bits: u32, flags: u8, dst: &mut BytesMut) {
    let max_prefix = (1_usize << prefix_bits) - 1;
    if value < max_prefix {
        dst.put_u8(flags | low_byte(value));
        return;
    }
    dst.put_u8(flags | low_byte(max_prefix));
    let mut rest = value - max_prefix;
    while rest >= 0x80 {
        dst.put_u8(0x80 | low_byte(rest & 0x7f));
        rest >>= 7;
    }
    dst.put_u8(low_byte(rest));
}

/// Reads an integer with an N-bit prefix, ignoring the bits above the prefix.
pub(crate) fn decode(src: &mut Bytes, prefix_bits: u32) -> Result<usize, HpackError> {
    let max_prefix = (1_usize << prefix_bits) - 1;
    let first = src.try_get_u8().map_err(|_| HpackError::Truncated)?;
    let mut value = usize::from(first) & max_prefix;
    if value < max_prefix {
        return Ok(value);
    }
    let mut shift = 0;
    loop {
        let byte = src.try_get_u8().map_err(|_| HpackError::Truncated)?;
        value = usize::from(byte & 0x7f)
            .checked_mul(1 << shift)
            .and_then(|digit| value.checked_add(digit))
            .ok_or(HpackError::IntegerOverflow)?;
        if byte & 0x80 == 0 {
            return Ok(value);
        }
        shift += 7;
        if shift > MAX_SHIFT {
            return Err(HpackError::IntegerOverflow);
        }
    }
}

/// Writes a string literal, Huffman coded when `huffman` is set.
pub(crate) fn encode_string(raw: &[u8], huffman: bool, dst: &mut BytesMut) {
    if huffman {
        encode(huffman::encoded_len(raw), 7, 0x80, dst);
        huffman::encode(raw, dst);
    } else {
        encode(raw.len(), 7, 0, dst);
        dst.put_slice(raw);
    }
}

/// Reads a string literal and whether it was Huffman coded. Plain strings come back as a slice
/// of `src`, without copying.
pub(crate) fn decode_string(src: &mut Bytes) -> Result<(Bytes, bool), HpackError> {
    let huffman_coded = src.first().is_some_and(|first| first & 0x80 != 0);
    let len = decode(src, 7)?;
    if len > src.len() {
        return Err(HpackError::Truncated);
    }
    let raw = src.split_to(len);
    if huffman_coded {
        Ok((huffman::decode(&raw)?, true))
    } else {
        Ok((raw, false))
    }
}

fn low_byte(value: usize) -> u8 {
    let [low, ..] = value.to_le_bytes();
    low
}
