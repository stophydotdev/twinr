//! HPACK Huffman coding (RFC 7541 section 5.2) over the canonical code of Appendix B.

use bytes::{BufMut, Bytes, BytesMut};

use super::HpackError;
use super::huffman_table::{BY_LENGTH, CANONICAL_ORDER, CODES};

fn code(byte: u8) -> (u32, u8) {
    CODES.get(usize::from(byte)).copied().unwrap_or_default()
}

/// The length in bytes of `raw` once Huffman coded, padding included.
#[must_use]
pub fn encoded_len(raw: &[u8]) -> usize {
    let bits: usize = raw.iter().map(|&byte| usize::from(code(byte).1)).sum();
    bits.div_ceil(8)
}

/// Appends `raw` Huffman coded, padded to a byte boundary with the all-ones prefix of EOS.
pub(super) fn encode(raw: &[u8], dst: &mut BytesMut) {
    let low_byte = |bits: u64| bits.to_le_bytes().first().copied().unwrap_or(0);
    let mut bits: u64 = 0;
    let mut pending: u32 = 0;
    for &byte in raw {
        let (code, len) = code(byte);
        bits = (bits << len) | u64::from(code);
        pending += u32::from(len);
        while pending >= 8 {
            pending -= 8;
            dst.put_u8(low_byte(bits >> pending));
        }
    }
    if pending > 0 {
        let pad = 8 - pending;
        dst.put_u8(low_byte((bits << pad) | ((1 << pad) - 1)));
    }
}

pub(super) fn decode(coded: &[u8]) -> Result<Bytes, HpackError> {
    let mut out = Vec::with_capacity(coded.len() + coded.len() / 2);
    let mut code: u32 = 0;
    let mut len: usize = 0;
    for bit in coded
        .iter()
        .flat_map(|&byte| (0..8).rev().map(move |shift| (byte >> shift) & 1))
    {
        code = (code << 1) | u32::from(bit);
        len += 1;
        let &(first, start, count) = BY_LENGTH.get(len).ok_or(HpackError::Huffman)?;
        let Some(offset) = code
            .checked_sub(first)
            .filter(|&offset| offset < u32::from(count))
        else {
            continue;
        };
        let index =
            usize::from(start) + usize::try_from(offset).map_err(|_| HpackError::Huffman)?;
        let symbol = CANONICAL_ORDER.get(index).ok_or(HpackError::Huffman)?;
        out.push(u8::try_from(*symbol).map_err(|_| HpackError::Huffman)?);
        code = 0;
        len = 0;
    }
    let padding_is_eos_prefix = len <= 7 && code == (1 << len) - 1;
    padding_is_eos_prefix
        .then(|| Bytes::from(out))
        .ok_or(HpackError::Huffman)
}
