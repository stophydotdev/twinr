use bytes::{BufMut, Bytes, BytesMut};

use super::HpackError;
use super::huffman_decode_table::{BY_LENGTH, CANONICAL_ORDER};
use super::huffman_table::{CODES, Code};

fn code(byte: u8) -> Code {
    CODES.get(usize::from(byte)).copied().unwrap_or_default()
}

/// The length in bytes of `raw` once Huffman coded, padding included.
#[must_use]
pub fn encoded_len(raw: &[u8]) -> usize {
    let bits: usize = raw
        .iter()
        .map(|&byte| usize::from(code(byte).bit_len))
        .sum();
    bits.div_ceil(8)
}

pub(super) fn encode(raw: &[u8], dst: &mut BytesMut) {
    let low_byte = |bits: u64| bits.to_le_bytes().first().copied().unwrap_or(0);
    let mut bits: u64 = 0;
    let mut pending: u32 = 0;
    for &byte in raw {
        let code = code(byte);
        bits = (bits << code.bit_len) | u64::from(code.bits);
        pending += u32::from(code.bit_len);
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
        let of_length = BY_LENGTH.get(len).ok_or(HpackError::Huffman)?;
        let Some(offset) = code
            .checked_sub(of_length.first_code)
            .filter(|&offset| offset < u32::from(of_length.count))
        else {
            continue;
        };
        let index = usize::from(of_length.canonical_start)
            + usize::try_from(offset).map_err(|_| HpackError::Huffman)?;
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
