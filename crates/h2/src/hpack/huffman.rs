use bytes::{BufMut, Bytes};

use super::HpackError;
use super::huffman_decode_table::{BY_LENGTH, CANONICAL_ORDER};
use super::huffman_lookup::{LOOKUP_BITS, LOOKUPS, Lookup};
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

/// Appends `raw` Huffman coded, padded with the EOS prefix to a whole byte.
pub fn encode(raw: &[u8], dst: &mut impl BufMut) {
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

/// Decodes a Huffman string a lookup at a time: up to two symbols per [`LOOKUP_BITS`] bits,
/// and codes longer than that by their canonical length.
///
/// # Errors
///
/// [`HpackError::Huffman`] for an invalid code, the EOS symbol, or padding that is too long or
/// not all ones.
pub fn decode(coded: &[u8]) -> Result<Bytes, HpackError> {
    let mut out = Vec::with_capacity(coded.len() * 8 / 5 + 1);
    let mut bits = Bits {
        front: 0,
        len: 0,
        rest: coded,
    };
    loop {
        bits.refill();
        let lookup = bits.lookup();
        let [first, second] = lookup.symbols;
        if lookup.both_len > 0 && u32::from(lookup.both_len) <= bits.len {
            out.extend_from_slice(&[first, second]);
            bits.consume(lookup.both_len);
        } else if lookup.first_len > 0 && u32::from(lookup.first_len) <= bits.len {
            out.push(first);
            bits.consume(lookup.first_len);
        } else if let Some((symbol, len)) = long_symbol(&bits) {
            out.push(u8::try_from(symbol).map_err(|_| HpackError::Huffman)?);
            bits.consume(len);
        } else {
            break;
        }
    }
    let padding = u64::MAX.checked_shr(bits.len).map_or(u64::MAX, |low| !low);
    let padding_is_eos_prefix = bits.rest.is_empty() && bits.len <= 7 && bits.front == padding;
    padding_is_eos_prefix
        .then(|| Bytes::from(out))
        .ok_or(HpackError::Huffman)
}

/// Unread bits: `len` of them at the top of `front`, zeros below, then the bytes in `rest`.
struct Bits<'a> {
    front: u64,
    len: u32,
    rest: &'a [u8],
}

impl Bits<'_> {
    /// Tops `front` up with whole bytes, eight at a time while eight remain.
    fn refill(&mut self) {
        let room = (64 - self.len) / 8;
        if room == 0 {
            return;
        }
        if let Some((word, _)) = self.rest.split_first_chunk::<8>() {
            let loaded = room * 8;
            let word = u64::from_be_bytes(*word) >> (64 - loaded);
            self.front |= word << (64 - self.len - loaded);
            self.len += loaded;
            let taken = usize::try_from(room).unwrap_or(0);
            self.rest = self.rest.get(taken..).unwrap_or_default();
            return;
        }
        while self.len <= 56
            && let Some((&byte, rest)) = self.rest.split_first()
        {
            self.front |= u64::from(byte) << (56 - self.len);
            self.len += 8;
            self.rest = rest;
        }
    }

    fn lookup(&self) -> Lookup {
        let index = usize::try_from(self.front >> (64 - LOOKUP_BITS)).unwrap_or(0);
        LOOKUPS.get(index).copied().unwrap_or(Lookup {
            symbols: [0, 0],
            first_len: 0,
            both_len: 0,
        })
    }

    fn consume(&mut self, len: u8) {
        self.front <<= len;
        self.len -= u32::from(len);
    }
}

/// The symbol whose code, longer than a lookup, starts `bits`, if all of it is there.
fn long_symbol(bits: &Bits<'_>) -> Option<(u16, u8)> {
    (LOOKUP_BITS + 1..=bits.len.min(30)).find_map(|len| {
        let of_length = BY_LENGTH.get(usize::try_from(len).ok()?)?;
        let code = u32::try_from(bits.front >> (64 - len)).ok()?;
        let offset = code
            .checked_sub(of_length.first_code)
            .filter(|&offset| offset < u32::from(of_length.count))?;
        let index = usize::from(of_length.canonical_start) + usize::try_from(offset).ok()?;
        let symbol = CANONICAL_ORDER.get(index)?;
        Some((*symbol, u8::try_from(len).ok()?))
    })
}

#[cfg(test)]
mod tests;
