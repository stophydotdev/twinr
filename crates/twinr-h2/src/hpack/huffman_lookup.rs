use super::huffman_table::CODES;

/// The bits one lookup reads from the front of a Huffman string.
pub(super) const LOOKUP_BITS: u32 = 12;

/// What the next [`LOOKUP_BITS`] bits of a Huffman string start with.
#[derive(Clone, Copy)]
pub(super) struct Lookup {
    /// The first symbol, then the second when `both_len` is set.
    pub(super) symbols: [u8; 2],
    /// The bits of the first symbol's code, or zero when that code is longer than a lookup.
    pub(super) first_len: u8,
    /// The bits of both codes, or zero when the second does not fit in the lookup.
    pub(super) both_len: u8,
}

const SIZE: usize = 1 << LOOKUP_BITS;

/// Every [`LOOKUP_BITS`]-bit prefix, decoded up to two symbols deep. RFC 7541's shortest code
/// is 5 bits, so two symbols fit in 12 bits for the common letters, digits and punctuation.
pub(super) static LOOKUPS: [Lookup; SIZE] = lookups();

#[expect(
    clippy::as_conversions,
    clippy::indexing_slicing,
    reason = "a const fn cannot call From or Option-returning getters; every index is masked to the table"
)]
const fn lookups() -> [Lookup; SIZE] {
    let empty = Lookup {
        symbols: [0, 0],
        first_len: 0,
        both_len: 0,
    };
    let mut table = [empty; SIZE];
    let mut prefix = 0;
    while prefix < SIZE {
        table[prefix] = first(prefix);
        prefix += 1;
    }
    let mut index = 0;
    while index < SIZE {
        let rest = (index << table[index].first_len) & (SIZE - 1);
        let (first_len, second) = (table[index].first_len, table[rest]);
        let both_len = first_len + second.first_len;
        if first_len > 0 && second.first_len > 0 && both_len as u32 <= LOOKUP_BITS {
            table[index].symbols[1] = second.symbols[0];
            table[index].both_len = both_len;
        }
        index += 1;
    }
    table
}

/// The symbol whose code of at most [`LOOKUP_BITS`] bits starts `prefix`, if any.
#[expect(
    clippy::as_conversions,
    clippy::indexing_slicing,
    reason = "a const fn cannot call From or Option-returning getters; symbols index the 257 codes"
)]
const fn first(prefix: usize) -> Lookup {
    let mut symbol: u8 = 0;
    loop {
        let code = CODES[symbol as usize];
        let len = code.bit_len as u32;
        if len <= LOOKUP_BITS && prefix >> (LOOKUP_BITS - len) == code.bits as usize {
            return Lookup {
                symbols: [symbol, 0],
                first_len: code.bit_len,
                both_len: 0,
            };
        }
        if symbol == u8::MAX {
            break;
        }
        symbol += 1;
    }
    Lookup {
        symbols: [0, 0],
        first_len: 0,
        both_len: 0,
    }
}
