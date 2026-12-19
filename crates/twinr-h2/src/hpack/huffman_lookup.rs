use super::huffman_table::CODES;

pub(super) const LOOKUP_BITS: u32 = 12;

#[derive(Clone, Copy)]
pub(super) struct Lookup {
    pub(super) symbols: [u8; 2],
    pub(super) first_len: u8,
    pub(super) both_len: u8,
}

const SIZE: usize = 1 << LOOKUP_BITS;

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
