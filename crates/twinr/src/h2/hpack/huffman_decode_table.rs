use super::huffman_table::CODES;

/// The codes of one length: consecutive, from `first_code` on, for the symbols
/// [`CANONICAL_ORDER`] lists from `canonical_start` on.
#[derive(Clone, Copy)]
pub(super) struct CodesOfLength {
    pub(super) first_code: u32,
    pub(super) canonical_start: u16,
    pub(super) count: u16,
}

/// The symbols by code length, then by value, which is the order of their codes; 256 is EOS.
pub(super) static CANONICAL_ORDER: [u16; 257] = CANONICAL.0;

/// The codes of each length up to RFC 7541's longest, 30 bits.
pub(super) static BY_LENGTH: [CodesOfLength; 31] = CANONICAL.1;

const CANONICAL: ([u16; 257], [CodesOfLength; 31]) = canonical();

#[expect(
    clippy::as_conversions,
    clippy::indexing_slicing,
    clippy::cast_possible_truncation,
    reason = "a const fn cannot call From or Option-returning getters; symbols index the 257 codes and lengths the 31 lengths"
)]
const fn canonical() -> ([u16; 257], [CodesOfLength; 31]) {
    let none = CodesOfLength {
        first_code: 0,
        canonical_start: 0,
        count: 0,
    };
    let (mut order, mut by_length) = ([0; 257], [none; 31]);
    let (mut placed, mut step) = (0, 0);
    while step < by_length.len() * CODES.len() {
        let (len, symbol) = (step / CODES.len(), step % CODES.len());
        step += 1;
        if CODES[symbol].bit_len as usize != len {
            continue;
        }
        if by_length[len].count == 0 {
            by_length[len].first_code = CODES[symbol].bits;
            by_length[len].canonical_start = placed as u16;
        }
        by_length[len].count += 1;
        order[placed] = symbol as u16;
        placed += 1;
    }
    (order, by_length)
}
