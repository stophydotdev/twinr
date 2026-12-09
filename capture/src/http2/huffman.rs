//! The HPACK Huffman code (RFC 7541 Appendix B), rebuilt from its code lengths.
//!
//! The code is canonical: sorted by length then symbol, each code is the previous one plus one,
//! shifted left by the growth in length. So each symbol's length is all the table needs.

use std::sync::LazyLock;

use crate::Error;

const LENGTHS: [u8; 257] = [
    13, 23, 28, 28, 28, 28, 28, 28, 28, 24, 30, 28, 28, 30, 28, 28, 28, 28, 28, 28, 28, 28, 30, 28,
    28, 28, 28, 28, 28, 28, 28, 28, 6, 10, 10, 12, 13, 6, 8, 11, 10, 10, 8, 11, 8, 6, 6, 6, 5, 5,
    5, 6, 6, 6, 6, 6, 6, 6, 7, 8, 15, 6, 12, 10, 13, 6, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7,
    7, 7, 7, 7, 7, 7, 7, 7, 8, 7, 8, 13, 19, 13, 14, 6, 15, 5, 6, 5, 6, 5, 6, 6, 6, 5, 7, 7, 6, 6,
    6, 5, 6, 7, 6, 5, 5, 6, 7, 7, 7, 7, 7, 15, 11, 14, 13, 28, 20, 22, 20, 20, 22, 22, 22, 23, 22,
    23, 23, 23, 23, 23, 24, 23, 24, 24, 22, 23, 24, 23, 23, 23, 23, 21, 22, 23, 22, 23, 23, 24, 22,
    21, 20, 22, 22, 23, 23, 21, 23, 22, 22, 24, 21, 22, 23, 23, 21, 21, 22, 21, 23, 22, 23, 23, 20,
    22, 22, 22, 23, 22, 22, 23, 26, 26, 20, 19, 22, 23, 22, 25, 26, 26, 26, 27, 27, 26, 24, 25, 19,
    21, 26, 27, 27, 26, 27, 24, 21, 21, 26, 26, 28, 27, 27, 27, 20, 24, 20, 21, 22, 21, 21, 23, 22,
    22, 25, 25, 24, 24, 26, 23, 26, 27, 26, 26, 27, 27, 27, 27, 27, 28, 27, 27, 27, 27, 27, 26, 30,
];

const EOS: u16 = 256;
const LONGEST: u8 = 30;

/// Every code as `(length, code, symbol)`, sorted by length then code.
static CODES: LazyLock<Vec<(u8, u32, u16)>> = LazyLock::new(|| {
    let mut by_length: Vec<(u8, u16)> = LENGTHS.iter().copied().zip(0..).collect();
    by_length.sort_unstable();
    let mut codes = Vec::with_capacity(by_length.len());
    let mut code = 0_u32;
    let mut previous = 0;
    for (length, symbol) in by_length {
        code <<= length - previous;
        codes.push((length, code, symbol));
        code += 1;
        previous = length;
    }
    codes
});

/// Decodes a Huffman-coded HPACK string.
pub(crate) fn decode(bytes: &[u8]) -> Result<Vec<u8>, Error> {
    let mut decoded = Vec::new();
    let mut code = 0_u32;
    let mut length = 0_u8;
    let bits = bytes.iter().flat_map(|byte| {
        (0..8)
            .rev()
            .map(move |shift| u32::from((byte >> shift) & 1))
    });
    for bit in bits {
        code = (code << 1) | bit;
        length += 1;
        match symbol(length, code) {
            Some(EOS) => return Err(Error::Malformed("a Huffman string holds EOS")),
            Some(found) => {
                decoded.push(
                    u8::try_from(found)
                        .map_err(|_| Error::Malformed("a Huffman symbol past 255"))?,
                );
                code = 0;
                length = 0;
            }
            None if length >= LONGEST => return Err(Error::Malformed("an invalid Huffman code")),
            None => {}
        }
    }
    if length < 8 && code == (1 << length) - 1 {
        Ok(decoded)
    } else {
        Err(Error::Malformed("Huffman padding is not a prefix of EOS"))
    }
}

fn symbol(length: u8, code: u32) -> Option<u16> {
    let position = CODES
        .binary_search_by_key(&(length, code), |&(entry_length, entry_code, _)| {
            (entry_length, entry_code)
        })
        .ok()?;
    CODES.get(position).map(|&(_, _, symbol)| symbol)
}

#[cfg(test)]
mod tests {
    use super::decode;
    use crate::hex;

    #[test]
    fn decodes_rfc_7541_examples() {
        let cases = [
            ("f1e3c2e5f23a6ba0ab90f4ff", "www.example.com"),
            ("a8eb10649cbf", "no-cache"),
            ("25a849e95ba97d7f", "custom-key"),
            ("25a849e95bb8e8b4bf", "custom-value"),
            ("6402", "302"),
            ("aec3771a4b", "private"),
            (
                "d07abe941054d444a8200595040b8166e082a62d1bff",
                "Mon, 21 Oct 2013 20:13:21 GMT",
            ),
        ];
        for (coded, text) in cases {
            assert_eq!(
                decode(&hex::decode(coded).unwrap()).unwrap(),
                text.as_bytes()
            );
        }
    }

    #[test]
    fn rejects_padding_that_is_not_all_ones() {
        assert!(decode(&[0x00]).is_err());
    }
}
