use bytes::{Bytes, BytesMut};

use super::super::HpackError;
use super::super::huffman_decode_table::{BY_LENGTH, CANONICAL_ORDER};
use super::{decode, encode};

/// The bit-at-a-time decoder this module replaced, kept as the reference.
fn reference(coded: &[u8]) -> Result<Bytes, HpackError> {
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
        let offset = code
            .checked_sub(of_length.first_code)
            .filter(|&offset| offset < u32::from(of_length.count));
        if let Some(offset) = offset {
            let index = usize::from(of_length.canonical_start)
                + usize::try_from(offset).map_err(|_| HpackError::Huffman)?;
            let symbol = CANONICAL_ORDER.get(index).ok_or(HpackError::Huffman)?;
            out.push(u8::try_from(*symbol).map_err(|_| HpackError::Huffman)?);
            code = 0;
            len = 0;
        }
    }
    let padding_is_eos_prefix = len <= 7 && code == (1 << len) - 1;
    padding_is_eos_prefix
        .then(|| Bytes::from(out))
        .ok_or(HpackError::Huffman)
}

fn random_bytes(seed: &mut u64, len: usize) -> Vec<u8> {
    std::iter::repeat_with(|| {
        *seed ^= *seed << 13;
        *seed ^= *seed >> 7;
        *seed ^= *seed << 17;
        seed.to_le_bytes().first().copied().unwrap_or(0)
    })
    .take(len)
    .collect()
}

fn coded(raw: &[u8]) -> BytesMut {
    let mut out = BytesMut::new();
    encode(raw, &mut out);
    out
}

fn round_trips_and_matches_the_reference(raw: &[u8]) {
    let coded = coded(raw);
    assert_eq!(decode(&coded).as_deref(), Ok(raw));
    assert_eq!(decode(&coded), reference(&coded));
}

#[test]
fn decoding_matches_the_reference_on_random_strings_and_random_bits() {
    let mut seed = 0x2545_f491_4f6c_dd1d;
    let lens = (0..64).chain([255, 1_000, 4_096]);
    for len in lens.flat_map(|len| std::iter::repeat_n(len, 16)) {
        let raw = random_bytes(&mut seed, len);
        let text: Vec<u8> = raw.iter().map(|byte| b' ' + byte % 95).collect();
        round_trips_and_matches_the_reference(&raw);
        round_trips_and_matches_the_reference(&text);
        let noise = random_bytes(&mut seed, len);
        assert_eq!(decode(&noise), reference(&noise), "{noise:02x?}");
    }
}

#[test]
fn decoding_matches_the_reference_at_the_edges() {
    let mut cases: Vec<Vec<u8>> = vec![
        vec![],
        vec![0xff],
        vec![0xfe],
        vec![0xff; 4],
        vec![0x3f, 0xff, 0xff, 0xff],
        vec![0x1f],
        vec![0x00, 0x7f],
    ];
    for split in 0..8 {
        let mut padded = coded(b"x").to_vec();
        padded.extend(std::iter::repeat_n(0xff, split));
        cases.push(padded);
    }
    let every_byte: Vec<u8> = (0..=255).collect();
    let longest: Vec<u8> = [10, 13, 22].repeat(9);
    for raw in [every_byte, longest, b"aaaaaaaaaaaaaaaaa".to_vec()] {
        let coded = coded(&raw).to_vec();
        cases.extend((0..coded.len()).map(|cut| coded.get(..cut).unwrap_or_default().to_vec()));
        cases.push(coded);
    }
    for case in cases {
        assert_eq!(decode(&case), reference(&case), "{case:02x?}");
    }
}
