use twinr_h2::{Field, Huffman};

use super::{Decoded, Decoder, encode_field_section};
use crate::QpackPolicy;
use crate::testing::{hex, unhex};

const CHROME: QpackPolicy = QpackPolicy {
    huffman: Huffman::WhenShorter,
    cookie_crumbling: true,
};

#[test]
fn static_matches_go_indexed_and_other_names_literal() {
    let fields = [
        Field::new(":method", "GET"),
        Field::new(":authority", "example.test"),
        Field::new("x-twinr", "1"),
        Field::new("cookie", "a=1; b=2"),
    ];
    let mut section = Vec::new();
    encode_field_section(&fields, CHROME, &mut section);
    let decoded = Decoder::new(0).decode(0, &section).unwrap();
    let crumbled = [
        &fields[..3],
        &[Field::new("cookie", "a=1"), Field::new("cookie", "b=2")],
    ];
    assert_eq!(decoded, Decoded::Fields(crumbled.concat()));
    assert_eq!(hex(&section[..3]), "0000d1");
}

#[test]
fn decoder_follows_the_encoder_stream_and_acknowledges() {
    let mut decoder = Decoder::new(4096);
    let section = unhex("0300 80 c1");
    assert_eq!(decoder.decode(4, &section).unwrap(), Decoded::Blocked);
    let encoder_stream = unhex("3fe11f c1 042f666f6f 47782d7477696e72 03626172");
    decoder.on_encoder_stream(&encoder_stream[..4]).unwrap();
    decoder.on_encoder_stream(&encoder_stream[4..]).unwrap();
    assert_eq!(hex(&decoder.take_decoder_stream()), "02");
    let fields = decoder.decode(4, &section).unwrap();
    let expected = vec![Field::new("x-twinr", "bar"), Field::new(":path", "/")];
    assert_eq!(fields, Decoded::Fields(expected));
    assert_eq!(hex(&decoder.take_decoder_stream()), "84");
}

#[test]
fn an_insert_longer_than_the_table_allows_is_refused_before_it_arrives() {
    let mut decoder = Decoder::new(64);
    decoder.on_encoder_stream(&[0x20 | 31, 33]).unwrap();
    let mut huge_literal = vec![0x40 | 31, 0xe1, 0x07];
    huge_literal.extend([b'a'; 300]);
    assert_eq!(
        decoder.on_encoder_stream(&huge_literal),
        Err(super::QpackError::TableFull)
    );
}

#[test]
fn a_section_without_its_delta_base_is_truncated_not_blocked() {
    let mut decoder = Decoder::new(4096);
    assert_eq!(
        decoder.decode(0, &[0x02]),
        Err(super::QpackError::Truncated)
    );
}

#[test]
fn an_impossible_base_is_refused_before_waiting_for_inserts() {
    let mut decoder = Decoder::new(4096);
    assert_eq!(
        decoder.decode(0, &[0x02, 0x85]),
        Err(super::QpackError::InvalidPrefix)
    );
}
