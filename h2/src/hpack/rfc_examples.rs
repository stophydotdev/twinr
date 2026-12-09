mod vectors;

use bytes::{Bytes, BytesMut};

use super::{Decoder, Encoder, integer};
use crate::{FieldName, HpackPolicy, Huffman, Indexing, IndexingRule};
use vectors::{
    Example, REQUESTS_HUFFMAN, REQUESTS_PLAIN, RESPONSES_HUFFMAN, RESPONSES_PLAIN, SINGLE_FIELDS,
};

fn hex(text: &str) -> Vec<u8> {
    text.as_bytes()
        .chunks(2)
        .map(|pair| u8::from_str_radix(std::str::from_utf8(pair).unwrap(), 16).unwrap())
        .collect()
}

fn policy(huffman: Huffman, max_table_size: Option<u32>) -> HpackPolicy {
    HpackPolicy {
        max_table_size,
        default_indexing: Indexing::Incremental,
        rules: vec![
            IndexingRule {
                name: FieldName::new(":path").unwrap(),
                shorter_than: None,
                indexing: Indexing::WithoutIndexing,
            },
            IndexingRule {
                name: FieldName::new("password").unwrap(),
                shorter_than: None,
                indexing: Indexing::NeverIndexed,
            },
        ],
        huffman,
        split_cookies: false,
    }
}

fn check_sequence(examples: &[Example], huffman: Huffman, size_update: &[u8]) {
    let max_table_size = (!size_update.is_empty()).then_some(256);
    let mut encoder = Encoder::new(policy(huffman, max_table_size));
    let mut decoder = Decoder::new(max_table_size.unwrap_or(4_096));
    for (number, example) in examples.iter().enumerate() {
        let mut expected = if number == 0 {
            size_update.to_vec()
        } else {
            Vec::new()
        };
        expected.extend(hex(example.hex));
        let mut wire = BytesMut::new();
        encoder.encode(&example.fields(), &mut wire);
        assert_eq!(wire[..], expected[..], "encoding example {number}");
        let mut fields = Vec::new();
        decoder.decode(Bytes::from(expected), &mut fields).unwrap();
        assert_eq!(fields, example.fields(), "decoding example {number}");
        assert_eq!(decoder.table_size(), example.table_size);
    }
}

#[test]
fn c1_integers() {
    for (value, prefix_bits, wire) in [
        (10, 5, &[0x0a][..]),
        (1337, 5, &[0x1f, 0x9a, 0x0a]),
        (42, 8, &[0x2a]),
    ] {
        let mut encoded = BytesMut::new();
        integer::encode(value, prefix_bits, 0, &mut encoded);
        assert_eq!(&encoded[..], wire);
        let mut src = Bytes::copy_from_slice(wire);
        assert_eq!(integer::decode(&mut src, prefix_bits).unwrap(), value);
        assert!(src.is_empty());
    }
}

#[test]
fn c2_single_representations() {
    for example in &SINGLE_FIELDS {
        let mut encoded = BytesMut::new();
        Encoder::new(policy(Huffman::Never, None)).encode(&example.fields(), &mut encoded);
        assert_eq!(encoded[..], hex(example.hex)[..]);
        let mut decoder = Decoder::new(4_096);
        let mut fields = Vec::new();
        decoder.decode(encoded.freeze(), &mut fields).unwrap();
        assert_eq!(fields, example.fields());
        assert_eq!(decoder.table_size(), example.table_size);
    }
}

#[test]
fn c3_requests_without_huffman() {
    check_sequence(&REQUESTS_PLAIN, Huffman::Never, &[]);
}

#[test]
fn c4_requests_with_huffman() {
    check_sequence(&REQUESTS_HUFFMAN, Huffman::Always, &[]);
}

#[test]
fn c5_responses_without_huffman_evict_from_a_256_byte_table() {
    check_sequence(&RESPONSES_PLAIN, Huffman::Never, &[0x3f, 0xe1, 0x01]);
}

#[test]
fn c6_responses_with_huffman_evict_from_a_256_byte_table() {
    check_sequence(&RESPONSES_HUFFMAN, Huffman::Always, &[0x3f, 0xe1, 0x01]);
}
