use bytes::{Bytes, BytesMut};

use super::{Decoder, Encoder, HpackError, huffman, integer};
use crate::{Field, FieldName, HpackPolicy, Huffman, Indexing, IndexingRule};

fn policy(rules: Vec<IndexingRule>) -> HpackPolicy {
    HpackPolicy {
        max_table_size: None,
        default_indexing: Indexing::Incremental,
        rules,
        huffman: Huffman::Never,
        split_cookies: true,
    }
}

fn decode(block: &[u8]) -> Result<Vec<Field>, HpackError> {
    let mut fields = Vec::new();
    Decoder::new(4_096)
        .decode(Bytes::copy_from_slice(block), &mut fields)
        .map(|()| fields)
}

fn encode(encoder: &mut Encoder, fields: &[Field]) -> BytesMut {
    let mut block = BytesMut::new();
    encoder.encode(fields, &mut block);
    block
}

#[test]
fn huffman_round_trips_every_byte() {
    let every_byte: Vec<u8> = (0..=255).collect();
    let mut coded = BytesMut::new();
    huffman::encode(&every_byte, &mut coded);
    assert_eq!(coded.len(), huffman::encoded_len(&every_byte));
    assert_eq!(huffman::decode(&coded).unwrap(), every_byte);
}

#[test]
fn huffman_rejects_bad_padding_and_eos() {
    assert_eq!(huffman::decode(&[0x1f]).unwrap(), &b"a"[..]);
    assert_eq!(huffman::decode(&[0x18]), Err(HpackError::Huffman));
    assert_eq!(huffman::decode(&[0x1f, 0xff]), Err(HpackError::Huffman));
    assert_eq!(huffman::decode(&[0xff; 4]), Err(HpackError::Huffman));
}

#[test]
fn oversized_and_truncated_integers_are_rejected() {
    let mut huge = Bytes::from_static(&[0x1f, 0xff, 0xff, 0xff, 0xff, 0xff, 0x01]);
    assert_eq!(
        integer::decode(&mut huge, 5),
        Err(HpackError::IntegerOverflow)
    );
    let mut truncated = Bytes::from_static(&[0x1f, 0x9a]);
    assert_eq!(
        integer::decode(&mut truncated, 5),
        Err(HpackError::Truncated)
    );
}

#[test]
fn decoder_rejects_bad_indices_and_size_updates() {
    assert_eq!(decode(&[0x80]), Err(HpackError::InvalidIndex));
    assert_eq!(decode(&[0xbe]), Err(HpackError::InvalidIndex));
    assert_eq!(decode(&[0x82, 0x20]), Err(HpackError::LateTableSizeUpdate));
    assert_eq!(
        decode(&[0x3f, 0xe2, 0x1f]),
        Err(HpackError::TableSizeTooLarge)
    );
    assert_eq!(decode(&[0x41, 0x05, b'a']), Err(HpackError::Truncated));
    assert_eq!(
        decode(&[0x20, 0x82]).unwrap(),
        [Field::new(":method", "GET")]
    );
}

#[test]
fn cookies_split_into_crumbs_like_chromium() {
    let mut encoder = Encoder::new(policy(Vec::new()));
    let block = encode(&mut encoder, &[Field::new("cookie", " a=1; b=2;c=3 ")]);
    let crumbs: Vec<Field> = ["a=1", "b=2", "c=3"]
        .into_iter()
        .map(|crumb| Field::new("cookie", crumb))
        .collect();
    assert_eq!(decode(&block).unwrap(), crumbs);
}

#[test]
fn whole_matches_become_one_index_byte() {
    let mut encoder = Encoder::new(policy(Vec::new()));
    let fields = [Field::new("x-a", "1")];
    encode(&mut encoder, &fields);
    assert_eq!(&encode(&mut encoder, &fields)[..], [0xbe]);
}

#[test]
fn never_indexed_rules_respect_value_length() {
    let rule = IndexingRule {
        name: FieldName::new("cookie").unwrap(),
        shorter_than: Some(20),
        indexing: Indexing::NeverIndexed,
    };
    let mut encoder = Encoder::new(policy(vec![rule]));
    let short = [Field::new("cookie", "a=1")];
    assert_eq!(&encode(&mut encoder, &short)[..], b"\x1f\x11\x03a=1");
    assert_eq!(&encode(&mut encoder, &short)[..], b"\x1f\x11\x03a=1");
    let long = [Field::new("cookie", "session=0123456789abcdef")];
    assert_eq!(encode(&mut encoder, &long)[0], 0x60);
    assert_eq!(&encode(&mut encoder, &long)[..], [0xbe]);
}

#[test]
fn table_size_changes_are_announced_smallest_first() {
    let mut encoder = Encoder::new(policy(Vec::new()));
    encoder.set_peer_table_size(0);
    encoder.set_peer_table_size(8_192);
    assert_eq!(&encode(&mut encoder, &[])[..], [0x20, 0x3f, 0xe1, 0x3f]);
    assert!(encode(&mut encoder, &[]).is_empty());
}

#[test]
fn a_smaller_policy_table_is_announced_up_front() {
    let mut capped = policy(Vec::new());
    capped.max_table_size = Some(0);
    let mut encoder = Encoder::new(capped);
    let fields = [Field::new("x-a", "1")];
    assert_eq!(&encode(&mut encoder, &fields)[..], b"\x20\x40\x03x-a\x011");
    assert_eq!(&encode(&mut encoder, &fields)[..], b"\x40\x03x-a\x011");
}

#[test]
fn huffman_only_when_shorter() {
    let mut shorter = policy(Vec::new());
    shorter.huffman = Huffman::WhenShorter;
    assert!(!shorter.use_huffman(b"a"));
    assert!(shorter.use_huffman(b"www.example.com"));
}
