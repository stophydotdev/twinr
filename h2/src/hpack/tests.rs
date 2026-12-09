use bytes::{Bytes, BytesMut};

use super::{Decoder, Encoder, HpackError, Literal, LiteralName, Representation, huffman, integer};
use crate::frame::{Frame, MAX_MAX_FRAME_SIZE, PREFACE, kind};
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
fn a_table_smaller_than_the_default_must_be_announced_first() {
    let mut fields = Vec::new();
    let mut unannounced = Decoder::new(0);
    assert_eq!(
        unannounced.decode(Bytes::from_static(&[0x82]), &mut fields),
        Err(HpackError::MissingTableSizeUpdate)
    );
    let mut announced = Decoder::new(0);
    announced
        .decode(Bytes::from_static(&[0x20, 0x82]), &mut fields)
        .unwrap();
    announced
        .decode(Bytes::from_static(&[0x82]), &mut fields)
        .unwrap();
    assert_eq!(decode(&[0x82]).unwrap(), [Field::new(":method", "GET")]);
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

#[test]
fn representations_show_every_encoder_choice() {
    let block = b"\x3f\xe1\x1f\x82\x41\x8c\xf1\xe3\xc2\xe5\xf2\x3a\x6b\xa0\xab\x90\xf4\xff\
                  \x00\x03x-a\x011\x1f\x11\x03a=1";
    let mut representations = Vec::new();
    Decoder::new(4_096)
        .decode_representations(Bytes::from_static(block), &mut representations)
        .unwrap();
    let literal = |field, indexing, name, value_huffman| {
        Representation::Literal(Literal {
            field,
            indexing,
            name,
            value_huffman,
        })
    };
    assert_eq!(
        representations,
        [
            Representation::SizeUpdate(4_096),
            Representation::Indexed {
                index: 2,
                field: Field::new(":method", "GET"),
            },
            literal(
                Field::new(":authority", "www.example.com"),
                Indexing::Incremental,
                LiteralName::Indexed(1),
                true,
            ),
            literal(
                Field::new("x-a", "1"),
                Indexing::WithoutIndexing,
                LiteralName::New { huffman: false },
                false,
            ),
            literal(
                Field::new("cookie", "a=1"),
                Indexing::NeverIndexed,
                LiteralName::Indexed(32),
                false,
            ),
        ]
    );
}

#[test]
fn a_client_byte_stream_decodes_with_the_public_api_alone() {
    let hex = "000018 04 00 00000000 0001 00010000 0002 00000000 0004 00600000 0006 00040000
               000004 08 00 00000000 00ef0001
               00002a 01 25 00000001 80000000 ff
               82  41 8c f1 e3 c2 e5 f2 3a 6b a0 ab 90 f4 ff  87  84
               40 88 25 a8 49 e9 5b a9 7d 7f  89 25 a8 49 e9 5b b8 e8 b4 bf";
    let digits: Vec<u8> = hex.bytes().filter(u8::is_ascii_hexdigit).collect();
    let mut wire = BytesMut::from(&PREFACE[..]);
    for pair in digits.chunks(2) {
        wire.extend_from_slice(&[
            u8::from_str_radix(std::str::from_utf8(pair).unwrap(), 16).unwrap()
        ]);
    }
    let mut frames = wire.split_off(PREFACE.len());
    assert_eq!(&wire[..], PREFACE);
    let mut decoder = Decoder::new(4_096);
    let mut representations = Vec::new();
    let mut kinds = Vec::new();
    while let Some((head, payload)) = Frame::split(&mut frames, MAX_MAX_FRAME_SIZE).unwrap() {
        kinds.push(head.kind);
        if let Frame::Headers(headers) = Frame::decode(head, payload).unwrap() {
            decoder
                .decode_representations(headers.block, &mut representations)
                .unwrap();
        }
    }
    assert_eq!(kinds, [kind::SETTINGS, kind::WINDOW_UPDATE, kind::HEADERS]);
    let custom = representations.last().unwrap();
    let Representation::Literal(custom) = custom else {
        panic!("expected a literal, got {custom:?}");
    };
    assert_eq!(custom.field, Field::new("custom-key", "custom-value"));
    assert_eq!(custom.indexing, Indexing::Incremental);
    assert_eq!(custom.name, LiteralName::New { huffman: true });
    assert!(custom.value_huffman);
    assert_eq!(representations.len(), 5);
}
