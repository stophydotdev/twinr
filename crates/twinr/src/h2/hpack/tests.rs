use std::sync::Arc;

use bytes::{Bytes, BytesMut};

use super::{
    Decoder, Encoder, HpackError, Literal, LiteralName, Representation, decode_int, huffman,
};
use crate::h2::frame::{Frame, MIN_MAX_FRAME_SIZE, kind};
use crate::h2::{
    Field, FieldName, HpackPolicy, Huffman, IndexLimit, Indexing, IndexingRule, NameReference,
    RuleScope, hex,
};

fn policy(max_table_size: Option<u32>, rules: Vec<IndexingRule>) -> HpackPolicy {
    HpackPolicy {
        max_table_size,
        default_indexing: Indexing::Incremental,
        rules,
        huffman: Huffman::Never,
        split_cookies: true,
        name_reference: NameReference::First,
        rule_scope: RuleScope::Unmatched,
        index_limit: IndexLimit::Table,
    }
}

fn encoder(max_table_size: Option<u32>, rules: Vec<IndexingRule>) -> Encoder {
    Encoder::new(policy(max_table_size, rules))
}

fn encode(encoder: &mut Encoder, fields: &[Field]) -> Vec<u8> {
    let mut block = BytesMut::new();
    encoder.encode(
        fields.iter().map(|field| (&field.name, &field.value)),
        &mut block,
    );
    block.to_vec()
}

fn decode(decoder: &mut Decoder, block: &[u8]) -> Result<Vec<Field>, HpackError> {
    let mut fields = Vec::new();
    decoder
        .decode(Bytes::copy_from_slice(block), &mut fields)
        .map(|()| fields)
}

#[test]
fn huffman_codes_every_byte_and_rejects_bad_padding_and_eos() {
    let every_byte: Vec<u8> = (0..=255).collect();
    let mut coded = BytesMut::new();
    huffman::encode(&every_byte, &mut coded);
    assert_eq!(coded.len(), huffman::encoded_len(&every_byte));
    assert_eq!(huffman::decode(&coded).unwrap(), every_byte);
    assert_eq!(huffman::decode(&[0x1f]).unwrap(), &b"a"[..]);
    for bad in [&[0x18][..], &[0x1f, 0xff], &[0xff; 4]] {
        assert_eq!(huffman::decode(bad), Err(HpackError::Huffman));
    }
    let mut policy = policy(None, Vec::new());
    policy.huffman = Huffman::WhenShorter;
    assert!(!policy.use_huffman(b"a") && policy.use_huffman(b"www.example.com"));
}

#[test]
fn the_decoder_rejects_what_rfc_7541_forbids() {
    let mut huge = Bytes::from_static(&[0x1f, 0xff, 0xff, 0xff, 0xff, 0xff, 0x01]);
    assert_eq!(decode_int(&mut huge, 5), Err(HpackError::IntegerOverflow));
    let mut truncated = Bytes::from_static(&[0x1f, 0x9a]);
    assert_eq!(decode_int(&mut truncated, 5), Err(HpackError::Truncated));
    let cases: [(&[u8], HpackError); 5] = [
        (&[0x80], HpackError::InvalidIndex),
        (&[0xbe], HpackError::InvalidIndex),
        (&[0x82, 0x20], HpackError::LateTableSizeUpdate),
        (&[0x3f, 0xe2, 0x1f], HpackError::TableSizeTooLarge),
        (&[0x41, 0x05, b'a'], HpackError::Truncated),
    ];
    for (block, error) in cases {
        assert_eq!(
            decode(&mut Decoder::new(4_096), block),
            Err(error),
            "{block:02x?}"
        );
    }
    let get = [Field::new(":method", "GET")];
    assert_eq!(
        decode(&mut Decoder::new(4_096), &[0x20, 0x82]).unwrap(),
        get
    );
    let mut smaller = Decoder::new(0);
    assert_eq!(
        decode(&mut smaller, &[0x82]),
        Err(HpackError::MissingTableSizeUpdate)
    );
    let mut announced = Decoder::new(0);
    assert_eq!(decode(&mut announced, &[0x20, 0x82]).unwrap(), get);
    assert_eq!(decode(&mut announced, &[0x82]).unwrap(), get);
}

#[test]
fn the_encoder_follows_its_policy() {
    let mut plain = encoder(None, Vec::new());
    let cookie = [Field::new("cookie", " a=1; b=2;c=3 ")];
    let crumbs = ["a=1", "b=2", "c=3"].map(|crumb| Field::new("cookie", crumb));
    let block = encode(&mut plain, &cookie);
    assert_eq!(decode(&mut Decoder::new(4_096), &block).unwrap(), crumbs);
    let custom = [Field::new("x-a", "1")];
    encode(&mut plain, &custom);
    assert_eq!(encode(&mut plain, &custom), [0xbe]);

    let rule = IndexingRule {
        name: FieldName::new("cookie").unwrap(),
        shorter_than: Some(20),
        indexing: Indexing::NeverIndexed,
    };
    let mut never = encoder(None, vec![rule]);
    let short = [Field::new("cookie", "a=1")];
    assert_eq!(encode(&mut never, &short), b"\x1f\x11\x03a=1");
    assert_eq!(encode(&mut never, &short), b"\x1f\x11\x03a=1");
    let long = [Field::new("cookie", "session=0123456789abcdef")];
    assert_eq!(encode(&mut never, &long).first(), Some(&0x60));
    assert_eq!(encode(&mut never, &long), [0xbe]);
}

fn firefox_like() -> Encoder {
    let rule = |name: &str, shorter_than, indexing| IndexingRule {
        name: FieldName::new(name).unwrap(),
        shorter_than,
        indexing,
    };
    Encoder::new(HpackPolicy {
        name_reference: NameReference::Last,
        rule_scope: RuleScope::All,
        index_limit: IndexLimit::HalfTable,
        ..policy(
            None,
            vec![
                rule(":path", None, Indexing::WithoutIndexing),
                rule("cookie", Some(20), Indexing::NeverIndexed),
            ],
        )
    })
}

#[test]
fn a_firefox_like_policy_names_the_last_entry_and_keeps_literals_and_big_fields_out() {
    let mut firefox = firefox_like();
    let root = [Field::new(":method", "GET"), Field::new(":path", "/")];
    assert_eq!(encode(&mut firefox, &root), b"\x82\x04\x01/");
    assert_eq!(
        encode(&mut firefox, &[Field::new(":path", "/a")]),
        b"\x05\x02/a"
    );
    let referrals =
        ["a", "b", "c"].map(|referrer| encode(&mut firefox, &[Field::new("referer", referrer)]));
    let expected: [&[u8]; 3] = [b"\x73\x01a", b"\x7e\x01b", b"\x7f\x00\x01c"];
    assert_eq!(referrals, expected);
    let big = "x".repeat(2_048);
    assert_eq!(
        encode(&mut firefox, &[Field::new("x-big", big)]).first(),
        Some(&0x00)
    );
    firefox.set_peer_table_size(100);
    let small = encode(&mut firefox, &[Field::new("x-a", "1")]);
    assert_eq!(small, b"\x3f\x45\x00\x03x-a\x011");
}

#[test]
fn a_shared_list_encodes_as_the_same_fields_do_whatever_happened_to_the_table() {
    shared_agrees(firefox_like(), firefox_like());
    shared_agrees(encoder(None, Vec::new()), encoder(None, Vec::new()));
}

fn shared_agrees(mut repeating: Encoder, mut plain: Encoder) {
    let head = ["user-agent", "accept", "cookie"].map(|name| Field::new(name, "a=1; b=2"));
    let shared: [Arc<[Field]>; 2] = [head.clone().into(), head.into()];
    for step in 0..60 {
        let evicting = Field::new("x-big", format!("{step}{}", "x".repeat(900)));
        let first = &[evicting][..usize::from(step % 7 == 6)];
        if step % 13 == 12 {
            let size = u32::try_from(step * 100).unwrap();
            repeating.set_peer_table_size(size);
            plain.set_peer_table_size(size);
        }
        let mut block = BytesMut::from(&encode(&mut repeating, first)[..]);
        let list = &shared[usize::from(step % 11 == 5)];
        repeating.encode_shared(list, &mut block);
        let whole = [first, list].concat();
        assert_eq!(block, encode(&mut plain, &whole), "step {step}");
    }
}

#[test]
fn table_size_changes_are_announced_smallest_first() {
    let mut resized = encoder(None, Vec::new());
    resized.set_peer_table_size(0);
    resized.set_peer_table_size(8_192);
    assert_eq!(encode(&mut resized, &[]), [0x20, 0x3f, 0xe1, 0x3f]);
    assert_eq!(encode(&mut resized, &[]), Vec::<u8>::new());
    let mut huge = encoder(None, Vec::new());
    huge.set_peer_table_size(u32::MAX);
    assert_eq!(encode(&mut huge, &[]), [0x3f, 0xe0, 0xff, 0xff, 0xff, 0x0f]);
    assert_eq!(huge.table.capacity, 64 * 1024);
    let mut capped = encoder(Some(0), Vec::new());
    let custom = [Field::new("x-a", "1")];
    assert_eq!(encode(&mut capped, &custom), b"\x20\x40\x03x-a\x011");
    assert_eq!(encode(&mut capped, &custom), b"\x40\x03x-a\x011");
}

#[test]
fn representations_show_every_encoder_choice() {
    let literal = |field, indexing, name, value_huffman| {
        Representation::Literal(Literal {
            field,
            indexing,
            name,
            value_huffman,
        })
    };
    let expected = [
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
        literal(
            Field::new("custom-key", "custom-value"),
            Indexing::Incremental,
            LiteralName::New { huffman: true },
            true,
        ),
    ];
    let mut frames = BytesMut::from(
        &hex(
            "000018 04 00 00000000 0001 00010000 0002 00000000 0004 00600000 0006 00040000
         000004 08 00 00000000 00ef0001
         000033 01 05 00000001 3fe11f 82 41 8c f1e3c2e5f23a 6b a0 ab90f4ff 0003782d6101 31
         1f1103 613d31 408825a849e95ba97d7f8925a849e95bb8e8b4bf",
        )[..],
    );
    let (mut decoder, mut representations, mut kinds) =
        (Decoder::new(4_096), Vec::new(), Vec::new());
    while let Some((head, payload)) = Frame::split(&mut frames, MIN_MAX_FRAME_SIZE).unwrap() {
        kinds.push(head.kind);
        if let Frame::Headers(headers) = Frame::decode(head, payload).unwrap() {
            decoder
                .decode_representations(headers.block, &mut representations)
                .unwrap();
        }
    }
    assert_eq!(kinds, [kind::SETTINGS, kind::WINDOW_UPDATE, kind::HEADERS]);
    assert_eq!(representations, expected);
}

#[test]
fn a_table_capped_below_what_the_peer_allows_still_decodes_field_for_field() {
    let mut capped = encoder(None, Vec::new());
    capped.set_peer_table_size(1 << 20);
    let mut peer = Decoder::new(1 << 20);
    let values: Vec<String> = (0..3_000).map(|n| format!("{n:0>48}")).collect();
    for value in values.iter().chain(values.iter().rev()) {
        let sent = [Field::new("x-n", value.clone())];
        assert_eq!(
            decode(&mut peer, &encode(&mut capped, &sent)).unwrap(),
            sent
        );
    }
    assert!(capped.table.size <= 64 * 1024);
}
