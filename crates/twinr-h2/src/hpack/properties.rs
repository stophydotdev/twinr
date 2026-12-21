//! Properties of one connection's HPACK: whatever the browser's policy, the peer's table size
//! settings and the fields sent, the peer decodes every block to the fields sent, and the
//! encoder's own table stays within 64 KiB.

use bytes::{Bytes, BytesMut};
use proptest::prelude::*;

use super::encoder::MAX_TABLE_SIZE;
use super::{Decoder, Encoder};
use crate::{
    Field, FieldName, HpackPolicy, Huffman, IndexLimit, Indexing, IndexingRule, NameReference,
    RuleScope,
};

fn indexing() -> impl Strategy<Value = Indexing> {
    prop_oneof![
        Just(Indexing::Incremental),
        Just(Indexing::WithoutIndexing),
        Just(Indexing::NeverIndexed),
    ]
}

/// A table size as a peer may set it: small, around 64 KiB, or anything up to 4 GiB.
fn table_size() -> impl Strategy<Value = u32> {
    prop_oneof![0..512_u32, 0..140_000_u32, Just(u32::MAX), any::<u32>()]
}

fn name() -> impl Strategy<Value = String> {
    let byte = prop_oneof![b'a'..=b'z', Just(b'-')];
    proptest::collection::vec(byte, 1..12).prop_map(|bytes| String::from_utf8(bytes).unwrap())
}

fn policy() -> impl Strategy<Value = HpackPolicy> {
    let rule = (name(), proptest::option::of(0..64_usize), indexing());
    let rules = proptest::collection::vec(rule, 0..3);
    let huffman = prop_oneof![
        Just(Huffman::Always),
        Just(Huffman::Never),
        Just(Huffman::WhenShorter)
    ];
    let shape = (
        proptest::option::of(table_size()),
        indexing(),
        huffman,
        any::<bool>(),
        any::<bool>(),
        any::<bool>(),
    );
    (shape, rules).prop_map(|((max, default, huffman, last, all, half), rules)| {
        let rules = rules
            .into_iter()
            .map(|(name, shorter_than, indexing)| IndexingRule {
                name: FieldName::new(&name).unwrap(),
                shorter_than,
                indexing,
            });
        HpackPolicy {
            max_table_size: max,
            default_indexing: default,
            rules: rules.collect(),
            huffman,
            split_cookies: false,
            name_reference: if last {
                NameReference::Last
            } else {
                NameReference::First
            },
            rule_scope: if all {
                RuleScope::All
            } else {
                RuleScope::Unmatched
            },
            index_limit: if half {
                IndexLimit::HalfTable
            } else {
                IndexLimit::Table
            },
        }
    })
}

/// Fields drawn from a small pool, so that blocks repeat names and whole fields, mixed with
/// fresh ones of up to 6 KiB, so that the tables fill well past 64 KiB.
fn blocks() -> impl Strategy<Value = Vec<(Option<u32>, Vec<Field>)>> {
    let value = prop_oneof![
        proptest::collection::vec(any::<u8>(), 0..24),
        proptest::collection::vec(any::<u8>(), 0..6_000),
    ];
    let pool = proptest::collection::vec((name(), value.clone()), 1..12);
    pool.prop_flat_map(move |pool| {
        let count = pool.len();
        let repeated = (0..count).prop_map(move |at| {
            let (name, value) = &pool[at];
            Field::new(name.clone(), value.clone())
        });
        let fresh = (name(), value.clone()).prop_map(|(name, value)| Field::new(name, value));
        let field = prop_oneof![repeated, fresh];
        let block = proptest::collection::vec(field, 0..32);
        proptest::collection::vec((proptest::option::of(table_size()), block), 1..12)
    })
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(192))]

    #[test]
    fn the_peer_decodes_what_was_sent_and_the_encoder_table_stays_bounded(
        policy in policy(),
        first in table_size(),
        blocks in blocks(),
    ) {
        let settings = blocks.iter().filter_map(|(setting, _)| *setting);
        let limit = settings.fold(first.max(4_096), u32::max);
        let mut encoder = Encoder::new(policy);
        encoder.set_peer_table_size(first);
        let mut decoder = Decoder::new(limit);
        for (setting, fields) in blocks {
            if let Some(size) = setting {
                encoder.set_peer_table_size(size);
            }
            let mut block = BytesMut::new();
            encoder.encode(fields.iter().map(|field| (&field.name, &field.value)), &mut block);
            let mut decoded = Vec::new();
            decoder.decode(block.freeze(), &mut decoded).unwrap();
            prop_assert_eq!(&decoded, &fields);
            prop_assert!(encoder.table.size <= MAX_TABLE_SIZE);
            prop_assert!(encoder.table.size <= encoder.table.capacity);
        }
    }

    #[test]
    fn a_field_block_of_any_bytes_decodes_or_fails_without_panicking(
        limit in table_size(),
        blocks in proptest::collection::vec(proptest::collection::vec(any::<u8>(), 0..256), 1..6),
    ) {
        let mut decoder = Decoder::new(limit);
        for block in blocks {
            let mut decoded = Vec::new();
            if decoder.decode(Bytes::from(block), &mut decoded).is_err() {
                break;
            }
        }
    }
}
