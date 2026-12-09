//! The examples of RFC 7541 Appendix C, encoded and decoded byte for byte.

use bytes::{Bytes, BytesMut};

use super::{Decoder, Encoder, decode_int, encode_int};
use crate::{Field, FieldName, HpackPolicy, Huffman, Indexing, IndexingRule, hex};

type Fields = &'static [(&'static str, &'static str)];

/// One block of a C.3 to C.6 sequence: its fields, the block plain and Huffman coded, and the
/// dynamic table size after it.
type Step = (Fields, &'static str, &'static str, usize);

const DATE_21: &str = "Mon, 21 Oct 2013 20:13:21 GMT";
const LOCATION: &str = "https://www.example.com";
const COOKIE: &str = "foo=ASDJKHQKBZXOQWEOPIUAXQWEOIU; max-age=3600; version=1";

const REQUESTS: [Step; 3] = [
    (
        &[
            (":method", "GET"),
            (":scheme", "http"),
            (":path", "/"),
            (":authority", "www.example.com"),
        ],
        "828684410f7777772e6578616d706c652e636f6d",
        "828684418cf1e3c2e5f23a6ba0ab90f4ff",
        57,
    ),
    (
        &[
            (":method", "GET"),
            (":scheme", "http"),
            (":path", "/"),
            (":authority", "www.example.com"),
            ("cache-control", "no-cache"),
        ],
        "828684be58086e6f2d6361636865",
        "828684be5886a8eb10649cbf",
        110,
    ),
    (
        &[
            (":method", "GET"),
            (":scheme", "https"),
            (":path", "/index.html"),
            (":authority", "www.example.com"),
            ("custom-key", "custom-value"),
        ],
        "828785bf400a637573746f6d2d6b65790c637573746f6d2d76616c7565",
        "828785bf408825a849e95ba97d7f8925a849e95bb8e8b4bf",
        164,
    ),
];

const RESPONSES: [Step; 3] = [
    (
        &[
            (":status", "302"),
            ("cache-control", "private"),
            ("date", DATE_21),
            ("location", LOCATION),
        ],
        "4803333032580770726976617465611d4d6f6e2c203231204f637420323031332032303a31333a323120474d546e1768747470733a2f2f7777772e6578616d706c652e636f6d",
        "488264025885aec3771a4b6196d07abe941054d444a8200595040b8166e082a62d1bff6e919d29ad171863c78f0b97c8e9ae82ae43d3",
        222,
    ),
    (
        &[
            (":status", "307"),
            ("cache-control", "private"),
            ("date", DATE_21),
            ("location", LOCATION),
        ],
        "4803333037c1c0bf",
        "4883640effc1c0bf",
        222,
    ),
    (
        &[
            (":status", "200"),
            ("cache-control", "private"),
            ("date", "Mon, 21 Oct 2013 20:13:22 GMT"),
            ("location", LOCATION),
            ("content-encoding", "gzip"),
            ("set-cookie", COOKIE),
        ],
        "88c1611d4d6f6e2c203231204f637420323031332032303a31333a323220474d54c05a04677a69707738666f6f3d4153444a4b48514b425a584f5157454f50495541585157454f49553b206d61782d6167653d333630303b2076657273696f6e3d31",
        "88c16196d07abe941054d444a8200595040b8166e084a62d1bffc05a839bd9ab77ad94e7821dd7f2e6c7b335dfdfcd5b3960d5af27087f3672c1ab270fb5291f9587316065c003ed4ee5b1063d5007",
        215,
    ),
];

fn fields(fields: Fields) -> Vec<Field> {
    fields
        .iter()
        .map(|&(name, value)| Field::new(name, value))
        .collect()
}

fn policy(huffman: Huffman, max_table_size: Option<u32>) -> HpackPolicy {
    let rule = |name, indexing| IndexingRule {
        name: FieldName::new(name).unwrap(),
        shorter_than: None,
        indexing,
    };
    HpackPolicy {
        max_table_size,
        default_indexing: Indexing::Incremental,
        rules: vec![
            rule(":path", Indexing::WithoutIndexing),
            rule("password", Indexing::NeverIndexed),
        ],
        huffman,
        split_cookies: false,
    }
}

/// Encodes and decodes each step on one connection, checking the bytes and the table size.
/// A 256-byte table (C.5 and C.6) opens with its size update.
fn check(steps: &[Step], huffman: Huffman, max_table_size: Option<u32>) {
    let mut encoder = Encoder::new(policy(huffman, max_table_size));
    let mut decoder = Decoder::new(max_table_size.unwrap_or(4_096));
    let update = if max_table_size.is_some() {
        "3fe101"
    } else {
        ""
    };
    for (number, &(list, plain, coded, table_size)) in steps.iter().enumerate() {
        let block = if huffman == Huffman::Always {
            coded
        } else {
            plain
        };
        let expected = hex(&[if number == 0 { update } else { "" }, block].concat());
        let mut wire = BytesMut::new();
        encoder.encode(&fields(list), &mut wire);
        assert_eq!(wire[..], expected[..], "encoding step {number}");
        let mut received = Vec::new();
        decoder
            .decode(Bytes::from(expected), &mut received)
            .unwrap();
        assert_eq!((received, decoder.table_size()), (fields(list), table_size));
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
        encode_int(value, prefix_bits, 0, &mut encoded);
        assert_eq!(&encoded[..], wire);
        let mut src = Bytes::copy_from_slice(wire);
        assert_eq!(decode_int(&mut src, prefix_bits).unwrap(), value);
        assert!(src.is_empty());
    }
}

#[test]
fn c2_single_representations() {
    let examples: [(Fields, &str, usize); 4] = [
        (
            &[("custom-key", "custom-header")],
            "400a637573746f6d2d6b65790d637573746f6d2d686561646572",
            55,
        ),
        (
            &[(":path", "/sample/path")],
            "040c2f73616d706c652f70617468",
            0,
        ),
        (
            &[("password", "secret")],
            "100870617373776f726406736563726574",
            0,
        ),
        (&[(":method", "GET")], "82", 0),
    ];
    for (list, block, table_size) in examples {
        check(&[(list, block, block, table_size)], Huffman::Never, None);
    }
}

#[test]
fn c3_to_c6_sequences_share_one_table_per_connection() {
    check(&REQUESTS, Huffman::Never, None);
    check(&REQUESTS, Huffman::Always, None);
    check(&RESPONSES, Huffman::Never, Some(256));
    check(&RESPONSES, Huffman::Always, Some(256));
}
