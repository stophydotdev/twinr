use bytes::{Bytes, BytesMut};
use twinr_h2::frame::{Continuation, Frame, Headers, PREFACE, Ping, StreamId};

use super::{Client, Http2Capture, MAX_BYTES, MAX_LIST_SIZE};
use crate::Error;
use crate::tls::Hex;

/// A request with every HPACK representation: indexed fields, a Huffman `:authority` with
/// incremental indexing, a never-indexed Huffman literal name, and a plain literal without
/// indexing. The strings come from RFC 7541 Appendix C.4.
const HEADER_BLOCK: &str =
    "82418cf1e3c2e5f23a6ba0ab90f4ff8784108825a849e95ba97d7f8925a849e95bb8e8b4bf0f04032a2f2a";

fn raw(frames: &[Frame]) -> Vec<u8> {
    let mut bytes = BytesMut::from(PREFACE.as_slice());
    for frame in frames {
        frame.encode(&mut bytes);
    }
    bytes.to_vec()
}

fn headers(stream: u32, block: &[u8], end_headers: bool) -> Frame {
    Frame::Headers(Headers {
        stream_id: StreamId::new(stream).unwrap(),
        priority: None,
        block: Bytes::copy_from_slice(block),
        end_stream: true,
        end_headers,
        pad_len: None,
    })
}

fn continuation(stream: u32, block: &[u8]) -> Frame {
    Frame::Continuation(Continuation {
        stream_id: StreamId::new(stream).unwrap(),
        block: Bytes::copy_from_slice(block),
        end_headers: true,
    })
}

#[test]
fn a_block_continued_on_its_stream_shows_how_hpack_encoded_each_field() {
    let block: Hex = HEADER_BLOCK.parse().unwrap();
    let (first, rest) = block.0.split_at(5);
    let split = raw(&[headers(1, first, false), continuation(1, rest)]);
    let (capture, verdict) = Http2Capture::decode(split);
    verdict.unwrap();
    let request = capture.request().unwrap();
    let fields: Vec<String> = request
        .fields
        .iter()
        .map(|field| {
            let huffman = (field.name_huffman, field.value_huffman);
            let (name, value, hpack, index) = (&field.name, &field.value, field.hpack, field.index);
            format!("{name} {value} {hpack:?} {index:?} {huffman:?}")
        })
        .collect();
    assert_eq!(
        fields,
        [
            ":method GET Indexed Some(2) (None, None)",
            ":authority www.example.com IncrementalIndexing Some(1) (None, Some(true))",
            ":scheme https Indexed Some(7) (None, None)",
            ":path / Indexed Some(4) (None, None)",
            "custom-key custom-value NeverIndexed None (Some(true), Some(true))",
            "accept */* WithoutIndexing Some(19) (None, Some(false))",
        ]
    );
}

#[test]
fn a_broken_request_is_refused_with_the_rule_it_broke() {
    let open = || headers(1, &[0x82], false);
    let ping = Frame::Ping(Ping {
        ack: false,
        payload: [0; 8],
    });
    let mut over_list_cap = vec![0x40, 0x01, b'x', 0x7f, 0xe0, 0x1e];
    over_list_cap.extend_from_slice(&[b'a'; 4063]);
    over_list_cap.extend(std::iter::repeat_n(0xbe, MAX_LIST_SIZE / 4_096));
    let oversized = [PREFACE.as_slice(), &[0x01, 0x00, 0x00, 0x00, 0, 0, 0, 0, 1]].concat();
    for (sent, rule) in [
        (raw(&[open()]), "closed before its first request"),
        (
            raw(&[open(), ping, continuation(1, &[0x84])]),
            "not continued",
        ),
        (raw(&[open(), continuation(3, &[0x84])]), "not continued"),
        (
            raw(&[continuation(1, &[0x84])]),
            "without an open header block",
        ),
        (
            raw(&[headers(1, &[0x82, 0x20], true)]),
            "LateTableSizeUpdate",
        ),
        (
            raw(&[headers(1, &[0x3f, 0xe1, 0x3f], true)]),
            "TableSizeTooLarge",
        ),
        (raw(&[headers(1, &[0xbf], true)]), "InvalidIndex"),
        (raw(&[headers(1, &over_list_cap, true)]), "ListTooLarge"),
        (oversized, "SETTINGS_MAX_FRAME_SIZE"),
    ] {
        let (capture, verdict) = Http2Capture::decode(sent);
        let refusal = format!("{:?}", verdict.unwrap_err());
        assert!(refusal.contains(rule), "{refusal}");
        let request = capture.request();
        assert!(request.is_none_or(|block| block.fields.is_empty()));
    }
}

#[test]
fn a_client_may_send_at_most_64_kib_before_its_request() {
    let mut client = Client::new();
    assert!(client.feed(&vec![0; MAX_BYTES]).is_ok());
    assert!(matches!(client.feed(&[0]), Err(Error::Malformed(_))));
}
