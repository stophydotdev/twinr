use bytes::{Bytes, BytesMut};
use twinr_h2::frame::{Continuation, Frame, Headers, PREFACE, Ping, StreamId};
use twinr_h2::hpack::HpackError;

use super::Http2Capture;
use super::client::{ClientFrames, MAX_BYTES, MAX_LIST_SIZE};
use crate::Error;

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

fn names(capture: &Http2Capture) -> Vec<String> {
    let request = capture.request().unwrap();
    request
        .fields
        .iter()
        .map(|field| field.name.clone())
        .collect()
}

#[test]
fn continuation_must_follow_its_headers_at_once_on_the_same_stream() {
    let split = raw(&[headers(1, &[0x82], false), continuation(1, &[0x84])]);
    let (capture, verdict) = Http2Capture::decode(split);
    assert!(verdict.is_ok());
    assert_eq!(names(&capture), [":method", ":path"]);

    let ping = Frame::Ping(Ping {
        ack: false,
        payload: [0; 8],
    });
    for broken in [
        raw(&[headers(1, &[0x82], false), ping, continuation(1, &[0x84])]),
        raw(&[headers(1, &[0x82], false), continuation(3, &[0x84])]),
        raw(&[continuation(1, &[0x84])]),
    ] {
        let (_, refused) = Http2Capture::decode(broken);
        assert!(matches!(refused, Err(Error::Malformed(_))), "{refused:?}");
    }
}

#[test]
fn an_unfinished_block_or_an_hpack_error_is_no_request() {
    let (capture, verdict) = Http2Capture::decode(raw(&[headers(1, &[0x82], false)]));
    assert!(matches!(verdict, Err(Error::Malformed(_))));
    assert_eq!(names(&capture), Vec::<String>::new());
    for (block, expected) in [
        (&[0x82, 0x20][..], HpackError::LateTableSizeUpdate),
        (&[0x3f, 0xe1, 0x3f][..], HpackError::TableSizeTooLarge),
        (&[0xbf][..], HpackError::InvalidIndex),
    ] {
        let (refused, error) = Http2Capture::decode(raw(&[headers(1, block, true)]));
        assert!(matches!(error, Err(Error::Hpack(found)) if found == expected));
        assert_eq!(names(&refused), Vec::<String>::new());
    }
}

#[test]
fn a_client_may_send_at_most_64_kib_before_its_request() {
    let mut client = ClientFrames::new();
    assert!(client.feed(&vec![0; MAX_BYTES]).is_ok());
    assert!(matches!(client.feed(&[0]), Err(Error::Malformed(_))));
}

#[test]
fn a_block_that_decodes_past_the_list_cap_is_no_request() {
    let mut block = vec![0x40, 0x01, b'x', 0x7f, 0xe0, 0x1e];
    block.extend_from_slice(&[b'a'; 4063]);
    let references = MAX_LIST_SIZE / 4_096;
    block.extend(std::iter::repeat_n(0xbe, references));
    let (capture, verdict) = Http2Capture::decode(raw(&[headers(1, &block, true)]));
    assert!(
        matches!(verdict, Err(Error::Hpack(HpackError::ListTooLarge))),
        "{verdict:?}"
    );
    assert_eq!(names(&capture), Vec::<String>::new());
}
